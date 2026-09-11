// Copyright (c) 2026 Alibaba Group and its affiliates

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"strings"
)

type requestFieldError struct {
	Field   string
	Message string
	Code    string
}

func (e *requestFieldError) Error() string {
	return e.Message
}

// forwardedChatFields is the OpenAI-compatible surface implemented by this
// proxy. All other top-level fields are silently ignored for compatibility.
var forwardedChatFields = map[string]struct{}{
	"model":                 {},
	"messages":              {},
	"stream":                {},
	"max_tokens":            {},
	"max_completion_tokens": {},
	"max_length":            {},
	"temperature":           {},
	"top_p":                 {},
	"frequency_penalty":     {},
	"presence_penalty":      {},
	"repetition_penalty":    {},
	"top_k":                 {},
	"stop":                  {},
	"stop_words":            {},
	"seed":                  {},
	"n":                     {},
	"stream_options":        {},
	"response_format":       {},
	"logprobs":              {},
	"top_logprobs":          {},
	"tools":                 {},
	"tool_choice":           {},
	"parallel_tool_calls":   {},
	"functions":             {},
	"function_call":         {},
	"enable_thinking":       {},
	"thinking_budget":       {},
	"chat_template_kwargs":  {},
	"reasoning_effort":      {},
}

func validateChatRequestFields(body []byte) ([]byte, error) {
	normalized, trimmedAny, err := normalizeChatRequestFields(body)
	if err != nil {
		return nil, err
	}
	stripped := false
	for field := range normalized {
		if _, forwarded := forwardedChatFields[field]; !forwarded {
			delete(normalized, field)
			stripped = true
		}
	}
	// Fast path: when no unknown field was stripped and every original key
	// was already trimmed, the body is already the whitelisted payload —
	// return it as-is to avoid a full-body re-marshal allocation (the body is
	// dominated by message content on long prompts).
	if !stripped && !trimmedAny {
		return body, nil
	}
	return json.Marshal(normalized)
}

func normalizeChatRequestFields(body []byte) (map[string]json.RawMessage, bool, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, false, err
	}
	normalized := make(map[string]json.RawMessage, len(fields))
	trimmedAny := false
	for field, raw := range fields {
		trimmed := strings.TrimSpace(field)
		if trimmed == "" {
			return nil, false, fmt.Errorf("request field name must not be empty")
		}
		if trimmed != field {
			trimmedAny = true
		}
		if _, exists := normalized[trimmed]; exists {
			return nil, false, fmt.Errorf("duplicate request field after trimming whitespace: %q", trimmed)
		}
		normalized[trimmed] = raw
	}
	return normalized, trimmedAny, nil
}

// parseInboundMessages extracts the messages array as raw maps. It returns
// (nil, false) when the body is not well-formed JSON; callers then defer to
// the main parser for a precise error, matching the previous "let the main
// parser surface the error instead" behavior of the per-field validators.
// Sharing this single parse between validateInboundToolCalls and
// validateInboundMessageContent avoids a second full-body Unmarshal per
// request (the body is dominated by the message content on long prompts).
func parseInboundMessages(body []byte) ([]map[string]json.RawMessage, bool) {
	var raw struct {
		Messages []map[string]json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, false
	}
	return raw.Messages, true
}

func validateInboundToolCalls(messages []map[string]json.RawMessage) error {
	for i, msg := range messages {
		tcRaw, ok := msg["tool_calls"]
		if !ok || len(tcRaw) == 0 || string(tcRaw) == "null" {
			continue
		}
		var tcs []map[string]json.RawMessage
		if err := json.Unmarshal(tcRaw, &tcs); err != nil {
			return fmt.Errorf("messages[%d].tool_calls must be an array", i)
		}
		for j, tc := range tcs {
			fnRaw, ok := tc["function"]
			if !ok || len(fnRaw) == 0 || string(fnRaw) == "null" {
				return fmt.Errorf("messages[%d].tool_calls[%d].function is required", i, j)
			}
			var fn map[string]json.RawMessage
			if err := json.Unmarshal(fnRaw, &fn); err != nil {
				return fmt.Errorf("messages[%d].tool_calls[%d].function must be an object", i, j)
			}
			nameRaw, has := fn["name"]
			if !has {
				return fmt.Errorf("messages[%d].tool_calls[%d].function.name is required", i, j)
			}
			var name string
			if err := json.Unmarshal(nameRaw, &name); err != nil || strings.TrimSpace(name) == "" {
				return fmt.Errorf("messages[%d].tool_calls[%d].function.name must be a non-empty string", i, j)
			}
			if _, has := fn["arguments"]; !has {
				return fmt.Errorf("<400> InternalError.Algo.InvalidParameter: If tool_calls are present in the message, function.arguments must be defined. (messages[%d].tool_calls[%d])", i, j)
			}
		}
	}
	return nil
}

func validateInboundMessageContent(messages []map[string]json.RawMessage) error {
	for i, msg := range messages {
		contentRaw, ok := msg["content"]
		if !ok || len(contentRaw) == 0 || string(contentRaw) == "null" {
			continue
		}
		// The body was already parsed as valid JSON above, so a value that
		// starts with a quote is a well-formed string: no need to decode it
		// (decoding a multi-MiB string here is the hot path on long prompts).
		if contentRaw[0] == '"' {
			continue
		}
		var contentParts []openAIContentPart
		if err := json.Unmarshal(contentRaw, &contentParts); err == nil {
			continue
		}
		if contentRaw[0] == '[' {
			return fmt.Errorf("if content is list. item must be dict (messages.%d.content)", i)
		}
		return fmt.Errorf("messages.%d.content input should be a valid string or list", i)
	}
	return nil
}

func validateChatRequestSemantics(req *openAIChatRequest) error {
	if strings.TrimSpace(req.Model) == "" {
		return &requestFieldError{Field: "model", Message: "required model is missing"}
	}
	if len(req.Messages) == 0 {
		return &requestFieldError{Field: "messages", Message: "you must provide a messages parameter"}
	}
	for i, msg := range req.Messages {
		if !isValidChatRole(msg.Role) {
			return &requestFieldError{Field: "messages.role", Message: fmt.Sprintf("messages[%d].role must be one of ['system', 'assistant', 'user', 'tool', 'function']", i)}
		}
	}
	if req.N != nil && *req.N <= 0 {
		return &requestFieldError{Field: "n", Message: "n must be a positive integer", Code: "integer_below_min_value"}
	}
	if req.MaxTokens != nil && *req.MaxTokens <= 0 {
		return &requestFieldError{Field: "max_tokens", Message: "max_tokens must be a positive integer"}
	}
	if req.MaxLength != nil && *req.MaxLength <= 0 {
		return &requestFieldError{Field: "max_length", Message: "max_length must be a positive integer"}
	}
	if req.MaxCompletionTokens != nil && *req.MaxCompletionTokens <= 0 {
		return &requestFieldError{Field: "max_completion_tokens", Message: "<400> InternalError.Algo.InvalidParameter: max_completion_tokens must be a positive integer"}
	}
	if req.ThinkingBudget != nil && *req.ThinkingBudget <= 0 {
		return &requestFieldError{Field: "thinking_budget", Message: "<400> InternalError.Algo.InvalidParameter: thinking_budget must be a positive integer"}
	}
	if req.Seed != nil && (*req.Seed < 0 || int64(*req.Seed) > 1<<31-1) {
		return &requestFieldError{Field: "seed", Message: "<400> InternalError.Algo.InvalidParameter: Range of seed should be [0, 2147483647]"}
	}
	if req.TopK != nil && *req.TopK < 0 {
		return &requestFieldError{Field: "top_k", Message: "top_k must be a non-negative integer"}
	}
	if req.TopLogprobs != nil && (*req.TopLogprobs < 0 || *req.TopLogprobs > 5) {
		return &requestFieldError{Field: "top_logprobs", Message: "<400> InternalError.Algo.InvalidParameter: Range of top_logprobs should be [0, 5]"}
	}
	for _, tokenID := range req.Stop.TokenIDs {
		if tokenID < 0 {
			return &requestFieldError{Field: "stop", Message: "stop token IDs must be non-negative integers"}
		}
	}
	if req.Temperature != nil && (*req.Temperature < 0 || *req.Temperature > 2) {
		return &requestFieldError{Field: "temperature", Message: "temperature must be between 0 and 2"}
	}
	if req.TopP != nil && (*req.TopP <= 0 || *req.TopP > 1) {
		return &requestFieldError{Field: "top_p", Message: "'top_p' must be in (0.0, 1.0]"}
	}
	if req.StreamOptions != nil && !req.Stream {
		return &requestFieldError{Field: "stream_options", Message: "stream_options can only be set when stream is true"}
	}
	if req.Logprobs != nil && *req.Logprobs && req.N != nil && *req.N > 1 {
		return &requestFieldError{Field: "n", Message: "<400> InternalError.Algo.InvalidParameter: The n parameter must be 1"}
	}
	if enableThinking, ok := effectiveEnableThinking(req); ok && enableThinking && req.N != nil && *req.N > 1 {
		return &requestFieldError{Field: "n", Message: "<400> InternalError.Algo.InvalidParameter: The n parameter must be 1 when enable_thinking is true"}
	}
	if enableThinking, ok := effectiveEnableThinking(req); ok && enableThinking && req.ThinkingBudget != nil {
		if field, maxOutputTokens := effectiveMaxOutputTokens(req); maxOutputTokens != nil && *maxOutputTokens <= *req.ThinkingBudget {
			return &requestFieldError{Field: field, Message: fmt.Sprintf("<400> InternalError.Algo.InvalidParameter: %s must be greater than thinking_budget when enable_thinking is true", field)}
		}
	}
	if enableThinking, ok := effectiveEnableThinking(req); ok && enableThinking && thinkingModeRejectsToolChoice(req.ToolChoice) {
		return &requestFieldError{Field: "tool_choice", Message: "<400> InternalError.Algo.InvalidParameter: The tool_choice parameter does not support being set to required or object in thinking mode"}
	}
	if len(req.ResponseFormat) > 0 && strings.TrimSpace(string(req.ResponseFormat)) != "null" {
		if err := validateResponseFormat(req.ResponseFormat, req.Messages); err != nil {
			return err
		}
	}
	return nil
}

func effectiveMaxOutputTokens(req *openAIChatRequest) (string, *int) {
	if req.MaxCompletionTokens != nil {
		return "max_completion_tokens", req.MaxCompletionTokens
	}
	if req.MaxTokens != nil {
		return "max_tokens", req.MaxTokens
	}
	if req.MaxLength != nil {
		return "max_length", req.MaxLength
	}
	return "", nil
}

func thinkingModeRejectsToolChoice(raw json.RawMessage) bool {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err == nil {
		return value == "required"
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return false
	}
	_, hasType := obj["type"]
	_, hasFunction := obj["function"]
	return hasType || hasFunction
}

func isValidChatRole(role string) bool {
	switch role {
	case "system", "assistant", "user", "tool", "function":
		return true
	default:
		return false
	}
}

func effectiveEnableThinking(req *openAIChatRequest) (bool, bool) {
	if req.EnableThinking != nil {
		return *req.EnableThinking, true
	}
	if len(req.ChatTemplateKwargs) == 0 {
		return false, false
	}
	value, ok := req.ChatTemplateKwargs["enable_thinking"]
	if !ok {
		return false, false
	}
	enableThinking, ok := value.(bool)
	return enableThinking, ok
}

func validateResponseFormat(raw json.RawMessage, messages []openAIMessage) error {
	var value map[string]json.RawMessage
	if err := json.Unmarshal(raw, &value); err != nil {
		return &requestFieldError{Field: "response_format", Message: fmt.Sprintf("<400> InternalError.Algo.InvalidParameter: Unknown format of response_format, response_format should be a dict, includes 'type' and an optional key 'json_schema'. The response_format type from user is <%s>.", pythonTypeOf(raw))}
	}
	typeRaw, ok := value["type"]
	if !ok {
		return &requestFieldError{Field: "response_format", Message: "response_format.type is required"}
	}
	var typ string
	if err := json.Unmarshal(typeRaw, &typ); err != nil {
		return &requestFieldError{Field: "response_format", Message: "response_format.type must be a string"}
	}
	if typ != "json_schema" {
		if _, exists := value["json_schema"]; exists {
			return &requestFieldError{Field: "response_format", Message: fmt.Sprintf("<400> InternalError.Algo.InvalidParameter: Unknown parameter: 'response_format.json_schema'. 'response_format.json_schema' cannot be provided when 'response_format.type' is '%s'.", typ)}
		}
	}
	switch typ {
	case "text":
		return nil
	case "json_object":
		if !messagesContainJSON(messages) {
			return &requestFieldError{Field: "messages", Message: "'messages' must contain the word 'json' in some form, to use 'response_format' of type 'json_object'"}
		}
		return nil
	case "json_schema":
		schema, exists := value["json_schema"]
		if !exists {
			return &requestFieldError{Field: "response_format", Message: "response_format.json_schema is required when response_format.type is json_schema"}
		}
		var schemaObj map[string]interface{}
		if err := json.Unmarshal(schema, &schemaObj); err != nil || schemaObj == nil {
			return &requestFieldError{Field: "response_format", Message: "response_format.json_schema must be a valid dictionary"}
		}
		return nil
	default:
		return &requestFieldError{Field: "response_format", Message: fmt.Sprintf("<400> InternalError.Algo.InvalidParameter: 'response_format.type' Invalid value: '%s'. Supported values are: 'json_object' and 'text'.", typ)}
	}
}

// pythonTypeOf returns a Python-style type name for the JSON value in raw,
// matching the backend's error message format (e.g. "<class 'str'>") for
// invalid response_format payloads.
func pythonTypeOf(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "class 'NoneType'"
	}
	switch trimmed[0] {
	case '"':
		return "class 'str'"
	case '{':
		return "class 'dict'"
	case '[':
		return "class 'list'"
	case 't', 'f':
		return "class 'bool'"
	case 'n':
		return "class 'NoneType'"
	}
	if bytes.ContainsAny(trimmed, ".") {
		return "class 'float'"
	}
	return "class 'int'"
}

func messagesContainJSON(messages []openAIMessage) bool {
	for _, msg := range messages {
		if strings.Contains(strings.ToLower(msg.Content), "json") {
			return true
		}
		for _, part := range msg.ContentParts {
			if strings.Contains(strings.ToLower(part.Text), "json") {
				return true
			}
		}
	}
	return false
}
