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

package openai

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"github.com/dashscope/dashscope-confidential-maas/internal/proxy/openai/responseapi"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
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
	"prompt_cache_key":      {},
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
		for j, part := range msg.ContentParts {
			if (part.Type == "text" && part.ImageURL != nil) || (part.Type == "image_url" && part.Text != "") {
				field := fmt.Sprintf("messages[%d].content[%d]", i, j)
				return &requestFieldError{Field: field, Message: field + ": text and image_url must be in separate content parts"}
			}
			if part.Type != "image_url" {
				continue
			}
			field := fmt.Sprintf("messages[%d].content[%d].image_url.url", i, j)
			if part.ImageURL == nil || part.ImageURL.URL == "" {
				return &requestFieldError{Field: field, Message: field + " is required"}
			}
			if _, _, err := utils.ParseImageDataURL(part.ImageURL.URL); err != nil {
				return &requestFieldError{Field: field, Message: fmt.Sprintf("%s: %v", field, err)}
			}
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

// validateResponsesRequestSemantics validates supported Responses fields.
// rawBody distinguishes a missing input from a Chat messages field.
func validateResponsesRequestSemantics(req *responseapi.ResponsesRequest, rawBody []byte) *requestFieldError {
	// Background execution is unsupported; an explicit false is accepted.
	if req.Background != nil && *req.Background {
		return &requestFieldError{
			Field:   "background",
			Message: "Currently not support background.",
		}
	}
	// Reject persisted-state references; store=false is accepted.
	if req.PreviousResponseID != "" {
		return &requestFieldError{
			Field:   "previous_response_id",
			Message: "Currently not support previous_response_id.",
		}
	}
	if req.Store != nil && *req.Store {
		return &requestFieldError{
			Field:   "store",
			Message: "Currently not support store.",
		}
	}
	if conv := bytes.TrimSpace(req.Conversation); len(conv) > 0 && string(conv) != "null" && string(conv) != `""` {
		return &requestFieldError{
			Field:   "conversation",
			Message: "Currently not support conversation.",
		}
	}
	if choice := req.ToolChoice.Obj; choice != nil && choice.Type == "web_search" {
		return &requestFieldError{Field: "tool_choice", Message: "tool_choice cannot select web_search because server-side web search is not supported"}
	}
	if choice := req.ToolChoice.Obj; choice != nil {
		var choices []responseapi.ResponsesToolChoiceObj
		switch choice.Type {
		case "allowed_tools":
			if (choice.Mode != "auto" && choice.Mode != "required") || len(choice.Tools) == 0 {
				return &requestFieldError{Field: "tool_choice", Message: "allowed_tools requires mode auto or required and a non-empty tools list"}
			}
			choices = choice.Tools
		case "function", "custom", "tool_search":
			choices = []responseapi.ResponsesToolChoiceObj{*choice}
		}
		if len(choices) > 0 {
			tc := responseapi.NewToolContextFromRequest(req)
			for _, selected := range choices {
				if selected.Type != "function" && selected.Type != "custom" && selected.Type != "tool_search" {
					return &requestFieldError{Field: "tool_choice", Message: "allowed_tools must select supported client tools"}
				}
				name, mapped := tc.ChatNameForToolChoice(&selected)
				found := false
				for _, tool := range tc.Tools() {
					found = found || (mapped && tool.Function.Name == name)
				}
				if !found {
					if choice.Type == "allowed_tools" {
						return &requestFieldError{Field: "tool_choice", Message: "allowed_tools references a tool not present in tools"}
					}
					return &requestFieldError{Field: "tool_choice", Message: fmt.Sprintf("tool_choice references function %q not present in tools", name)}
				}
			}
		}
	}
	if fieldErr := validateResponsesTools(req); fieldErr != nil {
		return fieldErr
	}
	// Validate content parts before checking for empty input to preserve specific errors.
	if fieldErr := validateResponsesInputContent(req); fieldErr != nil {
		return fieldErr
	}
	hasEmptyText, fieldErr := validateResponsesInputText(req.Input.Raw)
	if fieldErr != nil {
		return fieldErr
	}
	if !hasEmptyText && responsesInputIsEmpty(req) {
		if len(bytes.TrimSpace(req.Input.Raw)) == 0 {
			// Report the expected field for a Chat request sent to this endpoint.
			if bodyHasMessagesField(rawBody) {
				return &requestFieldError{
					Field:   "input",
					Message: "Expects 'input' instead of 'messages'",
				}
			}
			return &requestFieldError{
				Field:   "input",
				Message: "Missing required parameter: 'input'",
			}
		}
		if req.Input.HasItems() && len(req.Input.Items) == 0 {
			return &requestFieldError{
				Field:   "input",
				Message: "Role must be in [system/user/assistant/developer/tool]",
			}
		}
		return &requestFieldError{
			Field:   "input",
			Message: "Invalid 'input': input is required and must not be empty.",
		}
	}
	if req.Reasoning != nil && req.Reasoning.Effort != "" && !isValidReasoningEffort(req.Reasoning.Effort) {
		return &requestFieldError{
			Field:   "reasoning.effort",
			Message: fmt.Sprintf("Invalid 'reasoning.effort': %s. Supported values are: ('none','minimal','low','medium','high','xhigh','max').", req.Reasoning.Effort),
		}
	}
	if req.TopP != nil && (*req.TopP <= 0 || *req.TopP > 1) {
		v := strconv.FormatFloat(*req.TopP, 'f', -1, 64)
		return &requestFieldError{
			Field:   "top_p",
			Message: fmt.Sprintf("Invalid 'top_p': %s. Expected a value between (0,1], but got %s instead.", v, v),
		}
	}
	if req.Temperature != nil && (*req.Temperature < 0 || *req.Temperature >= 2) {
		v := strconv.FormatFloat(*req.Temperature, 'f', -1, 64)
		return &requestFieldError{
			Field:   "temperature",
			Message: fmt.Sprintf("Invalid 'temperature': %s. Expected a value between [0,2), but got %s instead.", v, v),
		}
	}
	if req.MaxOutputTokens != nil && *req.MaxOutputTokens < 16 {
		v := strconv.Itoa(*req.MaxOutputTokens)
		return &requestFieldError{
			Field:   "max_output_tokens",
			Message: fmt.Sprintf("Invalid 'max_output_tokens': %s. Expected a value >= 16, but got %s instead.", v, v),
		}
	}
	if req.ThinkingBudget != nil && *req.ThinkingBudget < 0 {
		v := strconv.Itoa(*req.ThinkingBudget)
		return &requestFieldError{
			Field:   "thinking_budget",
			Message: fmt.Sprintf("Invalid 'thinking_budget': %s. Expected a value >= 0, but got %s instead.", v, v),
		}
	}
	if req.TopLogprobs != nil && (*req.TopLogprobs < 0 || *req.TopLogprobs > 5) {
		v := strconv.Itoa(*req.TopLogprobs)
		return &requestFieldError{
			Field:   "top_logprobs",
			Message: fmt.Sprintf("Invalid 'top_logprobs': %s. Expected an integer in range [0, 5].", v),
		}
	}

	return nil
}

// prepareResponsesChatRequest applies the existing Chat message rules after
// translating Responses fields. Numeric ranges remain endpoint-specific.
func prepareResponsesChatRequest(req *responseapi.ResponsesRequest, converted *sdk.ChatCompletionRequest) *requestFieldError {
	messages := make([]openAIMessage, 0, len(converted.Messages))
	for _, msg := range converted.Messages {
		message := openAIMessage{Role: msg.Role, Content: msg.Content, ReasoningContent: msg.ReasoningContent, ToolCallID: msg.ToolCallID}
		for _, part := range msg.ContentParts {
			message.ContentParts = append(message.ContentParts, openAIContentPart{Type: part.Type, Text: part.Text, ImageURL: part.ImageURL})
		}
		for _, call := range msg.ToolCalls {
			message.ToolCalls = append(message.ToolCalls, openAIToolCall{ID: call.ID, Type: call.Type, Function: call.Function})
		}
		messages = append(messages, message)
	}
	fieldError := func(err error) *requestFieldError {
		var fieldErr *requestFieldError
		if !errors.As(err, &fieldErr) {
			fieldErr = &requestFieldError{Message: err.Error()}
		}
		replacer := strings.NewReplacer("response_format", "text.format", "messages", "input")
		return &requestFieldError{Field: replacer.Replace(fieldErr.Field), Message: replacer.Replace(fieldErr.Message), Code: fieldErr.Code}
	}
	if err := validateChatRequestSemantics(&openAIChatRequest{
		Model: req.Model, Messages: messages, ThinkingBudget: req.ThinkingBudget, ResponseFormat: converted.ResponseFormat,
	}); err != nil {
		return fieldError(err)
	}
	for i, message := range messages {
		for j, call := range message.ToolCalls {
			if strings.TrimSpace(call.Function.Name) == "" {
				return &requestFieldError{Field: "input.name", Message: fmt.Sprintf("input[%d].tool_calls[%d].function.name must be a non-empty string", i, j)}
			}
		}
	}
	if len(converted.ToolChoice) > 0 {
		if err := validateToolChoice(converted.ToolChoice, converted.Tools); err != nil {
			return fieldError(err)
		}
	}
	if bytes.Equal(bytes.TrimSpace(converted.ToolChoice), []byte(`"required"`)) && len(converted.Tools) == 0 {
		return &requestFieldError{Field: "tool_choice", Message: "tool_choice 'required' requires at least one supported client tool after conversion"}
	}
	normalized, err := normalizeSystemMessages(messages)
	if err != nil {
		return fieldError(err)
	}
	converted.Messages = convertOpenAIMessagesToSDK(normalized)
	return validateResponsesToolHistory(converted.Messages)
}

// Validate the final Chat history, including multi-call turns, before inference.
// Incomplete/cancelled histories must be fixed by the caller, not by inventing
// tool results or silently discarding calls in the proxy.
func validateResponsesToolHistory(messages []sdk.Message) *requestFieldError {
	pending := make(map[string]struct{})
	var callOrder []string
	missingOutputs := func() *requestFieldError {
		var missing []string
		for _, id := range callOrder {
			if _, ok := pending[id]; ok {
				missing = append(missing, id)
			}
		}
		return &requestFieldError{
			Field:   "input",
			Message: "Invalid tool history: assistant tool calls must be followed by tool outputs for every call_id. Missing outputs for: " + singleQuotedList(missing) + ".",
		}
	}
	for _, message := range messages {
		if message.Role == "tool" {
			if strings.TrimSpace(message.ToolCallID) == "" {
				return &requestFieldError{Field: "input.call_id", Message: "Invalid tool history: tool output must have a non-empty call_id."}
			}
			if _, ok := pending[message.ToolCallID]; !ok {
				return &requestFieldError{Field: "input.call_id", Message: fmt.Sprintf("Invalid tool history: tool output call_id '%s' has no matching pending tool call (or was already answered).", message.ToolCallID)}
			}
			delete(pending, message.ToolCallID)
			continue
		}
		if len(pending) > 0 {
			return missingOutputs()
		}
		callOrder = nil
		for _, call := range message.ToolCalls {
			if strings.TrimSpace(call.ID) == "" {
				return &requestFieldError{Field: "input.call_id", Message: "Invalid tool history: tool call must have a non-empty call_id."}
			}
			if _, ok := pending[call.ID]; ok {
				return &requestFieldError{Field: "input.call_id", Message: fmt.Sprintf("Invalid tool history: duplicate tool call call_id '%s' in one assistant turn.", call.ID)}
			}
			pending[call.ID] = struct{}{}
			callOrder = append(callOrder, call.ID)
		}
	}
	if len(pending) > 0 {
		return missingOutputs()
	}
	return nil
}

// responsesRoleContentTypes restricts content types for the listed roles.
var responsesRoleContentTypes = map[string][]string{
	"user":      {"input_text", "input_image"},
	"developer": {"input_text"},
	"system":    {"input_text"},
	"assistant": {"input_text", "output_text"},
}

// unsupportedResponsesBuiltinTools lists explicitly rejected built-in tools.
var unsupportedResponsesBuiltinTools = map[string]bool{
	"web_extractor":    true,
	"code_interpreter": true,
	"file_search":      true,
	"web_search_image": true,
	"image_search":     true,
	"mcp":              true,
}

// validateResponsesTools checks supported declarations before conversion.
func validateResponsesTools(req *responseapi.ResponsesRequest) *requestFieldError {
	tools := append([]responseapi.ResponsesTool(nil), req.Tools...)
	for _, item := range req.Input.Items {
		if item.Type == "tool_search_output" && item.Execution == "client" {
			tools = append(tools, item.Tools...)
		}
	}
	for i := 0; i < len(tools); i++ {
		tool := tools[i]
		if strings.TrimSpace(tool.Type) == "" {
			return &requestFieldError{Field: "tools.type", Message: "each tool must have a non-empty type"}
		}
		if unsupportedResponsesBuiltinTools[tool.Type] {
			return &requestFieldError{Field: "tools.type", Message: fmt.Sprintf("Currently not support %s.", tool.Type)}
		}
		switch tool.Type {
		case "function", "custom", "namespace", "web_search", "tool_search":
		default:
			return &requestFieldError{Field: "tools.type", Message: fmt.Sprintf("Invalid value: '%s' for 'tools.type'.", tool.Type)}
		}
		if tool.Type == "function" || tool.Type == "custom" || tool.Type == "namespace" {
			name := tool.Name
			if tool.Function != nil && tool.Function.Name != "" {
				name = tool.Function.Name
			}
			if strings.TrimSpace(name) == "" {
				return &requestFieldError{Field: "tools.name", Message: "each tool must have a non-empty name"}
			}
		}
		if tool.Type == "namespace" {
			children := tool.Tools
			if children == nil {
				children = tool.Children
			}
			tools = append(tools, children...)
		}
	}
	return nil
}

// validateResponsesInputContent checks typed parts and required image URLs before conversion.
func validateResponsesInputContent(req *responseapi.ResponsesRequest) *requestFieldError {
	if !req.Input.HasItems() {
		return nil
	}
	for i := range req.Input.Items {
		item := &req.Input.Items[i]
		parts := item.Content
		partsField := "content"
		if item.Type == "function_call_output" || item.Type == "custom_tool_call_output" {
			parts = item.Output.Parts
			partsField = "output"
		} else if item.Type != "" && item.Type != "message" {
			continue
		}
		allowed, roleRestricted := responsesRoleContentTypes[item.Role]
		for j, part := range parts {
			// Reject files because their payload cannot be forwarded.
			if part.Type == "input_file" {
				return &requestFieldError{
					Field:   "input.content.type",
					Message: "Currently not support input_file.",
				}
			}
			if roleRestricted && part.Type != "" && !slices.Contains(allowed, part.Type) {
				return &requestFieldError{
					Field:   "input.content.type",
					Message: fmt.Sprintf("Invalid content type: %s. Supported types for %s role are: %s.", part.Type, item.Role, singleQuotedList(allowed)),
				}
			}
			if part.Type == "input_image" && part.ImageURL == "" {
				field := fmt.Sprintf("input[%d].%s[%d].image_url", i, partsField, j)
				return &requestFieldError{Field: field, Message: fmt.Sprintf("Missing required parameter: '%s'", field)}
			}
		}
	}
	return nil
}

// validateResponsesInputText distinguishes missing/null text from an explicit empty
// string before conversion merges text blocks. The result records a valid empty block.
func validateResponsesInputText(rawInput json.RawMessage) (bool, *requestFieldError) {
	rawInput = bytes.TrimSpace(rawInput)
	if len(rawInput) == 0 || rawInput[0] != '[' {
		return false, nil
	}
	var items []struct {
		Type    string          `json:"type"`
		Content json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(rawInput, &items); err != nil {
		return false, &requestFieldError{Field: "input", Message: jsonUnmarshalMessage(err)}
	}
	hasEmptyText := false
	for i, item := range items {
		if item.Type != "" && item.Type != "message" {
			continue
		}
		content := bytes.TrimSpace(item.Content)
		if len(content) == 0 || content[0] != '[' {
			continue
		}
		var parts []struct {
			Type string  `json:"type"`
			Text *string `json:"text"`
		}
		if err := json.Unmarshal(content, &parts); err != nil {
			return false, &requestFieldError{Field: fmt.Sprintf("input[%d].content", i), Message: jsonUnmarshalMessage(err)}
		}
		for j, part := range parts {
			if part.Type != "input_text" {
				continue
			}
			if part.Text == nil {
				field := fmt.Sprintf("input[%d].content[%d].text", i, j)
				return false, &requestFieldError{Field: field, Message: fmt.Sprintf("Missing required parameter: '%s'", field)}
			}
			hasEmptyText = hasEmptyText || *part.Text == ""
		}
	}
	return hasEmptyText, nil
}

// bodyHasMessagesField checks for a top-level Chat messages field.
func bodyHasMessagesField(rawBody []byte) bool {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(rawBody, &probe); err != nil {
		return false
	}
	_, ok := probe["messages"]
	return ok
}

func singleQuotedList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = "'" + v + "'"
	}
	return strings.Join(quoted, ", ")
}

// isValidReasoningEffort checks the supported wire values.
func isValidReasoningEffort(effort string) bool {
	switch effort {
	case "none", "minimal", "low", "medium", "high", "xhigh", "max":
		return true
	}
	return false
}

// responsesInputIsEmpty requires input beyond instructions.
// Tool items count as input; messages require non-empty text or an image.
func responsesInputIsEmpty(req *responseapi.ResponsesRequest) bool {
	if req.Input.IsString() {
		return req.Input.StringVal == nil || strings.TrimSpace(*req.Input.StringVal) == ""
	}
	if req.Input.HasItems() {
		for i := range req.Input.Items {
			item := &req.Input.Items[i]
			if item.Type != "" && item.Type != "message" {
				return false
			}
			for _, part := range item.Content {
				if strings.TrimSpace(part.Text) != "" || part.ImageURL != "" {
					return false
				}
				// Leave unsupported typed parts to content validation, not the empty-input check.
				if part.Type != "" && part.Type != "input_text" {
					return false
				}
			}
		}
		return true
	}
	return true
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
