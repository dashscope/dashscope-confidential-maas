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

package anthropic

import (
	"fmt"
	"log"

	"github.com/dashscope/dashscope-confidential-maas/internal/json"
)

var supportedMessagesRequestFields = map[string]struct{}{
	"model":            {},
	"messages":         {},
	"max_tokens":       {},
	"system":           {},
	"temperature":      {},
	"top_p":            {},
	"top_k":            {},
	"stop_sequences":   {},
	"stream":           {},
	"thinking":         {},
	"tools":            {},
	"tool_choice":      {},
	"reasoning_effort": {},
	"output_config":    {},
}

var unsupportedSemanticMessagesRequestFields = map[string]struct{}{
	"container":    {},
	"mcp_servers":  {},
	"top_logprobs": {},
}

var compatiblePlatformMessagesRequestFields = map[string]struct{}{
	"metadata":     {},
	"service_tier": {},
	// `extra_body` is a client-SDK convenience argument, not an Anthropic
	// Messages API server field. Some compatibility tests send the literal
	// object at the top level. Ignore it completely so it cannot override or
	// conflict with standard fields such as `thinking`.
	"extra_body": {},
	// Claude Code CLI emits these alongside the standard Anthropic fields:
	// `output_config` is a structured-output hint, `context_management` is
	// a context-window pruning policy. The cmaas proxy doesn't drive either
	// at this layer, so they're no-ops here.
	"custom":             {},
	"context_management": {},
}

type requestFieldError struct {
	Field   string
	Message string
}

func (e *requestFieldError) Error() string { return e.Message }

type anthropicOutputConfig struct {
	Effort string `json:"effort"`
	Format struct {
		Type   string          `json:"type"`
		Schema json.RawMessage `json:"schema"`
	} `json:"format"`
}

func parseOutputConfig(raw json.RawMessage) (anthropicOutputConfig, error) {
	var cfg anthropicOutputConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("output_config must be a valid object: %w", err)
	}
	return cfg, nil
}

// normalizeAnthropicEffort validates Anthropic's effort levels and converts
// xhigh to the equivalent maximum tier supported by the current SGLang
// OpenAI request schema.
func normalizeAnthropicEffort(value string, allowNone bool) (string, error) {
	switch value {
	case "":
		return "", nil
	case "low", "medium", "high", "max":
		return value, nil
	case "xhigh":
		return "max", nil
	case "none":
		if allowNone {
			return value, nil
		}
	}
	return "", fmt.Errorf("effort must be one of low, medium, high, xhigh, or max, got %q", value)
}

// validateOutputConfig checks output_config.effort, format.type and
// format.schema.type when the client provides an output_config field.
func validateOutputConfig(body []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil
	}
	oc, ok := fields["output_config"]
	if !ok || !hasJSONValue(oc) {
		return nil
	}
	cfg, err := parseOutputConfig(oc)
	if err != nil {
		return err
	}
	if _, err := normalizeAnthropicEffort(cfg.Effort, false); err != nil {
		return fmt.Errorf("invalid output_config.%w", err)
	}
	if cfg.Format.Type != "" && cfg.Format.Type != "json_schema" && cfg.Format.Type != "json_object" {
		return fmt.Errorf("unsupported output_config.format.type %q (must be json_schema or json_object)", cfg.Format.Type)
	}
	if hasJSONValue(cfg.Format.Schema) {
		var schema struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(cfg.Format.Schema, &schema); err == nil && schema.Type != "" && schema.Type != "object" {
			return fmt.Errorf("output_config.format.schema.type must be \"object\", got %q", schema.Type)
		}
	}
	return nil
}

// convertOutputConfigToResponseFormat translates a Claude Code output_config
// payload into the OpenAI response_format object the CMaaS backend
// (sglang/DashScope) understands, so structured-output requests actually
// constrain the model instead of being silently dropped.
func convertOutputConfigToResponseFormat(raw json.RawMessage) (json.RawMessage, error) {
	cfg, err := parseOutputConfig(raw)
	if err != nil {
		return nil, err
	}
	switch cfg.Format.Type {
	case "json_object":
		return json.Marshal(map[string]any{"type": "json_object"})
	case "json_schema":
		if !hasJSONValue(cfg.Format.Schema) {
			return nil, fmt.Errorf("output_config.format.schema is required when type is json_schema")
		}
		var schema struct {
			Title string `json:"title"`
		}
		name := "output"
		if err := json.Unmarshal(cfg.Format.Schema, &schema); err == nil && schema.Title != "" {
			name = schema.Title
		}
		return json.Marshal(map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   name,
				"schema": json.RawMessage(cfg.Format.Schema),
				"strict": false,
			},
		})
	case "":
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported output_config.format.type %q (must be json_schema or json_object)", cfg.Format.Type)
	}
}

func validateMessagesRequestFields(body []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	for field := range fields {
		if _, ok := supportedMessagesRequestFields[field]; ok {
			continue
		}
		if _, ok := compatiblePlatformMessagesRequestFields[field]; ok {
			log.Printf("[INFO] ignoring Anthropic platform field field=%s", field)
			continue
		}
		if _, ok := unsupportedSemanticMessagesRequestFields[field]; ok {
			return &requestFieldError{Field: field, Message: fmt.Sprintf("unsupported messages field %q", field)}
		}
		return &requestFieldError{Field: field, Message: fmt.Sprintf("unknown messages field %q", field)}
	}
	return nil
}
