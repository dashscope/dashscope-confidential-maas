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
	"model":          {},
	"messages":       {},
	"max_tokens":     {},
	"system":         {},
	"temperature":    {},
	"top_p":          {},
	"top_k":          {},
	"stop_sequences": {},
	"stream":         {},
	"thinking":       {},
	"tools":          {},
	"tool_choice":    {},
	"output_config":  {},
}

var compatiblePlatformMessagesRequestFields = map[string]struct{}{
	"container":     {},
	"diagnostics":   {},
	"inference_geo": {},
	"mcp_servers":   {},
	"metadata":      {},
	"output_format": {},
	"service_tier":  {},
	"speed":         {},
	"thread":        {},
	"top_logprobs":  {},
	// Claude Code requests server-side tool review here. No review verdict is produced.
	"safeguards": {},
	// `extra_body` is a client-SDK convenience argument, not an Anthropic
	// Messages API server field. Some compatibility tests send the literal
	// object at the top level. Ignore it completely so it cannot override or
	// conflict with standard fields such as `thinking`.
	"extra_body": {},
	// Messages clients set the reasoning tier through output_config.effort.
	"reasoning_effort":   {},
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
	Format *struct {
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

// validateOutputConfig checks output_config.effort and format.type.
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
	switch cfg.Effort {
	case "", "low", "medium", "high", "xhigh", "max":
	default:
		return fmt.Errorf("invalid output_config.effort must be one of low, medium, high, xhigh, or max, got %q", cfg.Effort)
	}
	if cfg.Format == nil {
		return nil
	}
	switch cfg.Format.Type {
	case "":
		return fmt.Errorf("output_config.format.type is required")
	case "text", "json_object", "json_schema":
		return nil
	default:
		return fmt.Errorf("unsupported output_config.format.type %q (must be text, json_object, or json_schema)", cfg.Format.Type)
	}
}

// convertOutputConfigToResponseFormat translates a Claude Code output_config
// payload into the OpenAI response_format object the CMaaS backend
// (sglang/DashScope) understands, so structured-output requests actually
// constrain the model instead of being silently dropped.
func convertOutputConfigToResponseFormat(cfg anthropicOutputConfig) (json.RawMessage, error) {
	if cfg.Format == nil {
		return nil, nil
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
	case "text":
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported output_config.format.type %q (must be text, json_object, or json_schema)", cfg.Format.Type)
	}
}

func validateMessagesRequestFields(body []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	for field, value := range fields {
		if _, ok := supportedMessagesRequestFields[field]; ok {
			continue
		}
		if _, ok := compatiblePlatformMessagesRequestFields[field]; ok {
			if field == "container" {
				var id string
				if err := json.Unmarshal(value, &id); err != nil {
					return &requestFieldError{Field: field, Message: "CMaaS does not support container configuration objects. Only string IDs and null are accepted and ignored."}
				}
			}
			log.Printf("[INFO] ignoring Anthropic platform field field=%s", field)
			continue
		}
		if field == "cache_control" {
			return &requestFieldError{Field: field, Message: fmt.Sprintf("unsupported messages field %q", field)}
		}
		return &requestFieldError{Field: field, Message: fmt.Sprintf("unknown messages field %q", field)}
	}
	return nil
}
