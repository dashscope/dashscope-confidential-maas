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
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// ---- Anthropic Messages API request / response types ----

type anthropicRequest struct {
	Model         string             `json:"model"`
	Messages      []anthropicMessage `json:"messages"`
	MaxTokens     int                `json:"max_tokens"`
	System        json.RawMessage    `json:"system,omitempty"`
	Temperature   *float64           `json:"temperature,omitempty"`
	TopP          *float64           `json:"top_p,omitempty"`
	TopK          *int               `json:"top_k,omitempty"`
	StopSequences []string           `json:"stop_sequences,omitempty"`
	Stream        bool               `json:"stream,omitempty"`
	Thinking      *anthropicThinking `json:"thinking,omitempty"`
	Tools         json.RawMessage    `json:"tools,omitempty"`
	ToolChoice    json.RawMessage    `json:"tool_choice,omitempty"`
	OutputConfig  json.RawMessage    `json:"output_config,omitempty"`
}

type anthropicThinking struct {
	Type         string `json:"type"`
	BudgetTokens *int   `json:"budget_tokens,omitempty"`
}

type anthropicMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type anthropicTextBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// anthropicToolUseBlock is emitted in the response content[] when the model
// invoked a tool. Input is a JSON object reconstructed from the upstream
// OpenAI-style tool_calls[].function.arguments (which is a JSON string).
type anthropicToolUseBlock struct {
	Type  string         `json:"type"`
	ID    string         `json:"id"`
	Name  string         `json:"name"`
	Input map[string]any `json:"input"`
}

type anthropicUsage struct {
	InputTokens              int            `json:"input_tokens"`
	OutputTokens             int            `json:"output_tokens"`
	CacheReadInputTokens     int            `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int            `json:"cache_creation_input_tokens"`
	PromptTokensDetails      map[string]any `json:"prompt_tokens_details,omitempty"`
	OutputTokensDetails      map[string]any `json:"output_tokens_details,omitempty"`
	ServiceTier              string         `json:"x_service_tier,omitempty"`
}

// anthropicCacheReadInputTokens maps the OpenAI-compatible prompt cache
// breakdown returned by vLLM onto Anthropic's cache-read usage field. The
// backend currently does not expose cache-creation tokens, so callers must
// leave CacheCreationInputTokens at zero rather than infer it.
func anthropicCacheReadInputTokens(details map[string]interface{}) int {
	value, ok := details["cached_tokens"]
	if !ok {
		return 0
	}

	var tokens int64
	switch v := value.(type) {
	case int:
		tokens = int64(v)
	case int64:
		tokens = v
	case float64:
		tokens = int64(v)
	case json.Number:
		parsed, err := v.Int64()
		if err != nil {
			return 0
		}
		tokens = parsed
	default:
		return 0
	}
	if tokens <= 0 {
		return 0
	}
	return int(tokens)
}

// Only the reserved token count is part of the Messages detail objects.
func provisionedTokenDetails(details map[string]any) map[string]any {
	if tokens := details["provisioned_tokens"]; tokens != nil {
		return map[string]any{"provisioned_tokens": tokens}
	}
	return nil
}

// mapAnthropicUsage converts the backend's OpenAI-compatible usage semantics
// to DashScope's Anthropic-compatible semantics. OpenAI prompt_tokens includes
// cached_tokens, while Anthropic reports cache reads separately from
// input_tokens. Explicit cache creation is not supported by this proxy.
func mapAnthropicUsage(completion *sdk.ChatCompletion) anthropicUsage {
	usage := completion.Usage
	cacheReadTokens := anthropicCacheReadInputTokens(usage.PromptTokensDetails)
	inputTokens := usage.PromptTokens - cacheReadTokens
	if inputTokens < 0 {
		inputTokens = 0
	}
	return anthropicUsage{
		InputTokens:          inputTokens,
		OutputTokens:         usage.CompletionTokens,
		CacheReadInputTokens: cacheReadTokens,
		PromptTokensDetails:  provisionedTokenDetails(usage.PromptTokensDetails),
		OutputTokensDetails:  provisionedTokenDetails(usage.CompletionTokensDetails),
		ServiceTier:          completion.ServiceTier,
	}
}

type anthropicResponse struct {
	ID               string         `json:"id"`
	Type             string         `json:"type"`
	Role             string         `json:"role"`
	Content          []any          `json:"content"`
	Model            string         `json:"model"`
	StopReason       *string        `json:"stop_reason"`
	StopSequence     *string        `json:"stop_sequence"`
	Usage            anthropicUsage `json:"usage"`
	ReasoningContent string         `json:"reasoning_content,omitempty"`
	RequestID        string         `json:"request_id,omitempty"`
}
