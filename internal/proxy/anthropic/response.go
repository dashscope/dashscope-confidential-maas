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
	"log"
	"net/http"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// mapStopReason translates the backend OpenAI finish_reason into an Anthropic
// stop_reason. The backend may return "stop", "length", "tool_calls", or
// "function_call"; Anthropic expects "end_turn", "max_tokens", or "tool_use".

func mapStopReason(finishReason string, hasToolCalls bool) string {
	switch finishReason {
	case "length":
		return "max_tokens"
	case "tool_calls", "function_call":
		return "tool_use"
	default:
		if hasToolCalls {
			return "tool_use"
		}
		return "end_turn"
	}
}

func matchedStopSequence(raw json.RawMessage) *string {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil
	}
	return &value
}

func (h *handler) writeResponse(w http.ResponseWriter, completion *sdk.ChatCompletion, id, requestID, model string, toolChoiceNone bool) {
	toolCalls := ensureToolCallIDs(completion.ToolCalls)
	if toolChoiceNone {
		toolCalls = nil
	}

	content := make([]any, 0, 1+len(toolCalls))
	if completion.Content != "" {
		content = append(content, anthropicTextBlock{Type: "text", Text: completion.Content})
	}
	for _, tc := range toolCalls {
		var input map[string]any
		if tc.Function.Arguments != "" {
			// Tool arguments arrive as a JSON string; parse back into the
			// object shape Anthropic puts in tool_use.input.
			if err := json.Unmarshal([]byte(tc.Function.Arguments), &input); err != nil {
				log.Printf("[WARN] tool_call %s arguments are not valid JSON, surfacing empty input: %v", tc.ID, err)
			}
		}
		if input == nil {
			input = map[string]any{}
		}
		content = append(content, anthropicToolUseBlock{
			Type:  "tool_use",
			ID:    tc.ID,
			Name:  tc.Function.Name,
			Input: input,
		})
	}
	// When the model produced zero content, still emit a text block so the
	// content array isn't empty (matches Anthropic's behaviour on no-op
	// completions).
	if len(content) == 0 {
		content = append(content, anthropicTextBlock{Type: "text", Text: ""})
	}

	stopReason := mapStopReason(completion.FinishReason, len(toolCalls) > 0)
	stopSequence := matchedStopSequence(completion.MatchedStop)
	if completion.FinishReason == "stop" && len(toolCalls) == 0 && stopSequence != nil {
		stopReason = "stop_sequence"
	}

	// If the model produced reasoning content, emit it as a thinking block
	// at the beginning of the content array (matching Anthropic's format).
	reasoning := normalizedReasoning(completion)
	if reasoning != "" {
		thinkingBlock := map[string]any{
			"type":     "thinking",
			"thinking": reasoning,
		}
		content = append([]any{thinkingBlock}, content...)
	}

	resp := anthropicResponse{
		ID:           id,
		Type:         "message",
		Role:         "assistant",
		Content:      content,
		Model:        model,
		StopReason:   &stopReason,
		StopSequence: stopSequence,
		Usage:        mapAnthropicUsage(completion.Usage),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func normalizedReasoning(completion *sdk.ChatCompletion) string {
	if completion.ReasoningContent != "" {
		return completion.ReasoningContent
	}
	return completion.Reasoning
}
