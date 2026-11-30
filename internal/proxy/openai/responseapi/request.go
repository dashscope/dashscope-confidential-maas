package responseapi

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// RequestToSDK converts a Responses request to an SDK Chat request.
func RequestToSDK(req *ResponsesRequest) *sdk.ChatCompletionRequest {
	tc := NewToolContextFromRequest(req)
	messages := []sdk.Message{}

	if req.Instructions != "" {
		messages = append(messages, sdk.Message{Role: "system", Content: req.Instructions})
	}

	if req.Input.IsString() && req.Input.StringVal != nil {
		messages = append(messages, sdk.Message{Role: "user", Content: *req.Input.StringVal})
	} else if req.Input.HasItems() {
		pendingReasoning := ""
		for i := range req.Input.Items {
			item := &req.Input.Items[i]
			if item.Type == "reasoning" {
				pendingReasoning += joinTextContent(item.Summary)
				if len(item.Summary) == 0 {
					pendingReasoning += joinTextContent(item.Content)
				}
				continue
			}
			msg := toSDKMessage(item, tc)
			if msg.Role == "assistant" {
				msg.ReasoningContent = pendingReasoning
				pendingReasoning = ""
			} else if pendingReasoning != "" {
				messages = append(messages, sdk.Message{Role: "assistant", ReasoningContent: pendingReasoning})
				pendingReasoning = ""
			}
			messages = append(messages, msg)
		}
		if pendingReasoning != "" {
			messages = append(messages, sdk.Message{Role: "assistant", ReasoningContent: pendingReasoning})
		}
	}

	result := &sdk.ChatCompletionRequest{Messages: mergeAssistantToolTurns(messages), ParallelToolCalls: req.ParallelToolCalls, Logprobs: req.Logprobs}
	if slices.Contains(req.Include, "message.output_text.logprobs") {
		enabled := true
		result.Logprobs = &enabled
	}
	if result.Logprobs != nil && *result.Logprobs {
		result.TopLogprobs = req.TopLogprobs
	}
	if req.Text != nil {
		result.ResponseFormat = responseFormatToChat(req.Text.Format)
	}

	if req.Stream != nil && *req.Stream {
		result.Stream = true
		result.StreamOptions = &sdk.StreamOptions{IncludeUsage: true}
	}
	if req.Temperature != nil {
		result.Temperature = req.Temperature
	}
	if req.TopP != nil {
		result.TopP = req.TopP
	}
	result.MaxTokens = req.MaxOutputTokens
	if req.Reasoning != nil && req.Reasoning.Effort != "" {
		result.ReasoningEffort = &req.Reasoning.Effort
	}
	if req.EnableThinking != nil {
		if result.ChatTemplateKwargs == nil {
			result.ChatTemplateKwargs = make(map[string]interface{}, 1)
		}
		result.ChatTemplateKwargs["enable_thinking"] = *req.EnableThinking
	}
	result.ThinkingTokenBudget = req.ThinkingBudget

	if tools := tc.Tools(); len(tools) > 0 {
		result.Tools = tools
		if choice := req.ToolChoice.Obj; choice != nil && choice.Type == "allowed_tools" {
			result.Tools = nil
			for _, tool := range tools {
				for _, allowed := range choice.Tools {
					name, mapped := tc.ChatNameForToolChoice(&allowed)
					if mapped && tool.Function.Name == name {
						result.Tools = append(result.Tools, tool)
						break
					}
				}
			}
		}
	}
	result.ToolChoice = toSDKToolChoice(&req.ToolChoice, tc)
	if len(result.Tools) == 0 && string(result.ToolChoice) == `"auto"` {
		result.ToolChoice = nil
	}

	return result
}

// Responses represents one assistant turn as separate reasoning, text and tool
// call items. Chat requires all parallel calls in one assistant message before
// their tool replies. Only merge adjacent assistant messages in a tool turn;
// never move calls or replies across a tool result, user or system boundary.
func mergeAssistantToolTurns(messages []sdk.Message) []sdk.Message {
	merged := make([]sdk.Message, 0, len(messages))
	for start := 0; start < len(messages); {
		end := start
		callCount := 0
		for end < len(messages) && messages[end].Role == "assistant" && len(messages[end].ContentParts) == 0 {
			callCount += len(messages[end].ToolCalls)
			end++
		}
		if end == start {
			merged = append(merged, messages[start])
			start++
			continue
		}
		if callCount == 0 || end == start+1 {
			merged = append(merged, messages[start:end]...)
		} else {
			turn := sdk.Message{Role: "assistant", ToolCalls: make([]sdk.ToolCall, 0, callCount)}
			var content, reasoning []string
			for _, message := range messages[start:end] {
				if message.Content != "" {
					content = append(content, message.Content)
				}
				if message.ReasoningContent != "" {
					reasoning = append(reasoning, message.ReasoningContent)
				}
				turn.ToolCalls = append(turn.ToolCalls, message.ToolCalls...)
			}
			// Preserve boundaries between distinct assistant messages, not chunks.
			turn.Content = strings.Join(content, "\n\n")
			turn.ReasoningContent = strings.Join(reasoning, "\n\n")
			merged = append(merged, turn)
		}
		start = end
	}
	return merged
}

func toSDKMessage(item *ResponsesInputItem, tc *ToolContext) sdk.Message {
	switch item.Type {
	case "function_call", "tool_search_call":
		name := tc.ChatNameForResponseFunction(item.Name, item.Namespace)
		if item.Type == "tool_search_call" {
			name = tc.searchName()
		}
		return sdk.Message{
			Role:    "assistant",
			Content: "",
			ToolCalls: []sdk.ToolCall{{
				ID:   item.CallID,
				Type: "function",
				Function: sdk.FunctionCall{
					Name:      name,
					Arguments: inputArguments(item.Arguments),
				},
			}},
		}

	case "custom_tool_call":
		return sdk.Message{
			Role:    "assistant",
			Content: "",
			ToolCalls: []sdk.ToolCall{{
				ID:   item.CallID,
				Type: "function",
				Function: sdk.FunctionCall{
					Name:      tc.customName(item.Name),
					Arguments: customToolCallArguments(item.Input),
				},
			}},
		}

	case "tool_search_output":
		result, _ := json.Marshal(map[string]interface{}{"tools": item.Tools})
		return sdk.Message{Role: "tool", ToolCallID: item.CallID, Content: string(result)}
	case "function_call_output", "custom_tool_call_output":
		msg := sdk.Message{
			Role:       "tool",
			ToolCallID: item.CallID,
			Content:    item.Output.Text(),
		}
		// Preserve array-form tool output as content parts.
		if len(item.Output.Parts) > 0 {
			msg.Content = ""
			msg.ContentParts = toSDKContentParts(item.Output.Parts)
		}
		return msg
	}

	role := item.Role
	if role == "developer" {
		role = "system"
	}
	msg := sdk.Message{Role: role}
	if hasImageContent(item.Content) {
		msg.ContentParts = toSDKContentParts(item.Content)
	} else {
		msg.Content = joinTextContent(item.Content)
	}
	return msg
}

func hasImageContent(content []ResponsesContentPart) bool {
	for _, part := range content {
		if part.Type == "input_image" {
			return true
		}
	}
	return false
}

func joinTextContent(content []ResponsesContentPart) string {
	var parts []string
	for _, part := range content {
		parts = append(parts, part.Text)
	}
	return strings.Join(parts, "")
}

func toSDKContentParts(content []ResponsesContentPart) []sdk.ContentPart {
	result := make([]sdk.ContentPart, 0, len(content))
	for _, part := range content {
		if part.Type == "input_image" {
			result = append(result, sdk.ContentPart{
				Type:     "image_url",
				ImageURL: &sdk.ImageURL{URL: part.ImageURL},
			})
		} else {
			result = append(result, sdk.ContentPart{
				Type: "text",
				Text: part.Text,
			})
		}
	}
	return result
}

func customToolCallArguments(input string) string {
	obj := map[string]string{customToolInputField: input}
	b, _ := json.Marshal(obj)
	return string(b)
}

// responseFormatToChat changes the json_schema envelope without changing the schema.
func responseFormatToChat(raw json.RawMessage) json.RawMessage {
	var format map[string]json.RawMessage
	if json.Unmarshal(raw, &format) != nil || string(format["type"]) != `"json_schema"` {
		return raw
	}
	delete(format, "type")
	schema, _ := json.Marshal(format)
	out, _ := json.Marshal(map[string]json.RawMessage{"type": json.RawMessage(`"json_schema"`), "json_schema": schema})
	return out
}

func inputArguments(value interface{}) string {
	if value == nil {
		return ""
	}
	if s, ok := value.(string); ok {
		return s
	}
	raw, _ := json.Marshal(value)
	return string(raw)
}
