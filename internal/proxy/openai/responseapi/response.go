package responseapi

import (
	"encoding/json"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

func finishReasonToStatus(finishReason string) string {
	switch finishReason {
	case "length", "max_tokens":
		return "incomplete"
	}
	return "completed"
}

// incompleteDetails follows the engine finish reason, not the usage count:
// a successful stop can coincide with the requested token budget.
func incompleteDetails(finishReason string) *ResponsesIncompleteDetails {
	if finishReasonToStatus(finishReason) == "incomplete" {
		return &ResponsesIncompleteDetails{Reason: "max_output_tokens"}
	}
	return nil
}

// reasoningOutputItem builds a completed reasoning output item carrying the
// reasoning text in summary so clients can replay it in subsequent input.
func reasoningOutputItem(id, text string) ResponsesOutputItem {
	return ResponsesOutputItem{
		Type:    "reasoning",
		ID:      id,
		Status:  "completed",
		Summary: []ResponsesContentPart{{Type: "summary_text", Text: text}},
	}
}

// ResponseFromCompletion builds a Responses result with normalized token logprobs.
func ResponseFromCompletion(completion *sdk.ChatCompletion, id, model string, req *ResponsesRequest, tokenLogprobs []interface{}) ResponsesResponse {
	tc := NewToolContextFromRequest(req)
	output := []ResponsesOutputItem{}
	outputText := ""

	reasoning := completion.ReasoningContent
	if reasoning == "" {
		reasoning = completion.Reasoning
	}
	if reasoning != "" {
		output = append(output, reasoningOutputItem(id+"_rs_0", reasoning))
	}

	if completion.Content != "" {
		outputText = completion.Content
		output = append(output, ResponsesOutputItem{
			Type:   "message",
			ID:     id + "_msg_0",
			Status: "completed",
			Role:   "assistant",
			Content: []ResponsesOutputContent{{
				Type:        "output_text",
				Text:        completion.Content,
				Annotations: []interface{}{},
				Logprobs:    tokenLogprobs,
			}},
		})
	}

	for i, call := range completion.ToolCalls {
		if req != nil && (req.ToolChoice.Str == "none" || (req.ParallelToolCalls != nil && !*req.ParallelToolCalls && i > 0)) {
			break
		}
		if !validSearchArguments(call.Function.Name, call.Function.Arguments, tc) {
			return ResponsesResponse{ID: id, Object: "response", CreatedAt: time.Now().Unix(), Model: model, Status: "failed", Output: output, Error: &ResponsesError{Type: "api_error", Code: "invalid_tool_arguments", Message: "tool_search arguments must be a JSON object"}}
		}
		output = append(output, toResponseToolCall(
			call.ID,
			call.Function.Name,
			call.Function.Arguments,
			tc,
			"completed",
		))
	}

	status := finishReasonToStatus(completion.FinishReason)
	details := incompleteDetails(completion.FinishReason)
	if details != nil {
		status = "incomplete"
	}

	result := ResponsesResponse{
		ID:                id,
		Object:            "response",
		CreatedAt:         time.Now().Unix(),
		Model:             model,
		Status:            status,
		Output:            output,
		Usage:             UsageFromSDK(&completion.Usage),
		IncompleteDetails: details,
		ServiceTier:       completion.ServiceTier,
	}
	if req != nil {
		result.Reasoning = req.Reasoning
		result.MaxOutputTokens = req.MaxOutputTokens
	}
	if outputText != "" {
		result.OutputText = outputText
	}
	return result
}

// UsageFromSDK converts Chat token counts and preserves zero-valued usage.
func UsageFromSDK(u *sdk.TokenUsage) *ResponsesUsage {
	if u == nil {
		return nil
	}
	inputDetails := make(map[string]interface{}, len(u.PromptTokensDetails)+len(u.InputTokensDetails))
	for k, v := range u.PromptTokensDetails {
		inputDetails[k] = v
	}
	for k, v := range u.InputTokensDetails {
		inputDetails[k] = v
	}
	outputDetails := make(map[string]interface{}, len(u.CompletionTokensDetails)+1)
	for k, v := range u.CompletionTokensDetails {
		outputDetails[k] = v
	}
	if u.ReasoningTokens != nil {
		if _, ok := outputDetails["reasoning_tokens"]; !ok {
			outputDetails["reasoning_tokens"] = *u.ReasoningTokens
		}
	}
	inputStats, inputModalities := splitTokenDetails(inputDetails)
	outputStats, _ := splitTokenDetails(outputDetails)
	xDetails := u.XDetails
	if len(xDetails) == 0 && (u.PromptTokens != 0 || u.CompletionTokens != 0 || u.TotalTokens != 0 || len(inputDetails) > 0 || len(outputDetails) > 0) {
		detail := map[string]interface{}{
			"input_tokens":   u.PromptTokens,
			"output_tokens":  u.CompletionTokens,
			"total_tokens":   u.TotalTokens,
			"x_billing_type": "response_api",
		}
		if len(inputModalities) > 0 {
			detail["input_tokens_details"] = inputModalities
		}
		if len(outputDetails) > 0 {
			detail["output_tokens_details"] = outputDetails
		}
		if len(inputStats) > 0 {
			detail["prompt_tokens_details"] = inputStats
		}
		if imageTokens, ok := inputModalities["image_tokens"]; ok {
			detail["image_tokens"] = imageTokens
		}
		xDetails = []map[string]interface{}{detail}
	}
	return &ResponsesUsage{
		InputTokens:         u.PromptTokens,
		OutputTokens:        u.CompletionTokens,
		TotalTokens:         u.TotalTokens,
		InputTokensDetails:  inputStats,
		OutputTokensDetails: outputStats,
		XDetails:            xDetails,
	}
}

func splitTokenDetails(details map[string]interface{}) (stats, modalities map[string]interface{}) {
	for key, value := range details {
		switch key {
		case "text_tokens", "image_tokens":
			if modalities == nil {
				modalities = make(map[string]interface{})
			}
			modalities[key] = value
		default:
			if stats == nil {
				stats = make(map[string]interface{})
			}
			stats[key] = value
		}
	}
	return stats, modalities
}

func validSearchArguments(name, args string, tc *ToolContext) bool {
	spec, ok := tc.Lookup(name)
	if !ok || spec.kind != toolKindToolSearch {
		return true
	}
	var object map[string]interface{}
	return json.Unmarshal([]byte(args), &object) == nil && object != nil
}
