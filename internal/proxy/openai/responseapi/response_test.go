package responseapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

func TestResponseFromCompletionTextOnly(t *testing.T) {
	completion := &sdk.ChatCompletion{
		Content:      "Hello back!",
		FinishReason: "stop",
		Usage:        sdk.TokenUsage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
	}

	result := ResponseFromCompletion(completion, "chat_123", "gpt-4o", nil, nil)

	if result.ID != "chat_123" {
		t.Errorf("id = %q, want chat_123", result.ID)
	}
	if result.Model != "gpt-4o" {
		t.Errorf("model = %q, want gpt-4o", result.Model)
	}
	if result.Status != "completed" {
		t.Errorf("status = %q, want completed", result.Status)
	}
	if len(result.Output) != 1 {
		t.Fatalf("output count = %d, want 1", len(result.Output))
	}
	if result.Output[0].Type != "message" {
		t.Errorf("output[0] type = %q, want message", result.Output[0].Type)
	}
	if len(result.Output[0].Content) != 1 {
		t.Fatalf("content count = %d, want 1", len(result.Output[0].Content))
	}
	if result.Output[0].Content[0].Text != "Hello back!" {
		t.Errorf("content text = %q, want Hello back!", result.Output[0].Content[0].Text)
	}
	if result.Usage == nil || result.Usage.InputTokens != 10 || result.Usage.OutputTokens != 5 {
		t.Errorf("usage wrong: %+v", result.Usage)
	}
}

func TestResponseFromCompletionWithToolCalls(t *testing.T) {
	completion := &sdk.ChatCompletion{
		FinishReason: "tool_calls",
		ToolCalls: []sdk.ToolCall{{
			ID:   "call_abc",
			Type: "function",
			Function: sdk.FunctionCall{
				Name:      "get_weather",
				Arguments: `{"city":"Tokyo"}`,
			},
		}},
	}

	result := ResponseFromCompletion(completion, "chat_456", "gpt-4o", nil, nil)

	if len(result.Output) != 1 {
		t.Fatalf("output count = %d, want 1", len(result.Output))
	}
	if result.Output[0].Type != "function_call" {
		t.Errorf("output type = %q, want function_call", result.Output[0].Type)
	}
	if result.Output[0].Name != "get_weather" {
		t.Errorf("name = %q, want get_weather", result.Output[0].Name)
	}
	if result.Output[0].CallID != "call_abc" {
		t.Errorf("call_id = %q, want call_abc", result.Output[0].CallID)
	}
}

func TestResponseFromCompletionPreservesWhitespace(t *testing.T) {
	// Blank text is still model output, with or without reasoning and tools.
	for _, reasoning := range []string{"", "thinking"} {
		for _, tools := range []bool{false, true} {
			completion := &sdk.ChatCompletion{Content: " \n\t", ReasoningContent: reasoning, FinishReason: "stop"}
			if tools {
				completion.ToolCalls = []sdk.ToolCall{{ID: "c1", Function: sdk.FunctionCall{Name: "read", Arguments: ""}}}
			}
			got := ResponseFromCompletion(completion, "resp_1", "model", nil, nil)
			assert.Equal(t, completion.Content, got.OutputText)
			idx := 0
			if reasoning != "" {
				idx++
			}
			require.Greater(t, len(got.Output), idx)
			assert.Equal(t, completion.Content, got.Output[idx].Content[0].Text)
			if tools {
				assert.Equal(t, "", got.Output[idx+1].Arguments)
			}
		}
	}
}

func TestResponseFromCompletionContentWithSurroundingWhitespaceKept(t *testing.T) {
	completion := &sdk.ChatCompletion{
		Content:      "\n\nHello back!",
		FinishReason: "stop",
	}

	result := ResponseFromCompletion(completion, "chat_pad", "gpt-4o", nil, nil)

	if len(result.Output) != 1 {
		t.Fatalf("output count = %d, want 1", len(result.Output))
	}
	if result.Output[0].Type != "message" {
		t.Fatalf("output[0] type = %q, want message", result.Output[0].Type)
	}
	if result.Output[0].Content[0].Text != "\n\nHello back!" {
		t.Errorf("content text = %q, want %q", result.Output[0].Content[0].Text, "\n\nHello back!")
	}
	if result.OutputText != "\n\nHello back!" {
		t.Errorf("output_text = %q, want %q", result.OutputText, "\n\nHello back!")
	}
}

func TestResponseFromCompletionNamespaceToolCallRoundTrip(t *testing.T) {
	namespaceTool := ResponsesTool{
		Type: "namespace",
		Name: "shell",
		Tools: []ResponsesTool{
			{Type: "function", Function: &ResponsesToolFunction{Name: "exec", Description: "Execute"}},
		},
	}
	req := &ResponsesRequest{Tools: []ResponsesTool{namespaceTool}}
	req.Input = stringInput("test")

	completion := &sdk.ChatCompletion{
		FinishReason: "tool_calls",
		ToolCalls: []sdk.ToolCall{{
			ID:   "call_xyz",
			Type: "function",
			Function: sdk.FunctionCall{
				Name:      "shell__exec",
				Arguments: `{"command":"ls"}`,
			},
		}},
	}

	result := ResponseFromCompletion(completion, "chat_789", "gpt-4o", req, nil)

	if len(result.Output) != 1 {
		t.Fatalf("output count = %d, want 1", len(result.Output))
	}
	item := result.Output[0]
	if item.Type != "function_call" {
		t.Errorf("type = %q, want function_call", item.Type)
	}
	if item.Name != "exec" {
		t.Errorf("name = %q, want exec", item.Name)
	}
	if item.Namespace != "shell" {
		t.Errorf("namespace = %q, want shell", item.Namespace)
	}
}

func TestResponseFromCompletionFinishReasonLength(t *testing.T) {
	completion := &sdk.ChatCompletion{
		Content:      "truncated text...",
		FinishReason: "length",
	}

	result := ResponseFromCompletion(completion, "chat_len", "gpt-4o", nil, nil)
	if result.Status != "incomplete" {
		t.Errorf("status = %q, want incomplete", result.Status)
	}
	if result.IncompleteDetails == nil || result.IncompleteDetails.Reason != "max_output_tokens" {
		t.Errorf("incomplete_details = %+v, want {reason: max_output_tokens}", result.IncompleteDetails)
	}
}

func TestResponseFromCompletionUsageAtBudgetCompleted(t *testing.T) {
	maxTokens := 16
	completion := &sdk.ChatCompletion{
		Content:      "0123456789abcdef",
		FinishReason: "stop",
	}
	completion.Usage.CompletionTokens = 16

	result := ResponseFromCompletion(completion, "chat_budget", "gpt-4o", &ResponsesRequest{MaxOutputTokens: &maxTokens}, nil)
	if result.Status != "completed" {
		t.Errorf("status = %q, want completed", result.Status)
	}
	assert.Nil(t, result.IncompleteDetails)
}

func TestResponseFromCompletionUnderBudgetNoIncompleteDetails(t *testing.T) {
	maxTokens := 16
	completion := &sdk.ChatCompletion{
		Content:      "hi",
		FinishReason: "stop",
	}
	completion.Usage.CompletionTokens = 5

	result := ResponseFromCompletion(completion, "chat_ok", "gpt-4o", &ResponsesRequest{MaxOutputTokens: &maxTokens}, nil)
	if result.Status != "completed" {
		t.Errorf("status = %q, want completed", result.Status)
	}
	if result.IncompleteDetails != nil {
		t.Errorf("incomplete_details = %+v, want nil", result.IncompleteDetails)
	}
}

func TestResponseFromCompletionOutputTextField(t *testing.T) {
	completion := &sdk.ChatCompletion{
		Content:      "Hello there!",
		FinishReason: "stop",
	}

	result := ResponseFromCompletion(completion, "chat_text", "gpt-4o", nil, nil)
	if result.OutputText != "Hello there!" {
		t.Errorf("output_text = %q, want 'Hello there!'", result.OutputText)
	}
}

func TestResponseFromCompletionWithReasoningContent(t *testing.T) {
	completion := &sdk.ChatCompletion{
		Content:          "The answer.",
		ReasoningContent: "I thought about it deeply.",
		FinishReason:     "stop",
	}

	result := ResponseFromCompletion(completion, "chat_reasoning", "deepseek-reasoner", nil, nil)

	if len(result.Output) != 2 {
		t.Fatalf("output count = %d, want 2 (reasoning + message)", len(result.Output))
	}
	if result.Output[0].Type != "reasoning" {
		t.Errorf("output[0] type = %q, want reasoning", result.Output[0].Type)
	}
	if result.Output[1].Type != "message" {
		t.Errorf("output[1] type = %q, want message", result.Output[1].Type)
	}
}

func TestResponseFromCompletionReasoningFieldFallback(t *testing.T) {
	completion := &sdk.ChatCompletion{
		Content:      "The answer.",
		Reasoning:    "reasoning via legacy field",
		FinishReason: "stop",
	}

	result := ResponseFromCompletion(completion, "chat_reasoning2", "r1", nil, nil)
	if len(result.Output) != 2 || result.Output[0].Type != "reasoning" {
		t.Fatalf("expected reasoning item from Reasoning fallback field, got %+v", result.Output)
	}
}

func TestUsageFromSDKTokenDetails(t *testing.T) {
	reasoning := 3
	usage := &sdk.TokenUsage{
		PromptTokens:            10,
		CompletionTokens:        5,
		TotalTokens:             15,
		PromptTokensDetails:     map[string]interface{}{"cached_tokens": float64(7), "image_tokens": float64(20)},
		CompletionTokensDetails: map[string]interface{}{"reasoning_tokens": float64(3)},
		ReasoningTokens:         &reasoning,
	}

	got := UsageFromSDK(usage)
	if got == nil {
		t.Fatal("usage is nil")
	}
	if got.InputTokens != 10 || got.OutputTokens != 5 || got.TotalTokens != 15 {
		t.Errorf("usage = %+v, want {10 5 15}", got)
	}
	if got.InputTokensDetails["cached_tokens"] != float64(7) {
		t.Errorf("input_tokens_details.cached_tokens = %v, want 7", got.InputTokensDetails["cached_tokens"])
	}
	require.Len(t, got.XDetails, 1)
	inputDetails := got.XDetails[0]["input_tokens_details"].(map[string]interface{})
	assert.Equal(t, float64(20), inputDetails["image_tokens"])
	assert.Equal(t, "response_api", got.XDetails[0]["x_billing_type"])
	if got.OutputTokensDetails["reasoning_tokens"] != float64(3) {
		t.Errorf("output_tokens_details.reasoning_tokens = %v, want 3", got.OutputTokensDetails["reasoning_tokens"])
	}

	assert.Equal(t, &ResponsesUsage{}, UsageFromSDK(&sdk.TokenUsage{}))
	assert.Nil(t, UsageFromSDK(nil))
}

func TestUsageFromSDKCanonicalDetailsDoNotMutateSDK(t *testing.T) {
	u := &sdk.TokenUsage{
		PromptTokens:     600,
		CompletionTokens: 2,
		TotalTokens:      602,
		PromptTokensDetails: map[string]interface{}{
			"cached_tokens": 32,
			"image_tokens":  499,
		},
		InputTokensDetails: map[string]interface{}{
			"image_tokens": 500,
			"text_tokens":  100,
		},
		CompletionTokensDetails: map[string]interface{}{
			"text_tokens":      1,
			"reasoning_tokens": 1,
		},
	}
	before, err := json.Marshal(u)
	require.NoError(t, err)
	got := UsageFromSDK(u)
	require.Len(t, got.XDetails, 1)
	assert.Equal(t, map[string]interface{}{"cached_tokens": 32}, got.InputTokensDetails)
	assert.Equal(t, map[string]interface{}{"reasoning_tokens": 1}, got.OutputTokensDetails)
	assert.Equal(t, map[string]interface{}{"text_tokens": 100, "image_tokens": 500}, got.XDetails[0]["input_tokens_details"])
	assert.Equal(t, 500, got.XDetails[0]["image_tokens"])
	after, err := json.Marshal(u)
	require.NoError(t, err)
	assert.JSONEq(t, string(before), string(after))
}

// TestResponseFromCompletionReasoningTextAndToolCallAllPreserved checks all three output items.
func TestResponseFromCompletionReasoningTextAndToolCallAllPreserved(t *testing.T) {
	req := &ResponsesRequest{Model: "qwen3-max"}
	req.Input = stringInput("解析课件并总结")

	completion := &sdk.ChatCompletion{
		Content:          "我已经解析了《4.8 路由基础》课件。",
		ReasoningContent: "The user wants a summary",
		FinishReason:     "tool_calls",
		ToolCalls: []sdk.ToolCall{{
			ID:       "call_714047",
			Type:     "function",
			Function: sdk.FunctionCall{Name: "read_doc", Arguments: `{"path":"4.8.md"}`},
		}},
	}

	resp := ResponseFromCompletion(completion, "resp_714047", "qwen3-max", req, nil)
	if len(resp.Output) != 3 {
		types := make([]string, 0, len(resp.Output))
		for _, it := range resp.Output {
			types = append(types, it.Type)
		}
		t.Fatalf("output count = %d (%v), want 3", len(resp.Output), types)
	}
	if resp.Output[0].Type != "reasoning" || resp.Output[0].Summary[0].Text == "" {
		t.Errorf("output[0] = %+v, want reasoning with text", resp.Output[0])
	}
	if resp.Output[1].Type != "message" || resp.Output[1].Content[0].Text != completion.Content {
		t.Errorf("output[1] = %+v, want message with the original text", resp.Output[1])
	}
	if resp.Output[2].Type != "function_call" || resp.Output[2].Name != "read_doc" {
		t.Errorf("output[2] = %+v, want function_call read_doc", resp.Output[2])
	}
}

func TestResponseFromCompletionReasoningOptionsEcho(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"absent", `{"model":"m","input":"hi"}`, ``},
		{"empty_obj", `{"model":"m","input":"hi","reasoning":{}}`, `"reasoning":{}`},
		{"with_effort", `{"model":"m","input":"hi","reasoning":{"effort":"high"}}`, `"reasoning":{"effort":"high"}`},
	}
	for _, c := range cases {
		req := parseRequest(t, c.body)
		completion := &sdk.ChatCompletion{Content: "hello", FinishReason: "stop"}
		resp := ResponseFromCompletion(completion, "r1", "m", &req, nil)
		b, _ := json.Marshal(resp)
		got := string(b)
		if c.want == "" {
			if strings.Contains(got, `"reasoning"`) {
				t.Errorf("%s: reasoning should be omitted, got %s", c.name, got)
			}
		} else if !strings.Contains(got, c.want) {
			t.Errorf("%s: want %s in %s", c.name, c.want, got)
		}
	}
}

func TestResponseMaxOutputTokensEcho(t *testing.T) {
	// absent -> null; present -> value; both stream and non-stream
	var req ResponsesRequest
	if err := json.Unmarshal([]byte(`{"model":"m","input":"hi"}`), &req); err != nil {
		t.Fatal(err)
	}
	completion := &sdk.ChatCompletion{Content: "hello", FinishReason: "stop"}
	b, _ := json.Marshal(ResponseFromCompletion(completion, "r1", "m", &req, nil))
	if !strings.Contains(string(b), `"max_output_tokens":null`) {
		t.Errorf("absent: want max_output_tokens:null, got %s", b)
	}

	maxOut := 100
	req2 := ResponsesRequest{Model: "m", MaxOutputTokens: &maxOut}
	req2.Input = req.Input
	b2, _ := json.Marshal(ResponseFromCompletion(completion, "r2", "m", &req2, nil))
	if !strings.Contains(string(b2), `"max_output_tokens":100`) {
		t.Errorf("present: want max_output_tokens:100, got %s", b2)
	}

	// stream
	sc := NewChatStreamConverter("resp_test", "m", &req2)
	events := sc.OnStart()
	events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{Content: "hi"}, nil)...)
	sc.OnFinish("stop")
	events = append(events, sc.OnDone()...)
	var completed *ResponsesResponse
	created := false
	for _, e := range events {
		if e.Type == "response.created" && e.Response != nil && e.Response.MaxOutputTokens != nil && *e.Response.MaxOutputTokens == 100 {
			created = true
		}
		if e.Type == "response.completed" {
			completed = e.Response
		}
	}
	if !created {
		t.Error("response.created should echo max_output_tokens")
	}
	if completed == nil || completed.MaxOutputTokens == nil || *completed.MaxOutputTokens != 100 {
		t.Errorf("response.completed should echo 100, got %+v", completed)
	}
}

func TestUsageFromSDKPreservesDetailsWithZeroCounts(t *testing.T) {
	// Zero aggregate counts must not discard available token details.
	reasoning := 3
	got := UsageFromSDK(&sdk.TokenUsage{ReasoningTokens: &reasoning})
	require.NotNil(t, got)
	assert.Equal(t, 3, got.OutputTokensDetails["reasoning_tokens"])
}
