package responseapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

func strPtr(s string) *string { return &s }

func strOutput(s string) ResponsesToolOutput { return ResponsesToolOutput{StringVal: strPtr(s)} }

func stringInput(s string) ResponsesInput {
	return ResponsesInput{StringVal: strPtr(s), Raw: []byte(`"` + s + `"`)}
}

func TestRequestToSDKStringInput(t *testing.T) {
	req := &ResponsesRequest{
		Model:        "gpt-4o",
		Instructions: "You are a helpful assistant.",
	}
	req.Input = stringInput("Hello, world!")

	result := RequestToSDK(req)

	if len(result.Messages) != 2 {
		t.Fatalf("messages count = %d, want 2", len(result.Messages))
	}
	if result.Messages[0].Role != "system" || result.Messages[0].Content != "You are a helpful assistant." {
		t.Errorf("system message wrong: %+v", result.Messages[0])
	}
	if result.Messages[1].Role != "user" || result.Messages[1].Content != "Hello, world!" {
		t.Errorf("user message wrong: %+v", result.Messages[1])
	}
}

func TestRequestToSDKArrayInputWithFunctionCall(t *testing.T) {
	items := []ResponsesInputItem{
		{Type: "message", Role: "user", Content: []ResponsesContentPart{{Type: "input_text", Text: "What's the weather?"}}},
		{Type: "function_call", CallID: "call_1", Name: "get_weather", Arguments: `{"city":"Paris"}`},
		{Type: "function_call_output", CallID: "call_1", Output: strOutput("Sunny, 22C")},
	}
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = ResponsesInput{Items: items}

	result := RequestToSDK(req)

	if len(result.Messages) != 3 {
		t.Fatalf("messages count = %d, want 3", len(result.Messages))
	}

	if result.Messages[0].Role != "user" {
		t.Errorf("msg[0] role = %q, want user", result.Messages[0].Role)
	}

	if result.Messages[1].Role != "assistant" {
		t.Errorf("msg[1] role = %q, want assistant", result.Messages[1].Role)
	}
	if len(result.Messages[1].ToolCalls) != 1 {
		t.Fatalf("tool_calls count = %d, want 1", len(result.Messages[1].ToolCalls))
	}
	if result.Messages[1].ToolCalls[0].Function.Name != "get_weather" {
		t.Errorf("tool call name = %q, want get_weather", result.Messages[1].ToolCalls[0].Function.Name)
	}

	if result.Messages[2].Role != "tool" {
		t.Errorf("msg[2] role = %q, want tool", result.Messages[2].Role)
	}
	if result.Messages[2].ToolCallID != "call_1" {
		t.Errorf("tool_call_id = %q, want call_1", result.Messages[2].ToolCallID)
	}
}

func TestRequestToSDKArrayFunctionCallOutput(t *testing.T) {
	items := []ResponsesInputItem{
		{Type: "function_call", CallID: "call_1", Name: "echo", Arguments: `{"text":"hi"}`},
		{Type: "function_call_output", CallID: "call_1", Output: ResponsesToolOutput{
			Parts: []ResponsesContentPart{{Type: "input_text", Text: "echo: hi"}},
		}},
	}
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = ResponsesInput{Items: items}

	result := RequestToSDK(req)

	if len(result.Messages) != 2 {
		t.Fatalf("messages count = %d, want 2", len(result.Messages))
	}
	tool := result.Messages[1]
	if tool.Role != "tool" || tool.ToolCallID != "call_1" {
		t.Fatalf("tool message wrong: %+v", tool)
	}
	if tool.Content != "" {
		t.Errorf("array output must use ContentParts, got Content = %q", tool.Content)
	}
	if len(tool.ContentParts) != 1 || tool.ContentParts[0].Type != "text" || tool.ContentParts[0].Text != "echo: hi" {
		t.Errorf("content parts wrong: %+v", tool.ContentParts)
	}
}

func TestRequestToSDKArrayFunctionCallOutputWithImage(t *testing.T) {
	items := []ResponsesInputItem{
		{Type: "function_call_output", CallID: "call_1", Output: ResponsesToolOutput{
			Parts: []ResponsesContentPart{
				{Type: "input_text", Text: "screenshot:"},
				{Type: "input_image", ImageURL: "data:image/png;base64,aGVsbG8="},
			},
		}},
	}
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = ResponsesInput{Items: items}

	result := RequestToSDK(req)

	if len(result.Messages) != 1 {
		t.Fatalf("messages count = %d, want 1", len(result.Messages))
	}
	tool := result.Messages[0]
	if len(tool.ContentParts) != 2 {
		t.Fatalf("content parts count = %d, want 2", len(tool.ContentParts))
	}
	if tool.ContentParts[0].Type != "text" || tool.ContentParts[0].Text != "screenshot:" {
		t.Errorf("part[0] wrong: %+v", tool.ContentParts[0])
	}
	if tool.ContentParts[1].Type != "image_url" || tool.ContentParts[1].ImageURL == nil ||
		tool.ContentParts[1].ImageURL.URL != "data:image/png;base64,aGVsbG8=" {
		t.Errorf("part[1] wrong: %+v", tool.ContentParts[1])
	}
}

func TestRequestToSDKSkipsEmptyReasoningItems(t *testing.T) {
	items := []ResponsesInputItem{
		{Type: "message", Role: "user", Content: []ResponsesContentPart{{Type: "input_text", Text: "hi"}}},
		{Type: "reasoning", ID: "rs_1"},
		{Type: "message", Role: "assistant", Content: []ResponsesContentPart{{Type: "output_text", Text: "hello"}}},
	}
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = ResponsesInput{Items: items}

	result := RequestToSDK(req)

	if len(result.Messages) != 2 {
		t.Fatalf("messages count = %d, want 2 (reasoning item skipped)", len(result.Messages))
	}
	for i, m := range result.Messages {
		if m.Role != "user" && m.Role != "assistant" {
			t.Errorf("msg[%d] role = %q, reasoning item leaked into chat messages", i, m.Role)
		}
	}
}

func TestRequestToSDKDeveloperRoleBecomesSystem(t *testing.T) {
	items := []ResponsesInputItem{
		{Type: "message", Role: "developer", Content: []ResponsesContentPart{{Type: "input_text", Text: "Be terse."}}},
		{Type: "message", Role: "user", Content: []ResponsesContentPart{{Type: "input_text", Text: "hi"}}},
	}
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = ResponsesInput{Items: items}

	result := RequestToSDK(req)

	if len(result.Messages) != 2 {
		t.Fatalf("messages count = %d, want 2", len(result.Messages))
	}
	if result.Messages[0].Role != "system" || result.Messages[0].Content != "Be terse." {
		t.Errorf("developer message should map to system role, got %+v", result.Messages[0])
	}
}

func TestRequestToSDKNamespaceTool(t *testing.T) {
	namespaceTool := ResponsesTool{
		Type: "namespace",
		Name: "shell",
		Tools: []ResponsesTool{
			{Type: "function", Function: &ResponsesToolFunction{Name: "exec", Description: "Execute a command"}},
		},
	}
	req := &ResponsesRequest{
		Model: "gpt-4o",
		Tools: []ResponsesTool{namespaceTool},
	}
	req.Input = stringInput("run ls")

	result := RequestToSDK(req)

	if len(result.Tools) != 1 {
		t.Fatalf("tools count = %d, want 1", len(result.Tools))
	}
	if result.Tools[0].Function.Name != "shell__exec" {
		t.Errorf("tool name = %q, want shell__exec", result.Tools[0].Function.Name)
	}
}

func TestRequestToSDKCustomTool(t *testing.T) {
	customTool := ResponsesTool{
		Type:        "custom",
		Name:        "my_tool",
		Description: "A custom Codex tool.",
	}
	req := &ResponsesRequest{
		Model: "gpt-4o",
		Tools: []ResponsesTool{customTool},
	}
	req.Input = stringInput("use my_tool")

	result := RequestToSDK(req)

	if len(result.Tools) != 1 {
		t.Fatalf("tools count = %d, want 1", len(result.Tools))
	}
	if result.Tools[0].Function.Name != "my_tool" {
		t.Errorf("tool name = %q, want my_tool", result.Tools[0].Function.Name)
	}

	props, ok := result.Tools[0].Function.Parameters["properties"].(map[string]interface{})
	if !ok {
		t.Fatal("missing properties in params")
	}
	if _, ok := props["input"]; !ok {
		t.Error("custom tool params missing 'input' field")
	}
}

func TestRequestToSDKStreamOptionsIncludeUsage(t *testing.T) {
	stream := true
	req := &ResponsesRequest{Model: "gpt-4o", Stream: &stream}
	req.Input = stringInput("hi")

	result := RequestToSDK(req)
	if !result.Stream || result.StreamOptions == nil || !result.StreamOptions.IncludeUsage {
		t.Error("stream_options.include_usage not set when stream=true")
	}

	notStream := false
	req.Stream = &notStream
	result = RequestToSDK(req)
	if result.Stream || result.StreamOptions != nil {
		t.Error("stream_options should be nil when stream=false")
	}
}

func TestRequestToSDKPreservesMaxOutputTokens(t *testing.T) {
	// Validation decides whether a value is supported; conversion does not drop it.
	for _, value := range []int{0, 256} {
		got := RequestToSDK(&ResponsesRequest{MaxOutputTokens: &value})
		assert.Same(t, &value, got.MaxTokens)
	}
}

func TestRequestToSDKThinkingParameters(t *testing.T) {
	req := &ResponsesRequest{Model: "deepseek-r1"}
	req.Input = stringInput("hi")

	result := RequestToSDK(req)
	if result.ReasoningEffort != nil || result.ChatTemplateKwargs != nil {
		t.Errorf("thinking params should be unset by default, got effort=%v kwargs=%v", result.ReasoningEffort, result.ChatTemplateKwargs)
	}

	enable := true
	req.EnableThinking = &enable
	result = RequestToSDK(req)
	if v, ok := result.ChatTemplateKwargs["enable_thinking"].(bool); !ok || !v {
		t.Errorf("chat_template_kwargs.enable_thinking = %v, want true", result.ChatTemplateKwargs["enable_thinking"])
	}

	req.Reasoning = &ResponsesReasoning{Effort: "high"}
	result = RequestToSDK(req)
	if result.ReasoningEffort == nil || *result.ReasoningEffort != "high" {
		t.Errorf("reasoning_effort = %v, want high", result.ReasoningEffort)
	}

	budget := 1024
	req.ThinkingBudget = &budget
	result = RequestToSDK(req)
	if result.ThinkingTokenBudget == nil || *result.ThinkingTokenBudget != 1024 {
		t.Errorf("thinking_token_budget = %v, want 1024", result.ThinkingTokenBudget)
	}
}

func TestRequestToSDKPreservesReasoningEffort(t *testing.T) {
	// The protocol adapter does not substitute model-specific effort tiers.
	for _, effort := range []string{"none", "minimal", "low", "medium", "high", "xhigh", "max"} {
		req := &ResponsesRequest{Input: stringInput("hi"), Reasoning: &ResponsesReasoning{Effort: effort}}
		got := RequestToSDK(req)
		require.NotNil(t, got.ReasoningEffort)
		assert.Equal(t, effort, *got.ReasoningEffort)
	}
}

func TestRequestToSDKToolChoiceStringAndObject(t *testing.T) {
	// Preserve automatic and named choices when tools are available.
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("hi")

	namespaceTool := ResponsesTool{
		Type: "namespace",
		Name: "shell",
		Tools: []ResponsesTool{
			{Type: "function", Function: &ResponsesToolFunction{Name: "exec"}},
		},
	}
	req.Tools = []ResponsesTool{namespaceTool}
	req.ToolChoice = ResponsesToolChoice{Str: "auto"}
	assert.Equal(t, `"auto"`, string(RequestToSDK(req).ToolChoice))
	req.ToolChoice = ResponsesToolChoice{Obj: &ResponsesToolChoiceObj{Type: "function", Name: "exec", Namespace: "shell"}}
	assert.JSONEq(t, `{"function":{"name":"shell__exec"},"type":"function"}`, string(RequestToSDK(req).ToolChoice))
}

func TestRequestToSDKToolChoiceWithoutTools(t *testing.T) {
	// Omit only automatic selection without converted tools; preserve explicit constraints.
	cases := []struct {
		name, body, wantChoice string
		wantTools              int
	}{
		{"omitted tools", `{"tool_choice":"auto"}`, "", 0},
		{"empty tools", `{"tools":[],"tool_choice":"auto"}`, "", 0},
		{"filtered search", `{"tools":[{"type":"web_search"}],"tool_choice":"auto"}`, "", 0},
		{"empty namespace", `{"tools":[{"type":"namespace","name":"files","tools":[]}],"tool_choice":"auto"}`, "", 0},
		{"remaining function", `{"tools":[{"type":"web_search"},{"type":"function","name":"read"}],"tool_choice":"auto"}`, `"auto"`, 1},
		{"discovered function", `{"input":[{"type":"tool_search_output","execution":"client","tools":[{"type":"function","name":"read"}]}],"tool_choice":"auto"}`, `"auto"`, 1},
		{"none", `{"tool_choice":"none"}`, `"none"`, 0},
		{"required", `{"tool_choice":"required"}`, `"required"`, 0},
		{"named missing function", `{"tool_choice":{"type":"function","name":"missing"}}`, `{"function":{"name":"missing"},"type":"function"}`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var req ResponsesRequest
			require.NoError(t, json.Unmarshal([]byte(tc.body), &req))
			got := RequestToSDK(&req)
			assert.Len(t, got.Tools, tc.wantTools)
			assert.Equal(t, tc.wantChoice, string(got.ToolChoice))
		})
	}
}

func TestRequestToSDKFunctionToolNullParameters(t *testing.T) {
	// An omitted or null schema remains unset, as in Chat.
	req := parseRequest(t, `{"input":"hi","tools":[{"type":"function","name":"f","parameters":null}]}`)
	got := RequestToSDK(&req)
	require.Len(t, got.Tools, 1)
	assert.Nil(t, got.Tools[0].Function.Parameters)
}

func TestRequestToSDKDoesNotInventFunctionName(t *testing.T) {
	// A call ID identifies an invocation and must never become a function name.
	req := parseRequest(t, `{"input":[{"type":"function_call","call_id":"c1","name":"","arguments":"{}"}]}`)
	got := RequestToSDK(&req)
	require.Len(t, got.Messages, 1)
	require.Len(t, got.Messages[0].ToolCalls, 1)
	assert.Empty(t, got.Messages[0].ToolCalls[0].Function.Name)
	assert.Equal(t, "c1", got.Messages[0].ToolCalls[0].ID)
}

func TestRequestToSDKSupportedChatOptions(t *testing.T) {
	// Preserve Chat capabilities while changing only Responses envelopes.
	req := parseRequest(t, `{"input":"Return JSON","parallel_tool_calls":false,"include":["reasoning.encrypted_content","message.output_text.logprobs"],"top_logprobs":2,"text":{"format":{"type":"json_schema","name":"answer","strict":true,"schema":{"type":"object","properties":{"answer":{"type":"string"}}}}}}`)
	got := RequestToSDK(&req)
	require.NotNil(t, got.ParallelToolCalls)
	assert.False(t, *got.ParallelToolCalls)
	require.NotNil(t, got.Logprobs)
	assert.True(t, *got.Logprobs)
	assert.Equal(t, 2, *got.TopLogprobs)
	assert.JSONEq(t, `{"type":"json_schema","json_schema":{"name":"answer","strict":true,"schema":{"type":"object","properties":{"answer":{"type":"string"}}}}}`, string(got.ResponseFormat))
	for _, format := range []string{`{"type":"text"}`, `{"type":"json_object"}`} {
		req.Text.Format = json.RawMessage(format)
		assert.JSONEq(t, format, string(RequestToSDK(&req).ResponseFormat))
	}
}

func TestRequestToSDKReasoningHistoryRoundTrip(t *testing.T) {
	// Attach replayed reasoning to the following assistant call, never the user.
	original := ResponseFromCompletion(&sdk.ChatCompletion{ReasoningContent: "Check the file first", ToolCalls: []sdk.ToolCall{{ID: "call_1", Type: "function", Function: sdk.FunctionCall{Name: "read", Arguments: `{"path":"a"}`}}}}, "r", "m", nil, nil)
	raw, err := json.Marshal(original.Output)
	require.NoError(t, err)
	var input ResponsesInput
	require.NoError(t, json.Unmarshal(raw, &input))
	input.Items = append(input.Items, ResponsesInputItem{Type: "function_call_output", CallID: "call_1", Output: strOutput("file contents")})
	got := RequestToSDK(&ResponsesRequest{Input: input})
	require.Len(t, got.Messages, 2)
	assert.Equal(t, "Check the file first", got.Messages[0].ReasoningContent)
	assert.Equal(t, "read", got.Messages[0].ToolCalls[0].Function.Name)
	assert.Empty(t, got.Messages[1].ReasoningContent)
	assert.Equal(t, "call_1", got.Messages[1].ToolCallID)
}

func TestRequestToSDKParallelToolHistoryRoundTrip(t *testing.T) {
	// Replaying our own output must reconstruct one assistant tool-call turn.
	calls := []sdk.ToolCall{
		{ID: "call_1", Type: "function", Function: sdk.FunctionCall{Name: "read", Arguments: `{ "id": 9007199254740993 }`}},
		{ID: "call_2", Type: "function", Function: sdk.FunctionCall{Name: "list", Arguments: `{partial`}},
	}
	original := ResponseFromCompletion(&sdk.ChatCompletion{
		ReasoningContent: "Check both files", Content: "Reading files now.", ToolCalls: calls,
	}, "r", "m", nil, nil)
	raw, err := json.Marshal(original.Output)
	require.NoError(t, err)
	var input ResponsesInput
	require.NoError(t, json.Unmarshal(raw, &input))
	// Parallel outputs may finish in a different order than the calls.
	input.Items = append(input.Items,
		ResponsesInputItem{Type: "function_call_output", CallID: "call_2", Output: strOutput("file list")},
		ResponsesInputItem{Type: "function_call_output", CallID: "call_1", Output: strOutput("file contents")},
	)
	got := RequestToSDK(&ResponsesRequest{Input: input})
	require.Len(t, got.Messages, 3)
	assert.Equal(t, "assistant", got.Messages[0].Role)
	assert.Equal(t, "Reading files now.", got.Messages[0].Content)
	assert.Equal(t, "Check both files", got.Messages[0].ReasoningContent)
	assert.Equal(t, calls, got.Messages[0].ToolCalls)
	assert.Equal(t, "tool", got.Messages[1].Role)
	assert.Equal(t, "call_2", got.Messages[1].ToolCallID)
	assert.Equal(t, "file list", got.Messages[1].Content)
	assert.Equal(t, "tool", got.Messages[2].Role)
	assert.Equal(t, "call_1", got.Messages[2].ToolCallID)
	assert.Equal(t, "file contents", got.Messages[2].Content)
	// parallel_tool_calls limits future generation, not replayed history.
	parallel := false
	assert.Equal(t, got.Messages, RequestToSDK(&ResponsesRequest{Input: input, ParallelToolCalls: &parallel}).Messages)
}

func TestRequestToSDKToolTurnBoundaries(t *testing.T) {
	req := parseRequest(t, `{"input":[
		{"type":"message","role":"user","content":"start"},
		{"type":"function_call","call_id":"c1","name":"read","arguments":"{}"},
		{"type":"reasoning","summary":[{"type":"summary_text","text":"check more"}]},
		{"type":"message","role":"assistant","content":"also list"},
		{"type":"custom_tool_call","call_id":"c2","name":"shell","input":"ls"},
		{"type":"reasoning","summary":[{"type":"summary_text","text":"before outputs"}]},
		{"type":"function_call_output","call_id":"c1","output":"read result"},
		{"type":"custom_tool_call_output","call_id":"c2","output":"shell result"},
		{"type":"message","role":"assistant","content":"done"},
		{"type":"message","role":"user","content":"next"},
		{"type":"tool_search_call","execution":"client","call_id":"c3","arguments":{"query":"files"}},
		{"type":"tool_search_output","execution":"client","call_id":"c3","tools":[]}
	]}`)
	got := RequestToSDK(&req)
	require.Len(t, got.Messages, 8)
	assert.Equal(t, "user", got.Messages[0].Role)
	assert.Equal(t, "assistant", got.Messages[1].Role)
	assert.Equal(t, "also list", got.Messages[1].Content)
	assert.Equal(t, "check more\n\nbefore outputs", got.Messages[1].ReasoningContent)
	require.Len(t, got.Messages[1].ToolCalls, 2)
	assert.Equal(t, "c1", got.Messages[1].ToolCalls[0].ID)
	assert.Equal(t, "c2", got.Messages[1].ToolCalls[1].ID)
	assert.JSONEq(t, `{"input":"ls"}`, got.Messages[1].ToolCalls[1].Function.Arguments)
	assert.Equal(t, "c1", got.Messages[2].ToolCallID)
	assert.Equal(t, "c2", got.Messages[3].ToolCallID)
	assert.Equal(t, "done", got.Messages[4].Content)
	assert.Empty(t, got.Messages[4].ToolCalls)
	assert.Equal(t, "user", got.Messages[5].Role)
	require.Len(t, got.Messages[6].ToolCalls, 1)
	assert.Equal(t, "c3", got.Messages[6].ToolCalls[0].ID)
	assert.Equal(t, "c3", got.Messages[7].ToolCallID)
	// Conversion must not mutate the caller's reusable history.
	assert.Equal(t, got.Messages, RequestToSDK(&req).Messages)
}

func TestRequestToSDKMergesAssistantItemsOnlyInToolTurns(t *testing.T) {
	req := parseRequest(t, `{"input":[
		{"type":"reasoning","summary":[{"type":"summary_text","text":"first plan"}]},
		{"role":"assistant","content":"first text"},
		{"type":"reasoning","summary":[{"type":"summary_text","text":"second plan"}]},
		{"role":"assistant","content":"second text"},
		{"type":"function_call","call_id":"c1","name":"read","arguments":"{}"},
		{"type":"function_call_output","call_id":"c1","output":null},
		{"role":"assistant","content":"answer part 1"},
		{"role":"assistant","content":"answer part 2"}
	]}`)
	got := RequestToSDK(&req)
	require.Len(t, got.Messages, 4)
	assert.Equal(t, "first text\n\nsecond text", got.Messages[0].Content)
	assert.Equal(t, "first plan\n\nsecond plan", got.Messages[0].ReasoningContent)
	require.Len(t, got.Messages[0].ToolCalls, 1)
	assert.Equal(t, "c1", got.Messages[0].ToolCalls[0].ID)
	assert.Equal(t, "tool", got.Messages[1].Role)
	assert.Empty(t, got.Messages[1].Content, "an explicit empty result still completes the call")
	assert.Equal(t, "answer part 1", got.Messages[2].Content)
	assert.Equal(t, "answer part 2", got.Messages[3].Content)
}

func TestMergeAssistantToolTurnsPreservesHistoryAndInput(t *testing.T) {
	call := func(id string) sdk.Message {
		return sdk.Message{Role: "assistant", ToolCalls: []sdk.ToolCall{{ID: id, Type: "function", Function: sdk.FunctionCall{Name: "read", Arguments: `{ "id": 9007199254740993 }`}}}}
	}
	messages := []sdk.Message{
		{Role: "assistant", Content: "ordinary text 1"},
		{Role: "assistant", Content: "ordinary text 2"},
		{Role: "user", Content: "next turn"},
		{Role: "assistant", Content: "fetching", ReasoningContent: "plan"},
		call("a"), call("b"),
		{Role: "tool", ToolCallID: "b", ContentParts: []sdk.ContentPart{{Type: "text", Text: "B"}, {Type: "image_url", ImageURL: &sdk.ImageURL{URL: "data:image/png;base64,aGVsbG8="}}}},
		{Role: "tool", ToolCallID: "a", Content: "A"},
		{Role: "system", Content: "new rules"},
		call("c"),
		{Role: "tool", ToolCallID: "c", Content: "C"},
		{Role: "assistant", Content: "done"},
	}
	snapshot, err := json.Marshal(messages)
	require.NoError(t, err)
	got := mergeAssistantToolTurns(messages)
	require.Len(t, got, 10)
	assert.Equal(t, messages[:3], got[:3], "ordinary assistant histories must remain separate")
	require.Len(t, got[3].ToolCalls, 2)
	assert.Equal(t, "fetching", got[3].Content)
	assert.Equal(t, "plan", got[3].ReasoningContent)
	assert.Equal(t, messages[6:], got[4:], "tool outputs, system boundaries and subsequent turns must remain unchanged")
	after, err := json.Marshal(messages)
	require.NoError(t, err)
	assert.Equal(t, snapshot, after, "grouping must not modify its input")
	got[3].ToolCalls[0].Function.Arguments = "changed"
	assert.Equal(t, `{ "id": 9007199254740993 }`, messages[4].ToolCalls[0].Function.Arguments, "merged calls must not alias the input slice")
}

func TestRequestToSDKPreservesCachedPrefixWhenHistoryGrows(t *testing.T) {
	// Fill the SDK's affinity window before appending more tool turns. The
	// conversion must be deterministic and must never rewrite completed turns.
	longContext := strings.Repeat("Synthetic reference: keep each record and its original ordering unchanged.\n", 600)
	message := func(role, text string) ResponsesInputItem {
		return ResponsesInputItem{Role: role, Content: ResponsesContentList{{Type: "input_text", Text: text}}}
	}
	toolTurn := func(id string) []ResponsesInputItem {
		return []ResponsesInputItem{
			message("assistant", "First paragraph."), message("assistant", "Second paragraph."),
			{Type: "function_call", CallID: id + "_a", Name: "read", Arguments: `{ "id": 9007199254740993 }`},
			{Type: "function_call", CallID: id + "_b", Name: "list", Arguments: "{}"},
			{Type: "function_call_output", CallID: id + "_b", Output: strOutput("list result")},
			{Type: "function_call_output", CallID: id + "_a", Output: strOutput("read result")},
		}
	}
	for _, toolFirst := range []bool{false, true} {
		name := "long context before tools"
		items := []ResponsesInputItem{message("user", longContext)}
		if toolFirst {
			name = "tools before long context"
			items = []ResponsesInputItem{message("user", "Read the references.")}
		}
		t.Run(name, func(t *testing.T) {
			items = append(items, toolTurn("initial")...)
			if toolFirst {
				items = append(items, message("user", longContext))
			}
			items = append(items, message("user", "Continue."))
			req := &ResponsesRequest{Instructions: "Keep the reference unchanged.", Input: ResponsesInput{Items: items}, Tools: []ResponsesTool{
				{Type: "function", Name: "read", Parameters: map[string]interface{}{"type": "object"}},
				{Type: "function", Name: "list", Parameters: map[string]interface{}{"type": "object"}},
			}}
			initial := RequestToSDK(req)
			prefix, err := json.Marshal(initial.Messages)
			require.NoError(t, err)
			affinity := sdk.ResolveAffinity(nil, initial.Messages, initial.Tools, 0, 0)
			require.True(t, strings.HasPrefix(affinity, "auto:hash:"), "the test must use long-request affinity, not random routing")
			for _, id := range []string{"next_1", "next_2", "next_3"} {
				req.Input.Items = append(req.Input.Items, toolTurn(id)...)
				req.Input.Items = append(req.Input.Items, message("user", "Continue "+id))
				snapshot, err := json.Marshal(req)
				require.NoError(t, err)
				got := RequestToSDK(req)
				gotPrefix, err := json.Marshal(got.Messages[:len(initial.Messages)])
				require.NoError(t, err)
				assert.Equal(t, prefix, gotPrefix, "appending a tool turn must preserve the old serialized prefix byte for byte")
				assert.Equal(t, initial.Tools, got.Tools, "stable tool declarations must remain unchanged")
				assert.Equal(t, affinity, sdk.ResolveAffinity(nil, got.Messages, got.Tools, 0, 0), "appending history beyond the window must not change session affinity")
				assert.Equal(t, got.Messages, RequestToSDK(req).Messages, "replaying identical input must be deterministic")
				after, err := json.Marshal(req)
				require.NoError(t, err)
				assert.Equal(t, snapshot, after, "conversion must not mutate caller history")
			}
		})
	}
}

func parseRequest(t *testing.T, body string) ResponsesRequest {
	t.Helper()
	var req ResponsesRequest
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("unmarshal %s: %v", body, err)
	}
	return req
}

func TestRequestToSDKNullToolOutput(t *testing.T) {
	body := `{"model":"m","input":[{"type":"function_call_output","call_id":"c1","output":null}]}`
	req := parseRequest(t, body)
	if len(req.Input.Items) != 1 || req.Input.Items[0].Output.Text() != "" {
		t.Fatalf("output:null should decode to empty string, got %+v", req.Input.Items)
	}
	sdkReq := RequestToSDK(&req)
	if len(sdkReq.Messages) != 1 || sdkReq.Messages[0].Role != "tool" || sdkReq.Messages[0].Content != "" {
		t.Fatalf("unexpected sdk messages: %+v", sdkReq.Messages)
	}
}

func TestRequestToSDKPreservesArguments(t *testing.T) {
	// Arguments are opaque strings: decoding them would round large integer IDs.
	for _, arguments := range []string{`{ "id": 9007199254740993, "text": "\\u0041" }`, "", "null", "{partial"} {
		req := &ResponsesRequest{Input: ResponsesInput{Items: []ResponsesInputItem{{Type: "function_call", Name: "read", CallID: "c1", Arguments: arguments}}}}
		got := RequestToSDK(req)
		assert.Equal(t, arguments, got.Messages[0].ToolCalls[0].Function.Arguments)
	}
	zero := 0
	assert.Same(t, &zero, RequestToSDK(&ResponsesRequest{ThinkingBudget: &zero}).ThinkingTokenBudget)
}
