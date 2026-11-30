package responseapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

func TestToolParametersPreserved(t *testing.T) {
	// Preserve a schema without adding type, properties or required constraints.
	req := parseRequest(t, `{"input":"hi","tools":[{"type":"function","name":"read","parameters":{"additionalProperties":false}}]}`)
	got := RequestToSDK(&req)
	require.Len(t, got.Tools, 1)
	assert.Equal(t, map[string]interface{}{"additionalProperties": false}, got.Tools[0].Function.Parameters)
}

func TestCustomToolRoundTrip(t *testing.T) {
	customTool := ResponsesTool{Type: "custom", Name: "my_custom_tool"}
	req := &ResponsesRequest{
		Tools: []ResponsesTool{customTool},
	}
	req.Input = ResponsesInput{
		Items: []ResponsesInputItem{
			{Type: "custom_tool_call", CallID: "ctc_1", Name: "my_custom_tool", Input: "some input data"},
			{Type: "custom_tool_call_output", CallID: "ctc_1", Output: strOutput("result here")},
		},
	}

	result := RequestToSDK(req)

	if len(result.Messages) != 2 {
		t.Fatalf("messages count = %d, want 2", len(result.Messages))
	}

	if result.Messages[0].Role != "assistant" {
		t.Errorf("msg[0] role = %q, want assistant", result.Messages[0].Role)
	}
	if len(result.Messages[0].ToolCalls) != 1 {
		t.Fatalf("tool_calls count = %d, want 1", len(result.Messages[0].ToolCalls))
	}
	if result.Messages[0].ToolCalls[0].Function.Name != "my_custom_tool" {
		t.Errorf("tool name = %q, want my_custom_tool", result.Messages[0].ToolCalls[0].Function.Name)
	}

	var args map[string]interface{}
	if err := json.Unmarshal([]byte(result.Messages[0].ToolCalls[0].Function.Arguments), &args); err != nil {
		t.Fatalf("failed to unmarshal arguments: %v", err)
	}
	if args["input"] != "some input data" {
		t.Errorf("input arg = %v, want 'some input data'", args["input"])
	}

	if result.Messages[1].Role != "tool" {
		t.Errorf("msg[1] role = %q, want tool", result.Messages[1].Role)
	}
	if result.Messages[1].Content != "result here" {
		t.Errorf("msg[1] content = %v, want 'result here'", result.Messages[1].Content)
	}

	completion := &sdk.ChatCompletion{
		FinishReason: "tool_calls",
		ToolCalls: []sdk.ToolCall{{
			ID:   "ctc_1",
			Type: "function",
			Function: sdk.FunctionCall{
				Name:      "my_custom_tool",
				Arguments: `{"input":"some input data"}`,
			},
		}},
	}
	resp := ResponseFromCompletion(completion, "resp_1", "gpt-4o", req, nil)
	if len(resp.Output) != 1 {
		t.Fatalf("output count = %d, want 1", len(resp.Output))
	}
	if resp.Output[0].Type != "custom_tool_call" {
		t.Errorf("output type = %q, want custom_tool_call", resp.Output[0].Type)
	}
	require.NotNil(t, resp.Output[0].Input)
	assert.Equal(t, "some input data", *resp.Output[0].Input)
}

func customToolRequest() *ResponsesRequest {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("apply the patch")
	req.Tools = []ResponsesTool{{Type: "custom", Name: "apply_patch"}}
	return req
}

func TestExtractCustomInputPrefix(t *testing.T) {
	cases := []struct {
		buf        string
		want       string
		wantStream bool
	}{
		{"", "", false},
		{`{`, "", false},
		{`{"in`, "", false},
		{`{"input"`, "", false},
		{`{"input":`, "", false},
		{`{"input": "`, "", true},
		{`{"input": "abc`, "abc", true},
		{`{"input": "abc"`, "abc", true},
		{`{"input": "abc"}`, "abc", true},
		{`  {"input" : "v"}  `, "v", true},
		{`{"input": "a\`, "a", true},
		{`{"input": "a\u00`, "a", true},
		{`{"input": "a\u0041`, "aA", true},
		{"{\"input\": \"x\\uD83D", "x", true},
		{"{\"input\": \"x\\uD83D\\uDE00", "x😀", true},
		{`{"other": "x"`, "", false},
		{`{"input": 42`, "", false},
		{`not json`, "", false},
		{`{"input": "a"`, "a", true},
	}
	for _, c := range cases {
		got, ok := extractCustomInputPrefix(c.buf)
		if got != c.want || ok != c.wantStream {
			t.Errorf("extractCustomInputPrefix(%q) = (%q, %v), want (%q, %v)", c.buf, got, ok, c.want, c.wantStream)
		}
	}
}

func TestNamespaceAliasesAvoidCollisions(t *testing.T) {
	// Cover flat-name, separator and truncation collisions in the same request.
	long := strings.Repeat("a", 64)
	req := &ResponsesRequest{Tools: []ResponsesTool{
		{Type: "namespace", Name: "a", Tools: []ResponsesTool{{Type: "function", Name: "b__c"}}},
		{Type: "function", Name: "a__b__c"},
		{Type: "namespace", Name: "a__b", Tools: []ResponsesTool{{Type: "function", Name: "c"}}},
		{Type: "namespace", Name: long, Tools: []ResponsesTool{{Type: "function", Name: "x"}, {Type: "function", Name: "y"}}},
	}}
	tc := NewToolContextFromRequest(req)
	require.Len(t, tc.Tools(), 5)
	seen := map[string]bool{}
	for _, tool := range tc.Tools() {
		name := tool.Function.Name
		assert.LessOrEqual(t, len(name), 64)
		assert.False(t, seen[name], name)
		seen[name] = true
		spec, ok := tc.Lookup(name)
		require.True(t, ok)
		item := toResponseToolCall("c", name, `{}`, tc, "completed")
		assert.Equal(t, spec.name, item.Name)
		assert.Equal(t, spec.namespace, item.Namespace)
		req.Input.Items = []ResponsesInputItem{{Type: "function_call", CallID: "c", Name: item.Name, Namespace: item.Namespace, Arguments: item.Arguments}}
		req.ToolChoice = ResponsesToolChoice{Obj: &ResponsesToolChoiceObj{Type: "function", Name: item.Name, Namespace: item.Namespace}}
		converted := RequestToSDK(req)
		assert.Equal(t, name, converted.Messages[0].ToolCalls[0].Function.Name)
		assert.JSONEq(t, string(marshalFunctionToolChoice(name)), string(converted.ToolChoice))
	}
	assert.True(t, seen["a__b__c"])
}

func TestAllowedToolsConversion(t *testing.T) {
	// Filtering only changes enabled tools; aliases must remain stable.
	for _, mode := range []string{"auto", "required"} {
		req := parseRequest(t, `{"input":"read","tools":[{"type":"function","name":"read"},{"type":"function","name":"write"}],"tool_choice":{"type":"allowed_tools","mode":"`+mode+`","tools":[{"type":"function","name":"read"}]}}`)
		got := RequestToSDK(&req)
		require.Len(t, got.Tools, 1)
		assert.Equal(t, "read", got.Tools[0].Function.Name)
		assert.Equal(t, `"`+mode+`"`, string(got.ToolChoice))
	}
}

func TestClientToolSearchRoundTrip(t *testing.T) {
	// Discovery output adds tool declarations through input history.
	req := parseRequest(t, `{"input":"find tools","tools":[{"type":"function","name":"tool_search"},{"type":"tool_search","execution":"client","description":"Discover local tools","parameters":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"number"}},"required":["query"],"additionalProperties":false}}]}`)
	converted := RequestToSDK(&req)
	require.Len(t, converted.Tools, 2)
	search := converted.Tools[1]
	assert.NotEqual(t, "tool_search", search.Function.Name)
	assert.Equal(t, "Discover local tools", search.Function.Description)
	assert.Equal(t, "number", search.Function.Parameters["properties"].(map[string]interface{})["limit"].(map[string]interface{})["type"])
	completion := &sdk.ChatCompletion{FinishReason: "tool_calls", ToolCalls: []sdk.ToolCall{{ID: "search_1", Type: "function", Function: sdk.FunctionCall{Name: search.Function.Name, Arguments: `{"query":"files","limit":1}`}}}}
	response := ResponseFromCompletion(completion, "r", "m", &req, nil)
	require.Len(t, response.Output, 1)
	assert.Equal(t, "tool_search_call", response.Output[0].Type)
	assert.Equal(t, "client", response.Output[0].Execution)
	wire, err := json.Marshal(response.Output)
	require.NoError(t, err)
	assert.Contains(t, string(wire), `"arguments":{"limit":1,"query":"files"}`)
	require.NoError(t, json.Unmarshal(wire, &req.Input))
	req.Input.Items = append(req.Input.Items, ResponsesInputItem{Type: "tool_search_output", Execution: "client", CallID: "search_1", Tools: []ResponsesTool{{Type: "namespace", Name: "files", Tools: []ResponsesTool{{Type: "function", Name: "read", Parameters: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}}}}}}}})
	converted = RequestToSDK(&req)
	require.Len(t, converted.Tools, 3)
	assert.Equal(t, search.Function.Name, converted.Messages[0].ToolCalls[0].Function.Name)
	assert.JSONEq(t, `{"query":"files","limit":1}`, converted.Messages[0].ToolCalls[0].Function.Arguments)
	assert.Equal(t, "search_1", converted.Messages[1].ToolCallID)
	assert.Contains(t, converted.Messages[1].Content, `"name":"files"`)
	loaded := converted.Tools[2].Function.Name
	req.Input.Items = append(req.Input.Items, ResponsesInputItem{Type: "function_call", CallID: "read_1", Name: "read", Namespace: "files", Arguments: `{"path":"a"}`}, ResponsesInputItem{Type: "function_call_output", CallID: "read_1", Output: strOutput("contents")})
	converted = RequestToSDK(&req)
	assert.Equal(t, loaded, converted.Messages[2].ToolCalls[0].Function.Name)
	assert.Equal(t, "read_1", converted.Messages[3].ToolCallID)
	assert.Equal(t, "contents", converted.Messages[3].Content)
	// The stream buffers object arguments and emits tool_search_call items,
	// never a function-call argument event for the discovery operation.
	sc := NewChatStreamConverter("r", "m", &req)
	events := sc.OnStart()
	for i, part := range []string{`{"query":`, `"files","limit":1}`} {
		chunk := sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: part}}}
		if i == 0 {
			chunk.ToolCalls[0].ID = "search_1"
			chunk.ToolCalls[0].Name = search.Function.Name
		}
		events = append(events, sc.OnDelta(&chunk, nil)...)
	}
	sc.OnFinish("tool_calls")
	events = append(events, sc.OnDone()...)
	for _, event := range events {
		assert.NotContains(t, event.Type, "function_call_arguments")
	}
	assert.Equal(t, response.Output, events[len(events)-1].Response.Output)
	bad := NewChatStreamConverter("r", "m", &req)
	bad.OnStart()
	bad.OnDelta(&sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "bad", Name: search.Function.Name, Arguments: `{"query":`}}}, nil)
	assert.Equal(t, "response.failed", bad.OnDone()[0].Type)
}

func TestToolParametersRejectInvalidTypes(t *testing.T) {
	// Match Chat's object schema type instead of replacing malformed schemas.
	for _, raw := range []string{`"str"`, `[1,2]`, `123`} {
		var req ResponsesRequest
		err := json.Unmarshal([]byte(`{"input":"hi","tools":[{"type":"function","name":"f","parameters":`+raw+`}]}`), &req)
		require.Error(t, err)
	}
}

func TestToolContextSameNameRoundTrip(t *testing.T) {
	// Selection, history and output must preserve the kind of same-name tools.
	for _, first := range []string{"custom", "function"} {
		for _, kind := range []string{"function", "custom"} {
			for _, mode := range []string{"forced", "auto", "required"} {
				t.Run(first+"/"+kind+"/"+mode, func(t *testing.T) {
					tools := []ResponsesTool{{Type: "custom", Name: "read"}, {Type: "function", Name: "read"}}
					if first == "function" {
						tools[0], tools[1] = tools[1], tools[0]
					}
					choice := ResponsesToolChoiceObj{Type: kind, Name: "read"}
					req := &ResponsesRequest{Tools: tools, ToolChoice: ResponsesToolChoice{Obj: &choice}}
					if mode != "forced" {
						req.ToolChoice.Obj = &ResponsesToolChoiceObj{Type: "allowed_tools", Mode: mode, Tools: []ResponsesToolChoiceObj{choice}}
					}
					want := "read"
					if kind != first {
						want = "read_2"
					}
					converted := RequestToSDK(req)
					if mode == "forced" {
						assert.JSONEq(t, string(marshalFunctionToolChoice(want)), string(converted.ToolChoice))
					} else {
						require.Len(t, converted.Tools, 1)
						assert.Equal(t, want, converted.Tools[0].Function.Name)
					}
					args, itemType := `{"path":"a"}`, "function_call"
					if kind == "custom" {
						args, itemType = `{"input":"a"}`, "custom_tool_call"
					}
					output := ResponseFromCompletion(&sdk.ChatCompletion{ToolCalls: []sdk.ToolCall{{ID: "c", Function: sdk.FunctionCall{Name: want, Arguments: args}}}}, "r", "m", req, nil)
					require.Len(t, output.Output, 1)
					assert.Equal(t, itemType, output.Output[0].Type)
					assert.Equal(t, "read", output.Output[0].Name)
					wire, err := json.Marshal(output.Output)
					require.NoError(t, err)
					require.NoError(t, json.Unmarshal(wire, &req.Input))
					history := RequestToSDK(req)
					require.Len(t, history.Messages, 1)
					assert.Equal(t, want, history.Messages[0].ToolCalls[0].Function.Name)
					assert.JSONEq(t, args, history.Messages[0].ToolCalls[0].Function.Arguments)
				})
			}
		}
	}
}

func TestToolContextDisabledHistoryAliases(t *testing.T) {
	// Historical tools remain distinct without becoming enabled for this turn.
	req := parseRequest(t, `{"tools":[{"type":"function","name":"read"},{"type":"function","name":"files__read"},{"type":"function","name":"tool_search"}],"input":[{"type":"custom_tool_call","name":"read","call_id":"a","input":"x"},{"type":"function_call","name":"read","namespace":"files","call_id":"b","arguments":"{}"},{"type":"tool_search_call","execution":"client","call_id":"c","arguments":{}}]}`)
	converted := RequestToSDK(&req)
	require.Len(t, converted.Tools, 3)
	require.Len(t, converted.Messages, 1)
	require.Len(t, converted.Messages[0].ToolCalls, 3)
	assert.Equal(t, "read_2", converted.Messages[0].ToolCalls[0].Function.Name)
	assert.Equal(t, "files__read_2", converted.Messages[0].ToolCalls[1].Function.Name)
	assert.Equal(t, "tool_search_2", converted.Messages[0].ToolCalls[2].Function.Name)
	for _, tool := range converted.Tools {
		assert.NotContains(t, tool.Function.Name, "_2")
	}

	req = parseRequest(t, `{"tools":[{"type":"custom","name":"read"}],"input":[{"type":"function_call","name":"read","call_id":"a","arguments":"{}"}]}`)
	converted = RequestToSDK(&req)
	require.Len(t, converted.Tools, 1)
	assert.Equal(t, "read", converted.Tools[0].Function.Name)
	assert.Equal(t, "read_2", converted.Messages[0].ToolCalls[0].Function.Name)
}
