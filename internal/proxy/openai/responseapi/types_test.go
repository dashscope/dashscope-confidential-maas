package responseapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResponsesInputMessageContentAsString(t *testing.T) {
	// Normalize string content to one input_text part.
	body := []byte(`{"model":"gpt-4o","input":[` +
		`{"type":"message","role":"system","content":"\u6625\u5929\u597d\u7f8e"},` +
		`{"type":"message","role":"user","content":[{"type":"input_text","text":"ok"}]}]}`)
	var req ResponsesRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !req.Input.HasItems() || len(req.Input.Items) != 2 {
		t.Fatalf("items = %+v", req.Input.Items)
	}
	sys := req.Input.Items[0]
	if len(sys.Content) != 1 || sys.Content[0].Type != "input_text" || sys.Content[0].Text != "春天好美" {
		t.Errorf("string content not normalized: %+v", sys.Content)
	}
	usr := req.Input.Items[1]
	if len(usr.Content) != 1 || usr.Content[0].Text != "ok" {
		t.Errorf("array content wrong: %+v", usr.Content)
	}

	result := RequestToSDK(&req)
	if len(result.Messages) != 2 {
		t.Fatalf("messages = %d, want 2", len(result.Messages))
	}
	if result.Messages[0].Role != "system" || result.Messages[0].Content != "春天好美" {
		t.Errorf("system message wrong: %+v", result.Messages[0])
	}
	if result.Messages[1].Role != "user" || result.Messages[1].Content != "ok" {
		t.Errorf("user message wrong: %+v", result.Messages[1])
	}
}

func TestResponsesInputMessageContentAsNull(t *testing.T) {
	// An explicit JSON null content must stay absent rather than being
	// normalized into an empty input_text part.
	var req ResponsesRequest
	if err := json.Unmarshal([]byte(`{"model":"gpt-4o","input":[{"type":"message","role":"user","content":null}]}`), &req); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !req.Input.HasItems() || len(req.Input.Items) != 1 {
		t.Fatalf("items = %+v", req.Input.Items)
	}
	if req.Input.Items[0].Content != nil {
		t.Errorf("null content normalized to %+v, want nil", req.Input.Items[0].Content)
	}
}

func TestResponsesToolOutputRoundTrip(t *testing.T) {
	// string form
	var s ResponsesToolOutput
	if err := json.Unmarshal([]byte(`"plain"`), &s); err != nil {
		t.Fatalf("string output decode failed: %v", err)
	}
	if s.StringVal == nil || *s.StringVal != "plain" || len(s.Parts) != 0 {
		t.Errorf("string output wrong: %+v", s)
	}
	if got := s.Text(); got != "plain" {
		t.Errorf("Text() = %q, want plain", got)
	}

	// array form
	var a ResponsesToolOutput
	if err := json.Unmarshal([]byte(`[{"type":"input_text","text":"line1"},{"type":"input_text","text":"line2"}]`), &a); err != nil {
		t.Fatalf("array output decode failed: %v", err)
	}
	if a.StringVal != nil || len(a.Parts) != 2 {
		t.Fatalf("array output wrong: %+v", a)
	}
	if got := a.Text(); got != "line1line2" {
		t.Errorf("Text() = %q, want concatenated parts", got)
	}

	// null and absent behave as empty
	var n ResponsesToolOutput
	if err := json.Unmarshal([]byte(`null`), &n); err != nil {
		t.Fatalf("null output decode failed: %v", err)
	}
	if got := n.Text(); got != "" {
		t.Errorf("Text() = %q, want empty", got)
	}

	// invalid type still fails decode
	var bad ResponsesToolOutput
	if err := json.Unmarshal([]byte(`123`), &bad); err == nil {
		t.Errorf("numeric output must fail decode")
	}
}

func TestResponsesInputRejectsGarbage(t *testing.T) {
	var input ResponsesInput
	if err := json.Unmarshal([]byte(`{"unexpected":"object"}`), &input); err == nil {
		t.Error("expected error for object input, got nil")
	}
}

func TestResponsesToolChoiceRejectsGarbage(t *testing.T) {
	var choice ResponsesToolChoice
	if err := json.Unmarshal([]byte(`42`), &choice); err == nil {
		t.Error("expected error for numeric tool_choice, got nil")
	}
}

// TestResponsesInputArrayItemDecodeError accepts content arrays and rejects invalid
// output types without including the request payload in the error.
func TestResponsesInputArrayItemDecodeError(t *testing.T) {
	body := `{"model":"m","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"查天气"}]},` +
		`{"type":"function_call","call_id":"c1","name":"get_weather","arguments":"{}"},` +
		`{"type":"function_call_output","call_id":"c1","output":[{"type":"input_text","text":"北京的天气是28度。"}]}]}`
	var req ResponsesRequest
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("array output must decode, got: %v", err)
	}
	out := req.Input.Items[2].Output
	if out.StringVal != nil || len(out.Parts) != 1 || out.Parts[0].Text != "北京的天气是28度。" {
		t.Errorf("array output decoded wrong: %+v", out)
	}

	badBody := `{"model":"m","input":[{"type":"function_call_output","call_id":"c1","output":42}]}`
	var badReq ResponsesRequest
	err := json.Unmarshal([]byte(badBody), &badReq)
	if err == nil {
		t.Fatal("expected decode error for numeric output")
	}
	if strings.Contains(err.Error(), "42") {
		t.Errorf("request payload leaked into error message: %v", err)
	}
}

func TestResponsesInputRejectsInvalidTypesWithoutEchoingPayload(t *testing.T) {
	for _, body := range []string{
		`{"model":"m","input":42}`,
		`{"model":"m","input":{"foo":1}}`,
		`{"model":"m","input":true}`,
	} {
		var req ResponsesRequest
		err := json.Unmarshal([]byte(body), &req)
		if err == nil {
			t.Fatalf("%s: want error", body)
		}
		if strings.Contains(err.Error(), "42") || strings.Contains(err.Error(), "foo") {
			t.Errorf("%s: payload leaked into error: %v", body, err)
		}
		if !strings.Contains(err.Error(), "expected string or array of items") {
			t.Errorf("%s: unexpected message: %v", body, err)
		}
	}
}

func TestResponsesInputEmptyArray(t *testing.T) {
	req := parseRequest(t, `{"model":"m","input":[]}`)
	if !req.Input.HasItems() || len(req.Input.Items) != 0 {
		t.Fatalf("empty array should decode to empty items, got %+v", req.Input)
	}
}

func TestResponsesToolChoiceErrorOmitsPayload(t *testing.T) {
	// Type errors must not echo arbitrary client-supplied values.
	var choice ResponsesToolChoice
	err := json.Unmarshal([]byte(`["private-request-value"]`), &choice)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "private-request-value")
}

func TestResponsesToolSearchArgumentsPreserveNumbers(t *testing.T) {
	// Object-form search arguments must retain exact integer values on replay.
	var req ResponsesRequest
	require.NoError(t, json.Unmarshal([]byte(`{"input":[{"type":"tool_search_call","call_id":"s","execution":"client","arguments":{"id":9007199254740993}}]}`), &req))
	got := RequestToSDK(&req)
	assert.Equal(t, `{"id":9007199254740993}`, got.Messages[0].ToolCalls[0].Function.Arguments)
}

func TestResponsesOutputItemFieldPresence(t *testing.T) {
	// Required empty message content must not add message/custom fields to other item kinds.
	for _, kind := range []string{"message", "function_call", "tool_search_call", "reasoning"} {
		wire, err := json.Marshal(ResponsesOutputItem{Type: kind})
		require.NoError(t, err)
		var fields map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(wire, &fields))
		if kind == "message" {
			assert.Equal(t, "[]", string(fields["content"]))
		} else {
			assert.NotContains(t, fields, "content")
		}
		assert.NotContains(t, fields, "input")
	}
	wire, err := json.Marshal(ResponsesSSEEvent{Type: "response.output_text.delta", Delta: "x"})
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(wire, &fields))
	assert.NotContains(t, fields, "input")
}
