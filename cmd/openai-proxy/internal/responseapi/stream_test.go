package responseapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dashscope/dashscope-confidential-maas/sdk"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChatStreamConverterTextStreaming(t *testing.T) {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)

	startEvents := sc.OnStart()
	if len(startEvents) != 2 {
		t.Fatalf("OnStart events = %d, want 2", len(startEvents))
	}
	if startEvents[0].Type != "response.created" {
		t.Errorf("first event type = %q, want response.created", startEvents[0].Type)
	}
	if startEvents[1].Type != "response.in_progress" {
		t.Errorf("second event type = %q, want response.in_progress", startEvents[1].Type)
	}

	deltaEvents := sc.OnDelta(&sdk.ChatCompletionChunk{Content: "Hello "}, nil)
	hasOutputItemAdded := false
	hasContentPartAdded := false
	for _, e := range deltaEvents {
		if e.Type == "response.output_item.added" {
			hasOutputItemAdded = true
		}
		if e.Type == "response.content_part.added" {
			hasContentPartAdded = true
		}
	}
	if !hasOutputItemAdded {
		t.Error("first content delta should emit response.output_item.added")
	}
	if !hasContentPartAdded {
		t.Error("first content delta should emit response.content_part.added")
	}
	if len(deltaEvents) != 3 {
		t.Fatalf("first OnDelta events = %d, want 3 (output_item.added + content_part.added + output_text.delta)", len(deltaEvents))
	}
	if deltaEvents[2].Type != "response.output_text.delta" {
		t.Errorf("third delta event type = %q, want response.output_text.delta", deltaEvents[2].Type)
	}
	if deltaEvents[2].Delta != "Hello " {
		t.Errorf("delta = %q, want 'Hello '", deltaEvents[2].Delta)
	}

	deltaEvents2 := sc.OnDelta(&sdk.ChatCompletionChunk{Content: "world!"}, nil)
	if len(deltaEvents2) != 1 {
		t.Fatalf("second OnDelta events = %d, want 1", len(deltaEvents2))
	}

	sc.OnFinish("stop")
	doneEvents := sc.OnDone()
	if doneEvents[len(doneEvents)-1].Type != "response.completed" {
		t.Errorf("last done event type = %q, want response.completed", doneEvents[len(doneEvents)-1].Type)
	}

	resp := doneEvents[len(doneEvents)-1].Response
	if resp == nil {
		t.Fatal("response is nil")
	}
	if len(resp.Output) == 0 {
		t.Fatal("response output is empty")
	}
	if resp.Output[0].Content[0].Text != "Hello world!" {
		t.Errorf("final text = %q, want 'Hello world!'", resp.Output[0].Content[0].Text)
	}
}

// TestChatStreamConverterTextEventsCarryItemID checks that text events reference
// the same message item.
func TestChatStreamConverterTextEventsCarryItemID(t *testing.T) {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()
	events := sc.OnDelta(&sdk.ChatCompletionChunk{Content: "Hello "}, nil)
	events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{Content: "world"}, nil)...)
	sc.OnFinish("stop")
	events = append(events, sc.OnDone()...)

	var msgID string
	for _, e := range events {
		if e.Type == "response.output_item.added" && e.Item.Type == "message" {
			msgID = e.Item.ID
		}
	}
	if msgID == "" {
		t.Fatal("no message output_item.added event")
	}

	wantItemID := map[string]bool{
		"response.content_part.added": false,
		"response.output_text.delta":  false,
		"response.output_text.done":   false,
		"response.content_part.done":  false,
	}
	for _, e := range events {
		if _, tracked := wantItemID[e.Type]; !tracked {
			continue
		}
		wantItemID[e.Type] = true
		if e.ItemID != msgID {
			t.Errorf("%s item_id = %q, want message item id %q", e.Type, e.ItemID, msgID)
		}
	}
	for typ, seen := range wantItemID {
		if !seen {
			t.Errorf("missing event type %s", typ)
		}
	}
}

func TestChatStreamConverterToolCallStreaming(t *testing.T) {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("check weather")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()

	deltaEvents := sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{
			Index: 0,
			ID:    "call_001",
			Type:  "function",
			Name:  "get_weather",
		}},
	}, nil)
	found := false
	for _, e := range deltaEvents {
		if e.Type == "response.output_item.added" {
			found = true
			if e.Item.Type != "function_call" {
				t.Errorf("item type = %q, want function_call", e.Item.Type)
			}
		}
	}
	if !found {
		t.Error("expected response.output_item.added event for tool call")
	}

	sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{
			Index:     0,
			Arguments: `{"city":"NYC"}`,
		}},
	}, nil)

	sc.OnFinish("tool_calls")
	doneEvents := sc.OnDone()
	var finalItem *ResponsesOutputItem
	for _, e := range doneEvents {
		if e.Type == "response.output_item.done" && e.Item.Type == "function_call" {
			item := e.Item
			finalItem = &item
			break
		}
	}
	if finalItem == nil {
		t.Fatal("no function_call output_item.done event found")
	}
	if finalItem.Name != "get_weather" {
		t.Errorf("name = %q, want get_weather", finalItem.Name)
	}
	if finalItem.Arguments != `{"city":"NYC"}` {
		t.Errorf("arguments = %q, want %q", finalItem.Arguments, `{"city":"NYC"}`)
	}
}

func TestChatStreamConverterContentPartDoneEvent(t *testing.T) {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{Content: "Hello!"}, nil)
	sc.OnFinish("stop")

	doneEvents := sc.OnDone()
	found := false
	for _, e := range doneEvents {
		if e.Type == "response.content_part.done" {
			found = true
			if e.Part == nil {
				t.Error("content_part.done event has nil Part")
			}
		}
	}
	if !found {
		t.Error("missing response.content_part.done event")
	}
}

func TestChatStreamConverterFunctionCallArgumentsDoneEvent(t *testing.T) {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("check weather")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_001", Type: "function", Name: "get_weather"}},
	}, nil)
	sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: `{"city":"NYC"}`}},
	}, nil)
	sc.OnFinish("tool_calls")

	doneEvents := sc.OnDone()
	found := false
	for _, e := range doneEvents {
		if e.Type == "response.function_call_arguments.done" {
			found = true
			require.NotNil(t, e.Arguments)
			assert.Equal(t, `{"city":"NYC"}`, *e.Arguments)
		}
	}
	if !found {
		t.Error("missing response.function_call_arguments.done event")
	}
}

func TestChatStreamConverterCompletedIncludesToolCalls(t *testing.T) {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("run tools")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{
		Content: "Calling tools...",
		ToolCalls: []sdk.ToolCallDelta{{
			Index: 0, ID: "call_1", Type: "function", Name: "do_thing", Arguments: `{}`,
		}},
	}, nil)
	sc.OnFinish("tool_calls")

	doneEvents := sc.OnDone()
	var completed *ResponsesSSEEvent
	for i := range doneEvents {
		if doneEvents[i].Type == "response.completed" {
			completed = &doneEvents[i]
			break
		}
	}
	if completed == nil || completed.Response == nil {
		t.Fatal("missing response.completed event")
	}

	msgCount := 0
	funcCallCount := 0
	for _, item := range completed.Response.Output {
		switch item.Type {
		case "message":
			msgCount++
		case "function_call":
			funcCallCount++
		}
	}
	if msgCount != 1 {
		t.Errorf("message count = %d, want 1", msgCount)
	}
	if funcCallCount != 1 {
		t.Errorf("function_call count = %d, want 1", funcCallCount)
	}
}

func TestChatStreamConverterPreservesWhitespace(t *testing.T) {
	// Text deltas and final output preserve all whitespace and token logprobs.
	for _, reasoning := range []string{"", "thinking"} {
		for _, tools := range []bool{false, true} {
			sc := NewChatStreamConverter("resp_1", "model", &ResponsesRequest{})
			events := sc.OnStart()
			events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{ReasoningContent: reasoning}, nil)...)
			logs := []interface{}{map[string]interface{}{"token": " "}}
			events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{Content: " "}, logs)...)
			events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{Content: "\n\t"}, nil)...)
			if tools {
				events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "c1", Name: "read"}}}, nil)...)
			}
			sc.OnFinish("stop")
			events = append(events, sc.OnDone()...)
			var text string
			var gotLogs []interface{}
			for _, ev := range events {
				if ev.Type == "response.output_text.delta" {
					text += ev.Delta
					gotLogs = append(gotLogs, ev.Logprobs...)
				}
				if ev.Type == "response.function_call_arguments.done" {
					require.NotNil(t, ev.Arguments)
					assert.Empty(t, *ev.Arguments)
				}
			}
			assert.Equal(t, " \n\t", text)
			assert.Equal(t, logs, gotLogs)
			resp := events[len(events)-1].Response
			require.NotNil(t, resp)
			assert.Equal(t, text, resp.OutputText)
			idx := 0
			if reasoning != "" {
				idx++
			}
			require.Greater(t, len(resp.Output), idx)
			assert.Equal(t, text, resp.Output[idx].Content[0].Text)
			if tools {
				assert.Equal(t, "", resp.Output[idx+1].Arguments)
			}
		}
	}
}

func TestChatStreamConverterWhitespaceThenRealTextPreserved(t *testing.T) {
	// A whitespace preamble flushed by real text stays part of the message.
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()

	allEvents := []ResponsesSSEEvent{}
	allEvents = append(allEvents, sc.OnDelta(&sdk.ChatCompletionChunk{Content: "\n\n"}, nil)...)
	allEvents = append(allEvents, sc.OnDelta(&sdk.ChatCompletionChunk{Content: "Hello"}, nil)...)
	sc.OnFinish("stop")
	allEvents = append(allEvents, sc.OnDone()...)

	var resp *ResponsesResponse
	for _, e := range allEvents {
		if e.Type == "response.completed" {
			resp = e.Response
		}
	}
	if resp == nil {
		t.Fatal("missing response.completed event")
	}
	if len(resp.Output) != 1 {
		t.Fatalf("output count = %d, want 1", len(resp.Output))
	}
	if resp.Output[0].Type != "message" {
		t.Fatalf("output[0] type = %q, want message", resp.Output[0].Type)
	}
	if resp.Output[0].Content[0].Text != "\n\nHello" {
		t.Errorf("final text = %q, want %q", resp.Output[0].Content[0].Text, "\n\nHello")
	}
	if resp.OutputText != "\n\nHello" {
		t.Errorf("output_text = %q, want %q", resp.OutputText, "\n\nHello")
	}
}

func TestChatStreamConverterFinishReasonLengthIncomplete(t *testing.T) {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{Content: "truncated..."}, nil)
	sc.OnFinish("length")

	doneEvents := sc.OnDone()
	var incomplete *ResponsesSSEEvent
	for i := range doneEvents {
		if doneEvents[i].Type == "response.incomplete" {
			incomplete = &doneEvents[i]
			break
		}
		if doneEvents[i].Type == "response.completed" {
			t.Fatal("response.completed must not be emitted for a truncated response")
		}
	}
	if incomplete == nil {
		t.Fatal("missing response.incomplete event")
	}
	if incomplete.Response.Status != "incomplete" {
		t.Errorf("status = %q, want incomplete", incomplete.Response.Status)
	}
	if incomplete.Response.IncompleteDetails == nil || incomplete.Response.IncompleteDetails.Reason != "max_output_tokens" {
		t.Errorf("incomplete_details = %+v, want {reason: max_output_tokens}", incomplete.Response.IncompleteDetails)
	}
}

func TestChatStreamConverterMaxTokensFinishReasonIncomplete(t *testing.T) {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{Content: "truncated..."}, nil)
	sc.OnFinish("max_tokens")
	sc.SetUsage(&ResponsesUsage{InputTokens: 3, OutputTokens: 16, TotalTokens: 19})

	doneEvents := sc.OnDone()
	last := doneEvents[len(doneEvents)-1]
	if last.Type != "response.incomplete" {
		t.Fatalf("last event type = %q, want response.incomplete", last.Type)
	}
	if last.Response.IncompleteDetails == nil || last.Response.IncompleteDetails.Reason != "max_output_tokens" {
		t.Errorf("incomplete_details = %+v, want {reason: max_output_tokens}", last.Response.IncompleteDetails)
	}
}

func TestChatStreamConverterUsageAtBudgetCompleted(t *testing.T) {
	maxTokens := 16
	req := &ResponsesRequest{Model: "gpt-4o", MaxOutputTokens: &maxTokens}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{Content: "0123456789abcdef"}, nil)
	// Engine finished with "stop" but consumed the whole token budget.
	sc.OnFinish("stop")
	sc.SetUsage(&ResponsesUsage{InputTokens: 3, OutputTokens: 16, TotalTokens: 19})

	doneEvents := sc.OnDone()
	last := doneEvents[len(doneEvents)-1]
	if last.Type != "response.completed" {
		t.Fatalf("last event type = %q, want response.completed", last.Type)
	}
	if last.Response.Status != "completed" {
		t.Errorf("status = %q, want completed", last.Response.Status)
	}
	assert.Nil(t, last.Response.IncompleteDetails)
}

func TestChatStreamConverterUnderBudgetStaysCompleted(t *testing.T) {
	maxTokens := 16
	req := &ResponsesRequest{Model: "gpt-4o", MaxOutputTokens: &maxTokens}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{Content: "hi"}, nil)
	sc.OnFinish("stop")
	sc.SetUsage(&ResponsesUsage{InputTokens: 3, OutputTokens: 5, TotalTokens: 8})

	doneEvents := sc.OnDone()
	last := doneEvents[len(doneEvents)-1]
	if last.Type != "response.completed" {
		t.Fatalf("last event type = %q, want response.completed", last.Type)
	}
	if last.Response.Status != "completed" {
		t.Errorf("status = %q, want completed", last.Response.Status)
	}
	if last.Response.IncompleteDetails != nil {
		t.Errorf("incomplete_details = %+v, want nil", last.Response.IncompleteDetails)
	}
}

func TestChatStreamConverterSetUsageSurfacesInCompleted(t *testing.T) {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{Content: "hello"}, nil)
	sc.OnFinish("stop")

	doneEvents := sc.OnDone()
	var completed *ResponsesSSEEvent
	for i := range doneEvents {
		if doneEvents[i].Type == "response.completed" {
			completed = &doneEvents[i]
			break
		}
	}
	if completed == nil {
		t.Fatal("missing response.completed event")
	}
	if completed.Response.Usage != nil {
		t.Errorf("usage = %#v, want nil when SetUsage not called", completed.Response.Usage)
	}

	sc2 := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc2.OnStart()
	sc2.OnDelta(&sdk.ChatCompletionChunk{Content: "hello"}, nil)
	sc2.OnFinish("stop")
	sc2.SetUsage(&ResponsesUsage{
		InputTokens:         10,
		OutputTokens:        5,
		TotalTokens:         15,
		InputTokensDetails:  map[string]interface{}{"cached_tokens": float64(7)},
		OutputTokensDetails: map[string]interface{}{"reasoning_tokens": float64(3)},
	})
	doneEvents2 := sc2.OnDone()
	var completed2 *ResponsesSSEEvent
	for i := range doneEvents2 {
		if doneEvents2[i].Type == "response.completed" {
			completed2 = &doneEvents2[i]
			break
		}
	}
	if completed2 == nil || completed2.Response.Usage == nil {
		t.Fatal("usage is nil after SetUsage")
	}
	got := completed2.Response.Usage
	if got.InputTokens != 10 || got.OutputTokens != 5 || got.TotalTokens != 15 {
		t.Errorf("usage = %+v, want {10 5 15}", got)
	}
	if got.InputTokensDetails["cached_tokens"] != float64(7) {
		t.Errorf("cached_tokens = %v, want 7", got.InputTokensDetails["cached_tokens"])
	}
	if got.OutputTokensDetails["reasoning_tokens"] != float64(3) {
		t.Errorf("reasoning_tokens = %v, want 3", got.OutputTokensDetails["reasoning_tokens"])
	}
}

func TestChatStreamConverterReasoningThenText(t *testing.T) {
	req := &ResponsesRequest{Model: "deepseek-reasoner"}
	req.Input = stringInput("think and answer")

	sc := NewChatStreamConverter("resp_test", "deepseek-reasoner", req)
	sc.OnStart()

	allEvents := []ResponsesSSEEvent{}
	allEvents = append(allEvents, sc.OnDelta(&sdk.ChatCompletionChunk{ReasoningContent: "Let me think..."}, nil)...)
	allEvents = append(allEvents, sc.OnDelta(&sdk.ChatCompletionChunk{ReasoningContent: "about this."}, nil)...)
	allEvents = append(allEvents, sc.OnDelta(&sdk.ChatCompletionChunk{Content: "The answer is 42."}, nil)...)
	sc.OnFinish("stop")
	allEvents = append(allEvents, sc.OnDone()...)

	var reasoningItemDone, reasoningTextDone int
	var completedResp *ResponsesResponse
	for _, e := range allEvents {
		switch e.Type {
		case "response.reasoning_text.done":
			reasoningTextDone++
			if e.Text != "Let me think...about this." {
				t.Errorf("reasoning_text.done text = %q, want accumulated reasoning", e.Text)
			}
		case "response.output_item.done":
			if e.Item.Type == "reasoning" {
				reasoningItemDone++
			}
		case "response.completed":
			completedResp = e.Response
		}
	}
	if reasoningTextDone == 0 {
		t.Error("missing response.reasoning_text.done event")
	}
	if reasoningItemDone == 0 {
		t.Error("missing reasoning output_item.done event")
	}
	if completedResp == nil {
		t.Fatal("missing response.completed event")
	}

	var reasoningCount, messageCount int
	for _, item := range completedResp.Output {
		switch item.Type {
		case "reasoning":
			reasoningCount++
			if len(item.Summary) != 1 || item.Summary[0].Type != "summary_text" || item.Summary[0].Text != "Let me think...about this." {
				t.Errorf("reasoning item content = %+v, want single reasoning_text part with full text", item.Content)
			}
		case "message":
			messageCount++
		}
	}
	if reasoningCount != 1 {
		t.Errorf("reasoning items in completed = %d, want 1", reasoningCount)
	}
	if messageCount != 1 {
		t.Errorf("message items in completed = %d, want 1", messageCount)
	}
}

func TestChatStreamConverterReasoningEventsSequence(t *testing.T) {
	req := &ResponsesRequest{Model: "r1"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "r1", req)
	sc.OnStart()

	deltaEvents := sc.OnDelta(&sdk.ChatCompletionChunk{ReasoningContent: "thinking..."}, nil)

	if len(deltaEvents) != 2 {
		t.Fatalf("reasoning delta events = %d, want 2 (output_item.added + reasoning_text.delta)", len(deltaEvents))
	}
	if deltaEvents[0].Type != "response.output_item.added" || deltaEvents[0].Item.Type != "reasoning" {
		t.Errorf("first event = %+v, want output_item.added reasoning", deltaEvents[0])
	}
	if deltaEvents[1].Type != "response.reasoning_text.delta" || deltaEvents[1].Delta != "thinking..." {
		t.Errorf("second event = %+v, want reasoning_text.delta 'thinking...'", deltaEvents[1])
	}
	if deltaEvents[1].ContentIndex == nil || *deltaEvents[1].ContentIndex != 0 {
		t.Errorf("reasoning_text.delta content_index = %v, want 0", deltaEvents[1].ContentIndex)
	}
}

func TestChatStreamConverterReasoningFieldFallback(t *testing.T) {
	req := &ResponsesRequest{Model: "r1"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "r1", req)
	sc.OnStart()

	deltaEvents := sc.OnDelta(&sdk.ChatCompletionChunk{Reasoning: "via legacy field"}, nil)
	found := false
	for _, e := range deltaEvents {
		if e.Type == "response.reasoning_text.delta" && e.Delta == "via legacy field" {
			found = true
		}
	}
	if !found {
		t.Error("Reasoning field fallback not emitted as reasoning delta")
	}
}

func TestChatStreamConverterReasoningOutputIndexShift(t *testing.T) {
	req := &ResponsesRequest{Model: "r1"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "r1", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{ReasoningContent: "thinking..."}, nil)
	textEvents := sc.OnDelta(&sdk.ChatCompletionChunk{Content: "answer"}, nil)

	for _, e := range textEvents {
		if e.Type == "response.output_item.added" && e.Item.Type == "message" {
			if e.OutputIndex == nil || *e.OutputIndex != 1 {
				t.Errorf("message output_index = %v, want 1 (shifted by reasoning)", e.OutputIndex)
			}
			return
		}
	}
	t.Error("missing output_item.added for message type")
}

func TestChatStreamConverterToolOutputIndexShift(t *testing.T) {
	req := &ResponsesRequest{Model: "r1"}
	req.Input = stringInput("hi")

	sc := NewChatStreamConverter("resp_test", "r1", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{ReasoningContent: "thinking..."}, nil)
	sc.OnDelta(&sdk.ChatCompletionChunk{Content: "answer"}, nil)

	toolEvents := sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_1", Type: "function", Name: "do_thing"}},
	}, nil)

	for _, e := range toolEvents {
		if e.Type == "response.output_item.added" && e.Item.Type == "function_call" {
			if e.OutputIndex == nil || *e.OutputIndex != 2 {
				t.Errorf("tool output_index = %v, want 2 (reasoning=0 + message=1 + tool=2)", e.OutputIndex)
			}
			return
		}
	}
	t.Error("missing output_item.added for tool call")
}

func TestChatStreamConverterReasoningOnlyNoText(t *testing.T) {
	req := &ResponsesRequest{Model: "r1"}
	req.Input = stringInput("think")

	sc := NewChatStreamConverter("resp_test", "r1", req)
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{ReasoningContent: "Only reasoning, no text."}, nil)
	sc.OnFinish("stop")

	doneEvents := sc.OnDone()
	var completedResp *ResponsesResponse
	for _, e := range doneEvents {
		if e.Type == "response.completed" {
			completedResp = e.Response
			break
		}
	}
	if completedResp == nil {
		t.Fatal("missing response.completed")
	}

	var reasoningCount, messageCount int
	for _, item := range completedResp.Output {
		switch item.Type {
		case "reasoning":
			reasoningCount++
		case "message":
			messageCount++
		}
	}
	if reasoningCount != 1 {
		t.Errorf("reasoning count = %d, want 1", reasoningCount)
	}
	if messageCount != 0 {
		t.Errorf("message count = %d, want 0 (no text was sent)", messageCount)
	}
}

func TestChatStreamConverterPreservesLiteralThinkTags(t *testing.T) {
	// Literal tags in content must agree with the non-streaming response.
	for _, parts := range [][]string{{"<think>example</think>answer"}, {"<thi", "nk>example</thi", "nk>answer"}, {"<think>unclosed"}} {
		sc := NewChatStreamConverter("resp_test", "m", nil)
		sc.OnStart()
		var delta string
		for _, part := range parts {
			for _, event := range sc.OnDelta(&sdk.ChatCompletionChunk{Content: part}, nil) {
				assert.NotEqual(t, "response.reasoning_text.delta", event.Type)
				if event.Type == "response.output_text.delta" {
					delta += event.Delta
				}
			}
		}
		events := sc.OnDone()
		response := events[len(events)-1].Response
		require.Len(t, response.Output, 1)
		assert.Equal(t, strings.Join(parts, ""), delta)
		assert.Equal(t, delta, response.OutputText)
		nonstream := ResponseFromCompletion(&sdk.ChatCompletion{Content: delta}, "resp_test", "m", nil, nil)
		assert.Equal(t, nonstream.Output, response.Output)
	}
}

func TestChatStreamConverterCustomToolCallInputStreaming(t *testing.T) {
	sc := NewChatStreamConverter("resp_test", "gpt-4o", customToolRequest())
	var events []ResponsesSSEEvent
	events = append(events, sc.OnStart()...)
	events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_c1", Type: "function", Name: "apply_patch"}},
	}, nil)...)
	for _, frag := range []string{`{"in`, `put": "Hel`, `lo `, `world"}`} {
		events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{
			ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: frag}},
		}, nil)...)
	}
	sc.OnFinish("tool_calls")
	events = append(events, sc.OnDone()...)

	var order []string
	addedIdx, firstDeltaIdx, lastDeltaIdx, doneIdx, itemDoneIdx := -1, -1, -1, -1, -1
	var deltaConcat strings.Builder
	var doneInput string
	var addedItem, finalItem *ResponsesOutputItem
	for i, e := range events {
		order = append(order, e.Type)
		switch e.Type {
		case "response.output_item.added":
			addedIdx = i
			item := e.Item
			addedItem = &item
		case "response.custom_tool_call_input.delta":
			if firstDeltaIdx < 0 {
				firstDeltaIdx = i
			}
			lastDeltaIdx = i
			deltaConcat.WriteString(e.Delta)
			if e.ItemID != "ctc_call_c1" {
				t.Errorf("delta item_id = %q, want ctc_call_c1", e.ItemID)
			}
			if e.OutputIndex == nil || *e.OutputIndex != 0 {
				t.Errorf("delta output_index = %v, want 0", e.OutputIndex)
			}
		case "response.custom_tool_call_input.done":
			doneIdx = i
			require.NotNil(t, e.Input)
			doneInput = *e.Input
			if e.ItemID != "ctc_call_c1" {
				t.Errorf("done item_id = %q, want ctc_call_c1", e.ItemID)
			}
		case "response.output_item.done":
			itemDoneIdx = i
			item := e.Item
			finalItem = &item
		case "response.function_call_arguments.delta", "response.function_call_arguments.done":
			t.Errorf("custom tool call must not emit %s", e.Type)
		}
	}

	if addedItem == nil || addedItem.Type != "custom_tool_call" || addedItem.ID != "ctc_call_c1" || addedItem.Status != "in_progress" {
		t.Errorf("output_item.added item = %+v, want in_progress custom_tool_call ctc_call_c1", addedItem)
	}
	if deltaConcat.String() != "Hello world" {
		t.Errorf("concatenated deltas = %q, want %q", deltaConcat.String(), "Hello world")
	}
	if doneInput != "Hello world" {
		t.Errorf("done input = %q, want %q", doneInput, "Hello world")
	}
	if finalItem == nil || finalItem.Type != "custom_tool_call" || finalItem.Input == nil || *finalItem.Input != "Hello world" || finalItem.Status != "completed" {
		t.Errorf("output_item.done item = %+v, want completed custom_tool_call with input", finalItem)
	}
	if !(addedIdx < firstDeltaIdx && firstDeltaIdx < lastDeltaIdx && lastDeltaIdx < doneIdx && doneIdx < itemDoneIdx) {
		t.Errorf("bad event order: added=%d delta=[%d,%d] done=%d item.done=%d (%v)",
			addedIdx, firstDeltaIdx, lastDeltaIdx, doneIdx, itemDoneIdx, order)
	}
}

func TestChatStreamConverterCustomToolInputDeltaEscapes(t *testing.T) {
	cases := []struct {
		name  string
		frags []string
		want  string
	}{
		{"split escapes", []string{`{"input": "a\`, `nb\u00`, `41c"}`}, "a\nbAc"},
		{"split surrogate pair", []string{`{"input": "x\uD83D`, `\uDE00y"}`}, "x😀y"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sc := NewChatStreamConverter("resp_test", "gpt-4o", customToolRequest())
			sc.OnDelta(&sdk.ChatCompletionChunk{
				ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_c1", Type: "function", Name: "apply_patch"}},
			}, nil)
			var deltas strings.Builder
			for _, frag := range tc.frags {
				for _, e := range sc.OnDelta(&sdk.ChatCompletionChunk{
					ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: frag}},
				}, nil) {
					if e.Type == "response.custom_tool_call_input.delta" {
						deltas.WriteString(e.Delta)
					}
				}
			}
			sc.OnFinish("tool_calls")
			var doneInput string
			for _, e := range sc.OnDone() {
				if e.Type == "response.custom_tool_call_input.delta" {
					deltas.WriteString(e.Delta)
				}
				if e.Type == "response.custom_tool_call_input.done" {
					require.NotNil(t, e.Input)
					doneInput = *e.Input
				}
			}
			if deltas.String() != tc.want {
				t.Errorf("concatenated deltas = %q, want %q", deltas.String(), tc.want)
			}
			if doneInput != tc.want {
				t.Errorf("done input = %q, want %q", doneInput, tc.want)
			}
		})
	}
}

func TestChatStreamConverterCustomToolInputFallbackSingleDelta(t *testing.T) {
	sc := NewChatStreamConverter("resp_test", "gpt-4o", customToolRequest())
	sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_c1", Type: "function", Name: "apply_patch"}},
	}, nil)
	for _, frag := range []string{`plain `, `patch text`} {
		for _, e := range sc.OnDelta(&sdk.ChatCompletionChunk{
			ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: frag}},
		}, nil) {
			if e.Type == "response.custom_tool_call_input.delta" {
				t.Errorf("unexpected mid-stream delta %q for non-wrapper arguments", e.Delta)
			}
		}
	}
	sc.OnFinish("tool_calls")
	var deltas []string
	var doneInput string
	for _, e := range sc.OnDone() {
		switch e.Type {
		case "response.custom_tool_call_input.delta":
			deltas = append(deltas, e.Delta)
		case "response.custom_tool_call_input.done":
			require.NotNil(t, e.Input)
			doneInput = *e.Input
		}
	}
	if len(deltas) != 1 || deltas[0] != "plain patch text" {
		t.Errorf("deltas = %v, want single catch-up delta with full arguments", deltas)
	}
	if doneInput != "plain patch text" {
		t.Errorf("done input = %q, want %q", doneInput, "plain patch text")
	}
}

func TestChatStreamConverterMixedFunctionAndCustomToolEvents(t *testing.T) {
	req := &ResponsesRequest{Model: "gpt-4o"}
	req.Input = stringInput("run tools")
	req.Tools = []ResponsesTool{
		{Type: "function", Name: "get_weather"},
		{Type: "custom", Name: "apply_patch"},
	}
	sc := NewChatStreamConverter("resp_test", "gpt-4o", req)
	sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_f", Type: "function", Name: "get_weather", Arguments: `{"city":"NYC"}`}},
	}, nil)
	sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{Index: 1, ID: "call_c", Type: "function", Name: "apply_patch", Arguments: `{"input":"p"}`}},
	}, nil)
	sc.OnFinish("tool_calls")
	events := sc.OnDone()

	sawFuncDone, sawCustomDone := false, false
	for _, e := range events {
		switch e.Type {
		case "response.function_call_arguments.delta", "response.function_call_arguments.done":
			if e.ItemID != "call_f" {
				t.Errorf("%s item_id = %q, want call_f", e.Type, e.ItemID)
			}
			if e.Type == "response.function_call_arguments.done" {
				sawFuncDone = true
				require.NotNil(t, e.Arguments)
				assert.Equal(t, `{"city":"NYC"}`, *e.Arguments)
			}
		case "response.custom_tool_call_input.delta", "response.custom_tool_call_input.done":
			if e.ItemID != "ctc_call_c" {
				t.Errorf("%s item_id = %q, want ctc_call_c", e.Type, e.ItemID)
			}
			if e.Type == "response.custom_tool_call_input.done" {
				sawCustomDone = true
				require.NotNil(t, e.Input)
				assert.Equal(t, "p", *e.Input)
			}
		}
	}
	if !sawFuncDone || !sawCustomDone {
		t.Errorf("missing terminal events: func=%v custom=%v", sawFuncDone, sawCustomDone)
	}
}

// Preserve reasoning, text and tool calls, including whitespace before real text.
func TestChatStreamConverterReasoningTextAndToolCallAllPreserved(t *testing.T) {
	req := &ResponsesRequest{Model: "qwen3-max"}
	req.Input = stringInput("解析《4.8 路由基础》课件并总结")

	sc := NewChatStreamConverter("resp_test", "qwen3-max", req)
	sc.OnStart()

	allEvents := []ResponsesSSEEvent{}
	allEvents = append(allEvents, sc.OnDelta(&sdk.ChatCompletionChunk{
		ReasoningContent: "The user wants a summary of the routing courseware",
	}, nil)...)
	allEvents = append(allEvents, sc.OnDelta(&sdk.ChatCompletionChunk{
		Content: "\n\n",
	}, nil)...)
	allEvents = append(allEvents, sc.OnDelta(&sdk.ChatCompletionChunk{
		Content: "我已经解析了《4.8 路由基础》课件。根据课程内容（路由简介、路由信息来源、IGP/EGP 分类）",
	}, nil)...)
	allEvents = append(allEvents, sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_714047", Type: "function", Name: "read_doc"}},
	}, nil)...)
	allEvents = append(allEvents, sc.OnDelta(&sdk.ChatCompletionChunk{
		ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: `{"path":"4.8.md"}`}},
	}, nil)...)
	sc.OnFinish("tool_calls")
	allEvents = append(allEvents, sc.OnDone()...)

	// An added item starts empty; a completed message must contain non-blank text.
	for _, e := range allEvents {
		if e.Type == "response.output_item.done" &&
			e.Item.Type == "message" && strings.TrimSpace(e.Item.Content[0].Text) == "" {
			t.Fatalf("blank message item leaked into event %s: %+v", e.Type, e.Item)
		}
	}

	var resp *ResponsesResponse
	for _, e := range allEvents {
		if e.Type == "response.completed" {
			resp = e.Response
		}
	}
	if resp == nil {
		t.Fatal("missing response.completed event")
	}
	want := []string{"reasoning", "message", "function_call"}
	if len(resp.Output) != len(want) {
		got := make([]string, 0, len(resp.Output))
		for _, it := range resp.Output {
			got = append(got, it.Type)
		}
		t.Fatalf("output types = %v, want %v", got, want)
	}
	for i, w := range want {
		if resp.Output[i].Type != w {
			t.Errorf("output[%d] type = %q, want %q", i, resp.Output[i].Type, w)
		}
	}
	if resp.Output[0].Summary[0].Text == "" {
		t.Error("reasoning item lost its text")
	}
	wantText := "\n\n我已经解析了《4.8 路由基础》课件。根据课程内容（路由简介、路由信息来源、IGP/EGP 分类）"
	if resp.Output[1].Content[0].Text != wantText {
		t.Errorf("message text = %q, want %q", resp.Output[1].Content[0].Text, wantText)
	}
	if resp.Output[2].Name != "read_doc" || resp.Output[2].Arguments != `{"path":"4.8.md"}` {
		t.Errorf("function_call = name %q args %q, want read_doc / {\"path\":\"4.8.md\"}",
			resp.Output[2].Name, resp.Output[2].Arguments)
	}
}

func TestResponseLogprobsAndSingleToolParity(t *testing.T) {
	// Both modes preserve token probabilities and match Chat's single-tool rule.
	parallel := false
	limit := 1
	req := &ResponsesRequest{ParallelToolCalls: &parallel, TopLogprobs: &limit}
	tokenLogprobs := []interface{}{map[string]interface{}{"token": "Hi", "logprob": -0.1, "top_logprobs": []interface{}{map[string]interface{}{"token": "Hi", "logprob": -0.1}}}}
	completion := &sdk.ChatCompletion{Content: "Hi", FinishReason: "tool_calls", ToolCalls: []sdk.ToolCall{{ID: "a", Function: sdk.FunctionCall{Name: "first", Arguments: `{}`}}, {ID: "b", Function: sdk.FunctionCall{Name: "second", Arguments: `{}`}}}}
	nonstream := ResponseFromCompletion(completion, "r", "m", req, tokenLogprobs)
	require.Len(t, nonstream.Output, 2)
	require.Len(t, nonstream.Output[0].Content[0].Logprobs, 1)
	entry := nonstream.Output[0].Content[0].Logprobs[0].(map[string]interface{})
	require.Len(t, entry["top_logprobs"], 1)
	sc := NewChatStreamConverter("r", "m", req)
	sc.OnStart()
	events := sc.OnDelta(&sdk.ChatCompletionChunk{Content: "Hi"}, tokenLogprobs)
	assert.Equal(t, nonstream.Output[0].Content[0].Logprobs, events[len(events)-1].Logprobs)
	sc.OnDelta(&sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "a", Name: "first", Arguments: `{}`}, {Index: 1, ID: "b", Name: "second", Arguments: `{}`}}}, nil)
	sc.OnFinish("tool_calls")
	events = sc.OnDone()
	assert.Equal(t, nonstream.Output, events[len(events)-1].Response.Output)
}

func TestChatStreamConverterSparseToolIndexes(t *testing.T) {
	// SDK indexes can be sparse; output_index addresses the emitted array.
	sc := NewChatStreamConverter("r", "m", nil)
	sc.OnStart()
	events := sc.OnDelta(&sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 3, ID: "a", Name: "first", Arguments: `{}`}, {Index: 7, ID: "b", Name: "second", Arguments: `{}`}}}, nil)
	events = append(events, sc.OnDone()...)
	response := events[len(events)-1].Response
	require.Len(t, response.Output, 2)
	for _, event := range events {
		if event.Type == "response.output_item.added" || event.Type == "response.output_item.done" {
			require.NotNil(t, event.OutputIndex)
			require.Less(t, *event.OutputIndex, len(response.Output))
			assert.Equal(t, event.Item.CallID, response.Output[*event.OutputIndex].CallID)
		}
	}
}

func TestChatStreamConverterKeepsOutputIndicesStable(t *testing.T) {
	// Interleaved text, reasoning and tool fragments must not reopen or reindex items.
	sc := NewChatStreamConverter("r1", "m", &ResponsesRequest{})
	events := sc.OnStart()
	for _, chunk := range []sdk.ChatCompletionChunk{
		{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "c1", Name: "read", Arguments: "{"}}},
		{Content: "before"},
		{ReasoningContent: "thinking"},
		{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: "}"}}},
		{Content: " after"},
	} {
		events = append(events, sc.OnDelta(&chunk, nil)...)
	}
	events = append(events, sc.OnDone()...)
	added := map[string]int{}
	done := map[string]int{}
	for _, ev := range events {
		if ev.Type == "response.output_item.added" {
			_, exists := added[ev.Item.ID]
			assert.False(t, exists, "item added twice: %s", ev.Item.ID)
			added[ev.Item.ID] = *ev.OutputIndex
		}
		if ev.Type == "response.output_item.done" {
			done[ev.Item.ID] = *ev.OutputIndex
		}
	}
	assert.Equal(t, added, done)
	resp := events[len(events)-1].Response
	require.NotNil(t, resp)
	require.Len(t, resp.Output, 3)
	for index, item := range resp.Output {
		assert.Equal(t, index, added[item.ID])
	}
	assert.Equal(t, "before after", resp.OutputText)
}

func TestChatStreamConverterPreservesEmptyArgumentsOnWire(t *testing.T) {
	// The terminal event must contain arguments:"", not omit or replace the value.
	sc := NewChatStreamConverter("r", "m", &ResponsesRequest{})
	sc.OnStart()
	sc.OnDelta(&sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Name: "read"}}}, nil)
	found := false
	for _, ev := range sc.OnDone() {
		if ev.Type == "response.function_call_arguments.done" {
			found = true
			raw, err := json.Marshal(ev)
			require.NoError(t, err)
			assert.Contains(t, string(raw), `"arguments":""`)
		}
	}
	assert.True(t, found)
}

func TestChatStreamConverterBuffersArgumentsUntilName(t *testing.T) {
	// A delayed tool name must not lose the earlier arguments or emit the wrong item kind.
	req := &ResponsesRequest{Tools: []ResponsesTool{{Type: "custom", Name: "edit"}}}
	sc := NewChatStreamConverter("r", "m", req)
	sc.OnStart()
	assert.Empty(t, sc.OnDelta(&sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "c1", Arguments: `{"input":"`}}}, nil))
	events := sc.OnDelta(&sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Name: "edit", Arguments: `hello"}`}}}, nil)
	events = append(events, sc.OnDone()...)
	var text string
	for _, ev := range events {
		if ev.Type == "response.custom_tool_call_input.delta" {
			text += ev.Delta
		}
	}
	assert.Equal(t, "hello", text)
	assert.Equal(t, "custom_tool_call", events[len(events)-1].Response.Output[0].Type)
}

func TestChatStreamConverterDelayedToolNameWithInterleavedOutput(t *testing.T) {
	// Buffered tools must not leave gaps in the client's output array.
	for _, tt := range []struct {
		name       string
		tool       ResponsesTool
		arguments  string
		outputType string
	}{
		{"Function", ResponsesTool{Type: "function", Name: "read"}, `{"path":"a"}`, "function_call"},
		{"Custom", ResponsesTool{Type: "custom", Name: "edit"}, `{"input":"hello"}`, "custom_tool_call"},
		{"ToolSearch", ResponsesTool{Type: "tool_search", Execution: "client"}, `{"query":"files"}`, "tool_search_call"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := &ResponsesRequest{Tools: []ResponsesTool{tt.tool, {Type: "function", Name: "other"}}}
			sc := NewChatStreamConverter("r", "m", req)
			name := sc.tc.Tools()[0].Function.Name
			events := sc.OnStart()
			for _, chunk := range []sdk.ChatCompletionChunk{
				{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "delayed", Arguments: tt.arguments[:1]}}},
				{Content: "working"},
				{ReasoningContent: "thinking"},
				{ToolCalls: []sdk.ToolCallDelta{{Index: 1, ID: "other", Name: "other", Arguments: `{}`}}},
				{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Name: name, Arguments: tt.arguments[1:]}}},
				{Content: " done"},
			} {
				events = append(events, sc.OnDelta(&chunk, nil)...)
			}
			sc.OnFinish("tool_calls")
			events = append(events, sc.OnDone()...)
			var added []ResponsesOutputItem
			var arguments string
			var input string
			for _, event := range events {
				if event.Type == "response.output_item.added" {
					require.NotNil(t, event.OutputIndex)
					require.Equal(t, len(added), *event.OutputIndex)
					added = append(added, event.Item)
				}
				if event.OutputIndex == nil {
					continue
				}
				index := *event.OutputIndex
				require.GreaterOrEqual(t, index, 0)
				require.Less(t, index, len(added), "event refers to an unannounced item: %s", event.Type)
				if event.ItemID != "" {
					assert.Equal(t, added[index].ID, event.ItemID)
				}
				if event.Type == "response.output_item.done" {
					assert.Equal(t, added[index].ID, event.Item.ID)
				}
				if index == 3 {
					if event.Type == "response.function_call_arguments.delta" {
						arguments += event.Delta
					}
					if event.Type == "response.custom_tool_call_input.delta" {
						input += event.Delta
					}
				}
			}
			require.Equal(t, "response.completed", events[len(events)-1].Type)
			response := events[len(events)-1].Response
			require.Len(t, response.Output, 4)
			require.Len(t, added, 4)
			for index, item := range response.Output {
				assert.Equal(t, added[index].ID, item.ID)
				assert.Equal(t, added[index].Type, item.Type)
			}
			assert.Equal(t, "working done", response.OutputText)
			assert.Equal(t, "other", response.Output[2].CallID)
			item := response.Output[3]
			assert.Equal(t, "delayed", item.CallID)
			assert.Equal(t, tt.outputType, item.Type)
			switch tt.outputType {
			case "function_call":
				assert.Equal(t, tt.arguments, arguments)
				assert.Equal(t, tt.arguments, item.Arguments)
			case "custom_tool_call":
				assert.Equal(t, "hello", input)
				require.NotNil(t, item.Input)
				assert.Equal(t, "hello", *item.Input)
				assert.Empty(t, arguments)
			case "tool_search_call":
				assert.Equal(t, map[string]interface{}{"query": "files"}, item.Arguments)
				assert.Empty(t, arguments)
				assert.Empty(t, input)
			}
		})
	}
}

func TestChatStreamConverterMissingToolNameAtEnd(t *testing.T) {
	// An unfinished tool must fail instead of emitting an unannounced item.
	for _, text := range []string{"", "working"} {
		t.Run(text, func(t *testing.T) {
			sc := NewChatStreamConverter("r", "m", nil)
			sc.OnStart()
			sc.OnDelta(&sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: `{}`}}}, nil)
			sc.OnDelta(&sdk.ChatCompletionChunk{Content: text}, nil)
			sc.OnFinish("tool_calls")
			events := sc.OnDone()
			require.Len(t, events, 1)
			assert.Equal(t, "response.failed", events[0].Type)
			require.NotNil(t, events[0].Response.Error)
			assert.Contains(t, events[0].Response.Error.Message, "name")
		})
	}
}

func TestChatStreamConverterFilteredToolWithoutName(t *testing.T) {
	// Tool filtering still happens before buffering or terminal validation.
	parallel := false
	for _, req := range []*ResponsesRequest{
		{ToolChoice: ResponsesToolChoice{Str: "none"}},
		{ParallelToolCalls: &parallel},
	} {
		sc := NewChatStreamConverter("r", "m", req)
		sc.OnStart()
		assert.Empty(t, sc.OnDelta(&sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 1, Arguments: `{}`}}}, nil))
		sc.OnDelta(&sdk.ChatCompletionChunk{Content: "hello"}, nil)
		sc.OnFinish("stop")
		events := sc.OnDone()
		require.Equal(t, "response.completed", events[len(events)-1].Type)
		require.Len(t, events[len(events)-1].Response.Output, 1)
		assert.Equal(t, "hello", events[len(events)-1].Response.OutputText)
	}
}

func TestChatStreamConverterCustomInputPresence(t *testing.T) {
	// Empty custom input is required on the wire in both streaming and nonstreaming results.
	for _, input := range []string{"", "now"} {
		t.Run(input, func(t *testing.T) {
			req := &ResponsesRequest{Tools: []ResponsesTool{{Type: "custom", Name: "refresh"}}}
			args, err := json.Marshal(map[string]string{"input": input})
			require.NoError(t, err)
			completion := &sdk.ChatCompletion{ToolCalls: []sdk.ToolCall{{ID: "c", Function: sdk.FunctionCall{Name: "refresh", Arguments: string(args)}}}}
			result := ResponseFromCompletion(completion, "r", "m", req, nil)
			items := []ResponsesOutputItem{result.Output[0]}
			sc := NewChatStreamConverter("r", "m", req)
			events := sc.OnStart()
			events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "c", Name: "refresh", Arguments: string(args)}}}, nil)...)
			sc.OnFinish("tool_calls")
			events = append(events, sc.OnDone()...)
			done := 0
			for _, event := range events {
				switch event.Type {
				case "response.output_item.added", "response.output_item.done":
					items = append(items, event.Item)
				case "response.custom_tool_call_input.done":
					done++
					wire, err := json.Marshal(event)
					require.NoError(t, err)
					var fields map[string]json.RawMessage
					require.NoError(t, json.Unmarshal(wire, &fields))
					want, err := json.Marshal(input)
					require.NoError(t, err)
					assert.Equal(t, string(want), string(fields["input"]))
				case "response.completed":
					items = append(items, event.Response.Output...)
				}
			}
			assert.Equal(t, 1, done)
			for _, item := range items {
				wire, err := json.Marshal(item)
				require.NoError(t, err)
				var fields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(wire, &fields))
				want := input
				if item.Status == "in_progress" { // The added item precedes input deltas.
					want = ""
				}
				expected, err := json.Marshal(want)
				require.NoError(t, err)
				assert.Equal(t, string(expected), string(fields["input"]))
				assert.NotContains(t, fields, "content")
			}
		})
	}
}

func TestChatStreamConverterTextPartAddedOnce(t *testing.T) {
	// Apply the wire events as an append-based client to detect duplicate content parts.
	for _, reasoning := range []string{"", "thinking"} {
		t.Run(reasoning, func(t *testing.T) {
			sc := NewChatStreamConverter("r", "m", nil)
			events := sc.OnStart()
			if reasoning != "" {
				events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{ReasoningContent: reasoning}, nil)...)
			}
			for _, text := range []string{"hello", " ", "world"} {
				events = append(events, sc.OnDelta(&sdk.ChatCompletionChunk{Content: text}, nil)...)
			}
			sc.OnFinish("stop")
			events = append(events, sc.OnDone()...)
			var content []ResponsesOutputContent
			added := 0
			for _, event := range events {
				wire, err := json.Marshal(event)
				require.NoError(t, err)
				var decoded ResponsesSSEEvent
				require.NoError(t, json.Unmarshal(wire, &decoded))
				switch decoded.Type {
				case "response.output_item.added":
					if decoded.Item.Type == "message" {
						require.NotNil(t, decoded.Item.Content, string(wire))
						require.Empty(t, decoded.Item.Content)
						content = decoded.Item.Content
					}
				case "response.content_part.added":
					added++
					require.Equal(t, len(content), *decoded.ContentIndex)
					content = append(content, *decoded.Part)
				case "response.output_text.delta":
					require.Less(t, *decoded.ContentIndex, len(content))
					content[*decoded.ContentIndex].Text += decoded.Delta
				case "response.output_item.done":
					if decoded.Item.Type == "message" {
						assert.Equal(t, decoded.Item.Content, content)
					}
				}
			}
			assert.Equal(t, 1, added)
			require.Len(t, content, 1)
			assert.Equal(t, "hello world", content[0].Text)
		})
	}
}
