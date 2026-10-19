package responseapi

import (
	"fmt"
	"strings"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

type toolCallState struct {
	id          string
	name        string
	argBuf      string
	started     bool
	outputIndex int

	// custom calls wrap their input in function arguments.
	// inputPrefix tracks the decoded input already emitted.
	custom      bool
	search      bool
	inputPrefix string
}

type ChatStreamConverter struct {
	respID          string
	msgID           string
	reasoningID     string
	model           string
	created         int64
	text            string
	reasoning       string
	finishReason    string
	usage           *ResponsesUsage
	reasoningEcho   *ResponsesReasoning
	maxOutputTokens *int

	reasoningIndex int
	textIndex      int
	outputCount    int
	hasReasoning   bool
	hasText        bool

	req      *ResponsesRequest
	logprobs []interface{}

	toolStates map[int]*toolCallState
	toolOrder  []int
	tc         *ToolContext
}

// SetUsage records final usage and must be called before OnDone.
func (sc *ChatStreamConverter) SetUsage(u *ResponsesUsage) {
	sc.usage = u
}

func NewChatStreamConverter(id, model string, req *ResponsesRequest) *ChatStreamConverter {
	sc := &ChatStreamConverter{
		respID:      id,
		msgID:       id + "_msg_0",
		reasoningID: id + "_rs_0",
		model:       model,
		toolStates:  make(map[int]*toolCallState),
		tc:          NewToolContextFromRequest(req),
		req:         req,
	}
	if req != nil {
		sc.reasoningEcho = req.Reasoning
		sc.maxOutputTokens = req.MaxOutputTokens
	}
	return sc
}

func (sc *ChatStreamConverter) OnStart() []ResponsesSSEEvent {
	sc.created = time.Now().Unix()
	return []ResponsesSSEEvent{
		{Type: "response.created", Response: sc.emptyResponse("in_progress")},
		{Type: "response.in_progress", Response: sc.emptyResponse("in_progress")},
	}
}

// OnDelta consumes a decrypted SDK chunk and token probabilities already
// normalized by the proxy using the shared Chat rules.
func (sc *ChatStreamConverter) OnDelta(chunk *sdk.ChatCompletionChunk, tokenLogprobs []interface{}) []ResponsesSSEEvent {
	events := []ResponsesSSEEvent{}

	reasoning := chunk.ReasoningContent
	if reasoning == "" {
		reasoning = chunk.Reasoning
	}
	content := chunk.Content

	if reasoning != "" {
		if !sc.hasReasoning {
			events = append(events, sc.startReasoningBlock()...)
		}
		sc.reasoning += reasoning
		events = append(events, sc.reasoningTextDelta(reasoning))
	}

	sc.logprobs = append(sc.logprobs, tokenLogprobs...)
	if content != "" {
		textEvents := sc.feedText(content)
		for i := range textEvents {
			if textEvents[i].Type == "response.output_text.delta" {
				textEvents[i].Logprobs = tokenLogprobs
			}
		}
		events = append(events, textEvents...)
	}

	for _, call := range chunk.ToolCalls {
		if sc.req != nil && (sc.req.ToolChoice.Str == "none" || (sc.req.ParallelToolCalls != nil && !*sc.req.ParallelToolCalls && call.Index > 0)) {
			continue
		}

		idx := call.Index
		existing, ok := sc.toolStates[idx]
		if !ok {
			existing = &toolCallState{id: fmt.Sprintf("%s_call_%d", sc.respID, idx)}
			sc.toolStates[idx] = existing
			sc.toolOrder = append(sc.toolOrder, idx)
		}
		if call.ID != "" && !existing.started {
			existing.id = call.ID
		}
		if call.Name != "" && !existing.started {
			existing.name = call.Name
		}
		if call.Arguments != "" {
			existing.argBuf += call.Arguments
		}
		if existing.name == "" {
			continue
		}
		argumentsDelta := call.Arguments
		if !existing.started {
			existing.outputIndex = sc.outputCount
			sc.outputCount++
			argumentsDelta = existing.argBuf
			existing.started = true
			if spec, ok := sc.tc.Lookup(existing.name); ok {
				existing.custom = spec.kind == toolKindCustom
				existing.search = spec.kind == toolKindToolSearch
			}
			outIdx := existing.outputIndex
			events = append(events, ResponsesSSEEvent{
				Type:        "response.output_item.added",
				OutputIndex: &outIdx,
				Item:        toResponseToolCall(existing.id, existing.name, "", sc.tc, "in_progress"),
			})
		}
		outIdx := existing.outputIndex
		if existing.custom {
			events = append(events, sc.customInputDeltaEvents(existing, outIdx)...)
		} else if !existing.search && argumentsDelta != "" {
			events = append(events, ResponsesSSEEvent{
				Type:        "response.function_call_arguments.delta",
				OutputIndex: &outIdx,
				Delta:       argumentsDelta,
				ItemID:      existing.id,
			})
		}
	}

	return events
}

// customInputDeltaEvents emits newly decoded custom-tool input.
// Incomplete fragments are buffered until more arguments arrive or OnDone runs.
func (sc *ChatStreamConverter) customInputDeltaEvents(st *toolCallState, outIdx int) []ResponsesSSEEvent {
	prefix, ok := extractCustomInputPrefix(st.argBuf)
	if !ok || len(prefix) <= len(st.inputPrefix) || !strings.HasPrefix(prefix, st.inputPrefix) {
		return nil
	}
	delta := prefix[len(st.inputPrefix):]
	st.inputPrefix = prefix
	return []ResponsesSSEEvent{{
		Type:        "response.custom_tool_call_input.delta",
		OutputIndex: &outIdx,
		ItemID:      customToolItemID(st.id),
		Delta:       delta,
	}}
}

// OnFinish records the terminal SDK finish reason before OnDone.
func (sc *ChatStreamConverter) OnFinish(finishReason string) {
	sc.finishReason = finishReason
}

func (sc *ChatStreamConverter) OnDone() []ResponsesSSEEvent {
	events := []ResponsesSSEEvent{}

	for _, call := range sc.toolStates {
		if !call.started {
			return sc.OnError("api_error", "invalid_tool_call", "tool call is missing a name")
		}
		if !validSearchArguments(call.name, call.argBuf, sc.tc) {
			return sc.OnError("api_error", "invalid_tool_arguments", "tool_search arguments must be a JSON object")
		}
	}

	if sc.hasReasoning {
		events = append(events, sc.closeReasoningBlock()...)
	}
	if sc.hasText {
		events = append(events, sc.closeTextBlock()...)
	}

	for _, idx := range sc.toolOrder {
		call := sc.toolStates[idx]
		outIdx := call.outputIndex
		args := call.argBuf
		if call.custom {
			full := customToolInputFromChatArguments(args)
			if rest := customInputCatchUp(full, call.inputPrefix); rest != "" {
				events = append(events, ResponsesSSEEvent{
					Type:        "response.custom_tool_call_input.delta",
					OutputIndex: &outIdx,
					ItemID:      customToolItemID(call.id),
					Delta:       rest,
				})
				call.inputPrefix = full
			}
			events = append(events, ResponsesSSEEvent{
				Type:        "response.custom_tool_call_input.done",
				OutputIndex: &outIdx,
				ItemID:      customToolItemID(call.id),
				Input:       &full,
			})
		} else if !call.search {
			events = append(events, ResponsesSSEEvent{
				Type:        "response.function_call_arguments.done",
				OutputIndex: &outIdx,
				ItemID:      call.id,
				Arguments:   &args,
			})
		}
		events = append(events, ResponsesSSEEvent{
			Type:        "response.output_item.done",
			OutputIndex: &outIdx,
			Item:        toResponseToolCall(call.id, call.name, args, sc.tc, "completed"),
		})
	}

	status := finishReasonToStatus(sc.finishReason)
	details := incompleteDetails(sc.finishReason)
	if details != nil {
		status = "incomplete"
	}
	resp := sc.fullResponse(status)
	resp.IncompleteDetails = details

	// OpenAI terminates a truncated response with response.incomplete;
	// response.completed is only emitted for fully completed responses.
	eventType := "response.completed"
	if status == "incomplete" {
		eventType = "response.incomplete"
	}
	events = append(events, ResponsesSSEEvent{
		Type:     eventType,
		Response: resp,
	})
	return events
}

// OnError emits response.failed using the supplied error fields.
func (sc *ChatStreamConverter) OnError(errType, code, msg string) []ResponsesSSEEvent {
	resp := sc.emptyResponse("failed")
	resp.Error = &ResponsesError{Type: errType, Code: code, Message: msg}
	return []ResponsesSSEEvent{{Type: "response.failed", Response: resp}}
}

func (sc *ChatStreamConverter) startReasoningBlock() []ResponsesSSEEvent {
	sc.hasReasoning = true
	sc.reasoningIndex = sc.outputCount
	sc.outputCount++
	idx := sc.reasoningIndex
	return []ResponsesSSEEvent{
		{
			Type:        "response.output_item.added",
			OutputIndex: &idx,
			Item: ResponsesOutputItem{
				Type:    "reasoning",
				ID:      sc.reasoningID,
				Status:  "in_progress",
				Summary: []ResponsesContentPart{},
				Content: []ResponsesOutputContent{},
			},
		},
	}
}

func (sc *ChatStreamConverter) reasoningTextDelta(delta string) ResponsesSSEEvent {
	idx := sc.reasoningIndex
	cidx := 0
	return ResponsesSSEEvent{
		Type:         "response.reasoning_text.delta",
		OutputIndex:  &idx,
		ContentIndex: &cidx,
		ItemID:       sc.reasoningID,
		Delta:        delta,
	}
}

func (sc *ChatStreamConverter) closeReasoningBlock() []ResponsesSSEEvent {
	idx := sc.reasoningIndex
	cidx := 0
	full := sc.reasoning
	return []ResponsesSSEEvent{
		{
			Type:         "response.reasoning_text.done",
			OutputIndex:  &idx,
			ContentIndex: &cidx,
			ItemID:       sc.reasoningID,
			Text:         full,
		},
		{
			Type:        "response.output_item.done",
			OutputIndex: &idx,
			Item:        reasoningOutputItem(sc.reasoningID, full),
		},
	}
}

// feedText preserves text deltas, including whitespace.
func (sc *ChatStreamConverter) feedText(part string) []ResponsesSSEEvent {
	events := []ResponsesSSEEvent{}
	if !sc.hasText {
		events = append(events, sc.startTextBlock()...)
	}
	sc.text += part
	idx := sc.textIndex
	cidx := 0
	events = append(events, ResponsesSSEEvent{
		Type:         "response.output_text.delta",
		OutputIndex:  &idx,
		ContentIndex: &cidx,
		ItemID:       sc.msgID,
		Delta:        part,
	})
	return events
}

func (sc *ChatStreamConverter) startTextBlock() []ResponsesSSEEvent {
	sc.hasText = true
	sc.textIndex = sc.outputCount
	sc.outputCount++
	idx := sc.textIndex
	cidx := 0
	return []ResponsesSSEEvent{
		{
			Type:        "response.output_item.added",
			OutputIndex: &idx,
			Item: ResponsesOutputItem{
				Type:    "message",
				ID:      sc.msgID,
				Status:  "in_progress",
				Role:    "assistant",
				Content: []ResponsesOutputContent{},
			},
		},
		{
			Type:         "response.content_part.added",
			OutputIndex:  &idx,
			ContentIndex: &cidx,
			ItemID:       sc.msgID,
			Part:         &ResponsesOutputContent{Type: "output_text", Text: "", Annotations: []interface{}{}},
		},
	}
}

func (sc *ChatStreamConverter) closeTextBlock() []ResponsesSSEEvent {
	idx := sc.textIndex
	cidx := 0
	return []ResponsesSSEEvent{
		{
			Type:         "response.output_text.done",
			OutputIndex:  &idx,
			ContentIndex: &cidx,
			ItemID:       sc.msgID,
			Text:         sc.text,
			Logprobs:     sc.logprobs,
		},
		{
			Type:         "response.content_part.done",
			OutputIndex:  &idx,
			ContentIndex: &cidx,
			ItemID:       sc.msgID,
			Part:         &ResponsesOutputContent{Type: "output_text", Text: sc.text, Logprobs: sc.logprobs, Annotations: []interface{}{}},
		},
		{
			Type:        "response.output_item.done",
			OutputIndex: &idx,
			Item: ResponsesOutputItem{
				Type:    "message",
				ID:      sc.msgID,
				Status:  "completed",
				Role:    "assistant",
				Content: []ResponsesOutputContent{{Type: "output_text", Text: sc.text, Logprobs: sc.logprobs, Annotations: []interface{}{}}},
			},
		},
	}
}

func (sc *ChatStreamConverter) emptyResponse(status string) *ResponsesResponse {
	return &ResponsesResponse{
		ID:              sc.respID,
		Object:          "response",
		CreatedAt:       sc.created,
		Model:           sc.model,
		Status:          status,
		Output:          []ResponsesOutputItem{},
		Reasoning:       sc.reasoningEcho,
		MaxOutputTokens: sc.maxOutputTokens,
	}
}

func (sc *ChatStreamConverter) fullResponse(status string) *ResponsesResponse {
	out := make([]ResponsesOutputItem, sc.outputCount)

	if sc.hasReasoning {
		out[sc.reasoningIndex] = reasoningOutputItem(sc.reasoningID, sc.reasoning)
	}
	if sc.hasText {
		out[sc.textIndex] = ResponsesOutputItem{
			Type:    "message",
			ID:      sc.msgID,
			Status:  "completed",
			Role:    "assistant",
			Content: []ResponsesOutputContent{{Type: "output_text", Text: sc.text, Logprobs: sc.logprobs, Annotations: []interface{}{}}},
		}
	}

	for _, idx := range sc.toolOrder {
		call := sc.toolStates[idx]
		args := call.argBuf
		out[call.outputIndex] = toResponseToolCall(call.id, call.name, args, sc.tc, "completed")
	}

	resp := &ResponsesResponse{
		ID:              sc.respID,
		Object:          "response",
		CreatedAt:       sc.created,
		Model:           sc.model,
		Status:          status,
		Output:          out,
		Usage:           sc.usage,
		Reasoning:       sc.reasoningEcho,
		MaxOutputTokens: sc.maxOutputTokens,
	}
	if sc.text != "" {
		resp.OutputText = sc.text
	}
	return resp
}

// AddFinishLogprobs includes token probabilities carried by the terminal SDK
// choice instead of a text chunk, as the Chat streaming writer does.
func (sc *ChatStreamConverter) AddFinishLogprobs(tokenLogprobs []interface{}) {
	sc.logprobs = append(sc.logprobs, tokenLogprobs...)
}
