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
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// streamToolBlock retains arguments only until the tool name is available.
// index is -1 until its Anthropic block starts; ID/name are immutable afterward.
type streamToolBlock struct {
	index     int
	toolIndex int
	id        string
	name      string
	pending   []string
}

func (h *handler) writeStream(w http.ResponseWriter, completion *sdk.ChatCompletion, id, requestID, model string, toolChoiceNone bool) error {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeAnthropicError(w, http.StatusInternalServerError, "", "streaming not supported", requestID)
		return fmt.Errorf("streaming not supported")
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	var writeErr error
	writeEvent := func(name string, payload any) {
		if writeErr != nil {
			return
		}
		data, err := json.Marshal(payload)
		if err == nil {
			_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, data)
		}
		if err != nil {
			writeErr = fmt.Errorf("failed to write %s: %w", name, err)
			return
		}
		flusher.Flush()
	}

	// The first receive synchronizes the gateway ID with any SDK retry before output.
	var chunk sdk.ChatCompletionChunk
	var more bool
	if completion.Chunks != nil {
		chunk, more = <-completion.Chunks
	}
	sdk.SetPTUOverflowHeader(w.Header(), chunk.PTUOverflow || (!more && completion.PTUOverflow))
	gatewayID := completion.RequestID
	if !more {
		if errorID := sdk.RequestIDFromError(completion.Error); errorID != "" {
			gatewayID = errorID
		}
	}
	if gatewayID != "" {
		w.Header()["x-request-id"] = []string{gatewayID}
		id = "msg_" + gatewayID
		requestID = gatewayID
	}

	// 1. message_start — usage filled in finally by message_delta.
	// The SDK updates completion.Usage until Chunks closes; do not read it here.
	// Per Anthropic spec the message_start event must not carry request_id
	// at any level (neither inside .message nor at the event top level).
	// The correlation id is already in .message.id (msg_<requestID>).
	startMsg := anthropicResponse{
		ID:           id,
		Type:         "message",
		Role:         "assistant",
		Content:      []any{},
		Model:        model,
		StopReason:   nil, // null per Anthropic spec until message_delta finalizes it
		StopSequence: nil,
		Usage:        anthropicUsage{ServiceTier: chunk.ServiceTier},
	}
	writeEvent("message_start", map[string]any{
		"type":    "message_start",
		"message": startMsg,
	})
	if writeErr != nil {
		return writeErr
	}

	toolsByIndex := make(map[int]*streamToolBlock)
	var tools []*streamToolBlock
	textBlockIdx := -1
	textBlockKind := ""
	nextAnthIdx := 0
	nextStopIdx := 0
	sawToolCall := false
	// A thinking block after an open tool may close after later blocks have started.
	openThinking := make(map[int]bool)

	writeDelta := func(index int, kind, field, fragment string) {
		writeEvent("content_block_delta", map[string]any{
			"type": "content_block_delta", "index": index,
			"delta": map[string]any{"type": kind + "_delta", field: fragment},
		})
	}
	stopNextBlock := func() {
		if openThinking[nextStopIdx] {
			writeDelta(nextStopIdx, "signature", "signature", "")
			delete(openThinking, nextStopIdx)
		}
		writeEvent("content_block_stop", map[string]any{"type": "content_block_stop", "index": nextStopIdx})
		nextStopIdx++
	}
	startBlock := func(content map[string]any) int {
		// Finish the previous text/thinking run before starting the next block.
		// An earlier open tool has no per-call finish marker in Chat, so it and
		// all later blocks must finish in index order at successful stream end.
		if textBlockIdx == nextStopIdx {
			stopNextBlock()
		}
		textBlockIdx = -1
		index := nextAnthIdx
		nextAnthIdx++
		if content["type"] == "thinking" {
			content["signature"] = ""
			openThinking[index] = true
		}
		writeEvent("content_block_start", map[string]any{
			"type": "content_block_start", "index": index, "content_block": content,
		})
		return index
	}
	writeText := func(kind, text string) {
		if textBlockIdx == -1 || textBlockKind != kind {
			textBlockIdx = startBlock(map[string]any{"type": kind, kind: ""})
			textBlockKind = kind
		}
		writeDelta(textBlockIdx, kind, kind, text)
	}

	writeTool := func(d sdk.ToolCallDelta) {
		if d.ID == "" && d.Name == "" && d.Arguments == "" {
			return // Ignore empty backend fragments, not genuine tool metadata.
		}
		sawToolCall = true
		block, ok := toolsByIndex[d.Index]
		if !ok {
			block = &streamToolBlock{index: -1, toolIndex: d.Index}
			toolsByIndex[d.Index] = block
			tools = append(tools, block)
		}
		// Capture missing metadata before start, but never replace an existing
		// ID/name (including an ID generated when the tool starts).
		if block.index == -1 {
			if block.id == "" && d.ID != "" {
				block.id = d.ID
			}
			if strings.TrimSpace(block.name) == "" && d.Name != "" {
				block.name = d.Name
			}
			if strings.TrimSpace(block.name) == "" {
				if d.Arguments != "" {
					block.pending = append(block.pending, d.Arguments)
				}
				return // Other blocks can stream while this tool waits for its name.
			}
			if block.id == "" {
				block.id = "toolu_" + uuid.New().String()
			}
			block.index = startBlock(map[string]any{
				"type": "tool_use", "id": block.id, "name": block.name, "input": map[string]any{},
			})
			for _, fragment := range block.pending {
				writeDelta(block.index, "input_json", "partial_json", fragment)
			}
			block.pending = nil
		}
		if d.Arguments != "" {
			textBlockIdx = -1
			writeDelta(block.index, "input_json", "partial_json", d.Arguments)
		}
	}

	writeStreamError := func(err error) {
		log.Printf("[WARN] streaming error id=%s request_id=%s error=%v", id, requestID, err)
		// Do not complete partial blocks: consumers may execute tools on stop.
		_, errType, message, requestID := anthropicSDKErrorDetails(err, requestID)
		writeEvent("error", map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    errType,
				"message": message,
			},
			"id":         id,
			"request_id": requestID,
		})
	}

	for ; more; chunk, more = <-completion.Chunks {
		if chunk.ReasoningContent != "" {
			writeText("thinking", chunk.ReasoningContent)
		}
		if chunk.Reasoning != "" && chunk.ReasoningContent == "" {
			writeText("thinking", chunk.Reasoning)
		}
		if chunk.Content != "" {
			writeText("text", chunk.Content)
		}
		for _, tc := range chunk.ToolCalls {
			if toolChoiceNone {
				continue // suppress tool calls when tool_choice is "none"
			}
			writeTool(tc)
			if writeErr != nil {
				return writeErr
			}
		}
		if writeErr != nil {
			return writeErr
		}
	}

	if completion.Error != nil {
		if completion.RequestID != "" {
			requestID = completion.RequestID
		}
		writeStreamError(completion.Error)
		return completion.Error
	}

	// Validate every tool before finalizing the remaining blocks.
	for _, block := range tools {
		if block.index == -1 {
			err := fmt.Errorf("tool call at index %d is missing a non-empty name", block.toolIndex)
			writeStreamError(err)
			return err
		}
	}
	for nextStopIdx < nextAnthIdx {
		stopNextBlock()
		if writeErr != nil {
			return writeErr
		}
	}

	stopReason := mapStopReason(completion.FinishReason, sawToolCall)
	stopSequence := matchedStopSequence(completion.FinishMatchedStop)
	if completion.FinishReason == "stop" && !sawToolCall && stopSequence != nil {
		stopReason = "stop_sequence"
	}
	writeEvent("message_delta", map[string]any{
		"type": "message_delta",
		"delta": map[string]any{
			"stop_reason":   stopReason,
			"stop_sequence": stopSequence,
		},
		"usage": mapAnthropicUsage(completion),
	})

	writeEvent("message_stop", map[string]any{"type": "message_stop"})
	return writeErr
}
