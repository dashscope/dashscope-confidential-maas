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

package openai

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"github.com/dashscope/dashscope-confidential-maas/internal/proxy/openai/responseapi"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

func (h *handler) responses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "method not allowed", "", "")
		return
	}

	body, err := readRequestBody(w, r)
	if err != nil {
		writeRequestBodyError(w, err)
		return
	}
	defer r.Body.Close()
	if h.debug {
		log.Printf("[DEBUG] proxy HTTP request method=%s request_uri=%q body_bytes=%d body=%q", r.Method, r.URL.RequestURI(), len(body), body)
	}

	var respReq responseapi.ResponsesRequest
	if err := json.Unmarshal(body, &respReq); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, jsonUnmarshalMessage(err), "", "")
		return
	}
	if !h.validateRequestedModel(w, respReq.Model) {
		return
	}
	if fieldErr := validateResponsesRequestSemantics(&respReq, body); fieldErr != nil {
		writeOpenAIError(w, http.StatusBadRequest, fieldErr.Message, fieldErr.Code, "")
		return
	}

	sdkReq := responseapi.RequestToSDK(&respReq)
	if fieldErr := prepareResponsesChatRequest(&respReq, sdkReq); fieldErr != nil {
		writeOpenAIError(w, http.StatusBadRequest, fieldErr.Message, fieldErr.Code, "")
		return
	}

	requestID := uuid.New().String()
	respID := "resp_" + requestID
	stream := respReq.Stream != nil && *respReq.Stream

	if !h.acquireInferenceSlot(w, requestID) {
		return
	}
	defer h.releaseInferenceSlot()

	responseModel := respReq.Model
	backendModel := h.backendModel(respReq.Model)

	requestStartedAt := time.Now()
	log.Printf("[INFO] request started local_request_id=%q id=%s endpoint=/v1/responses stream=%t backend_model=%q served_model_name=%q", requestID, respID, stream, backendModel, responseModel)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	completion, err := h.manager.Chat(ctx, backendModel, affinityHeaders(r.Header, promptCacheKeyHint(respReq.PromptCacheKey)), sdkReq)
	if err != nil {
		if completion != nil {
			sdk.SetPTUOverflowHeader(w.Header(), completion.PTUOverflow)
		}
		log.Printf("[WARN] request failed local_request_id=%q id=%s request_id=%s phase=manager_chat duration_ms=%d error=%v", requestID, respID, sdk.RequestIDFromError(err), time.Since(requestStartedAt).Milliseconds(), err)
		writeSDKError(w, err, requestID)
		return
	}
	if stream {
		respID, err = h.writeResponsesStream(w, completion, &respReq, respID, responseModel)
		if err != nil {
			cancel()
			// Channel close synchronizes the final completion fields.
			for range completion.Chunks {
			}
			log.Printf("[WARN] responses stream write failed id=%s request_id=%s error=%v", respID, completion.RequestID, err)
		}
	} else {
		if completion.RequestID != "" {
			w.Header()["x-request-id"] = []string{completion.RequestID}
			respID = "resp_" + completion.RequestID
		}
		log.Printf("[INFO] cmaas request mapped local_request_id=%q id=%s request_id=%s stream=false", requestID, respID, completion.RequestID)
		h.writeResponsesResult(w, completion, &respReq, respID, responseModel)
	}
	cached := sdk.CachedTokensFromUsage(completion.Usage)
	log.Printf("[INFO] request finished local_request_id=%q id=%s request_id=%s stream=%t duration_ms=%d prompt_tokens=%d completion_tokens=%d cached_tokens=%d cache_hit_pct=%s context_error=%v stream_error=%v",
		requestID, respID, completion.RequestID, stream, time.Since(requestStartedAt).Milliseconds(),
		completion.Usage.PromptTokens, completion.Usage.CompletionTokens, cached, sdk.CacheHitPct(cached, completion.Usage.PromptTokens),
		ctx.Err(), completion.Error)
}

func (h *handler) writeResponsesResult(w http.ResponseWriter, completion *sdk.ChatCompletion, req *responseapi.ResponsesRequest, respID, responseModel string) {
	sdk.SetPTUOverflowHeader(w.Header(), completion.PTUOverflow)
	result := *completion
	result.ToolCalls = ensureToolCallIDs(completion.ToolCalls)
	resp := responseapi.ResponseFromCompletion(&result, respID, responseModel, req, responsesLogprobs(completion.Logprobs, req.TopLogprobs))
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("[WARN] failed to encode responses result id=%s error=%v", respID, err)
	}
}

func (h *handler) writeResponsesStream(w http.ResponseWriter, completion *sdk.ChatCompletion, req *responseapi.ResponsesRequest, respID, responseModel string) (string, error) {
	flusher, canFlush := w.(http.Flusher)
	if !canFlush {
		writeOpenAIError(w, http.StatusInternalServerError, "streaming not supported", "", "")
		return respID, fmt.Errorf("streaming not supported")
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	var serviceTier string
	sequence := 0
	writeEvent := func(ev responseapi.ResponsesSSEEvent) error {
		if ev.Response != nil && ev.Response.Status != "failed" {
			ev.Response.ServiceTier = serviceTier
		}
		ev.SequenceNumber = sequence
		sequence++
		data, err := json.Marshal(ev)
		if err != nil {
			log.Printf("[WARN] responses stream marshal failed id=%s error=%v", respID, err)
			return err
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data); err != nil {
			return err
		}
		flusher.Flush()
		return nil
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
	localID := strings.TrimPrefix(respID, "resp_")
	if gatewayID != "" {
		w.Header()["x-request-id"] = []string{gatewayID}
		respID = "resp_" + gatewayID
	}
	log.Printf("[INFO] cmaas request mapped local_request_id=%q id=%s request_id=%s stream=true", localID, respID, gatewayID)
	serviceTier = chunk.ServiceTier
	conv := responseapi.NewChatStreamConverter(respID, responseModel, req)
	for _, ev := range conv.OnStart() {
		if err := writeEvent(ev); err != nil {
			return respID, err
		}
	}

	for ; more; chunk, more = <-completion.Chunks {
		for _, ev := range conv.OnDelta(&chunk, responsesLogprobs(chunk.Logprobs, req.TopLogprobs)) {
			if err := writeEvent(ev); err != nil {
				return respID, err
			}
		}
	}

	if completion.Error != nil {
		status, msg, code, _ := sdkErrorContract(completion.Error, "")
		errType, code := openAIErrorContract(status, code)

		for _, ev := range conv.OnError(errType, code, msg) {
			if err := writeEvent(ev); err != nil {
				return respID, err
			}
		}
		return respID, nil
	}

	conv.OnFinish(completion.FinishReason)
	conv.AddFinishLogprobs(responsesLogprobs(completion.FinishLogprobs, req.TopLogprobs))
	serviceTier = completion.ServiceTier
	conv.SetUsage(responseapi.UsageFromSDK(&completion.Usage))

	for _, ev := range conv.OnDone() {
		if err := writeEvent(ev); err != nil {
			return respID, err
		}
	}
	return respID, nil
}

// responsesLogprobs reuses Chat normalization and selects the content token
// array required by the Responses wire format.
func responsesLogprobs(raw json.RawMessage, limit *int) []interface{} {
	normalized, _ := openAILogprobs(raw, limit).(map[string]interface{})
	content, _ := normalized["content"].([]interface{})
	return content
}
