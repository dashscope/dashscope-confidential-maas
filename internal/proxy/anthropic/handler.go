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
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

const (
	maxRequestBodyBytes      int64 = 128 * 1024 * 1024
	cmaasProxyAffinityHeader       = "X-DashScope-CMaaS-Proxy-Affinity"
)

type handler struct {
	debug             bool
	manager           *sdk.SessionManager
	apiKeyPassthrough bool
	models            []string
	servedModelName   string
	inferenceSlots    chan struct{}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/messages", "/messages":
		h.messages(w, r)
	case "/v1/models", "/models":
		h.listModels(w, r)
	default:
		http.NotFound(w, r)
	}
}

// listModels is a static compatibility list, not a catalog or allowlist.
// Deprecated: /v1/models and /models will be removed in v0.4.0.
func (h *handler) listModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAnthropicError(w, http.StatusMethodNotAllowed, "", "method not allowed", "")
		return
	}
	names := h.models
	if h.servedModelName != "" {
		names = []string{h.servedModelName}
	}
	data := make([]map[string]interface{}, 0, len(names))
	for _, model := range names {
		data = append(data, map[string]interface{}{
			"type": "model", "id": model, "display_name": model,
			"created_at": "1970-01-01T00:00:00Z",
		})
	}
	var firstID, lastID interface{}
	if len(names) > 0 {
		firstID, lastID = names[0], names[len(names)-1]
	}
	resp := map[string]interface{}{
		"data":     data,
		"has_more": false,
		"first_id": firstID,
		"last_id":  lastID,
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// jsonUnmarshalMessage rewrites Go's json decode errors into user-friendly
// messages matching the test expectations for field type mismatches.
func jsonUnmarshalMessage(err error) string {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		switch typeErr.Field {
		case "top_k":
			return fmt.Sprintf("Input should be a valid integer for field %q", typeErr.Field)
		case "thinking.budget_tokens":
			return "thinking.budget_tokens must be an integer"
		case "stream":
			return "stream must be a boolean"
		}
	}
	return "Request body format invalid"
}

func (h *handler) acquireInferenceSlot(w http.ResponseWriter, requestID string) bool {
	if h.inferenceSlots == nil {
		return true
	}
	select {
	case h.inferenceSlots <- struct{}{}:
		return true
	default:
		writeAnthropicError(w, http.StatusTooManyRequests, "overloaded_error", "Too many concurrent requests", requestID)
		return false
	}
}

func (h *handler) releaseInferenceSlot() {
	if h.inferenceSlots != nil {
		<-h.inferenceSlots
	}
}

// backendModel preserves the explicit legacy alias and passes other model IDs through.
func (h *handler) backendModel(requested string) string {
	if h.servedModelName != "" && requested == h.servedModelName {
		return h.models[0]
	}
	return requested
}

func (h *handler) validateRequestedModel(w http.ResponseWriter, requested string) bool {
	if strings.TrimSpace(requested) != "" {
		return true
	}
	writeAnthropicError(w, http.StatusBadRequest, "InvalidParameter", "model must be a non-empty string", "")
	return false
}

func (h *handler) messages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAnthropicError(w, http.StatusMethodNotAllowed, "", "method not allowed", "")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeAnthropicError(w, http.StatusRequestEntityTooLarge, "BadRequest.TooLarge", "request body exceeds 128 MiB limit", "")
		} else {
			writeAnthropicError(w, http.StatusBadRequest, "", "failed to read request body", "")
		}
		return
	}
	defer r.Body.Close()
	if h.debug {
		log.Printf("[DEBUG] proxy HTTP request method=%s request_uri=%q body_bytes=%d body=%q", r.Method, r.URL.RequestURI(), len(body), body)
	}
	if err := validateMessagesRequestFields(body); err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "", err.Error(), "")
		return
	}

	// Validate output_config.format.type if present.
	if err := validateOutputConfig(body); err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "InvalidParameter", err.Error(), "")
		return
	}

	var req anthropicRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "", jsonUnmarshalMessage(err), "")
		return
	}
	if !h.validateRequestedModel(w, req.Model) {
		return
	}

	// Validate temperature range [0, 2).
	if req.Temperature != nil && (*req.Temperature < 0 || *req.Temperature >= 2) {
		writeAnthropicError(w, http.StatusBadRequest, "", fmt.Sprintf("Temperature should be in [0.0, 2.0), got %v", *req.Temperature), "")
		return
	}
	// Validate top_p range [0, 1].
	if req.TopP != nil && (*req.TopP < 0 || *req.TopP > 1) {
		writeAnthropicError(w, http.StatusBadRequest, "", fmt.Sprintf("top_p should be in [0.0, 1.0], got %v", *req.TopP), "")
		return
	}

	if req.MaxTokens == 0 {
		writeAnthropicError(w, http.StatusBadRequest, "", "<400> InternalError.Algo.InvalidParameter: Range of max_tokens should be greater than 0", "")
		return
	}
	if req.MaxTokens < 0 {
		writeAnthropicError(w, http.StatusBadRequest, "", fmt.Sprintf("%d is lesser than the minimum of 0 - 'max_tokens'", req.MaxTokens), "")
		return
	}

	if len(req.Messages) == 0 {
		if hasJSONValue(req.System) {
			// When a system prompt is present but messages is empty,
			// append an empty user message so the backend has at least
			// one turn to respond to.
			req.Messages = []anthropicMessage{{Role: "user", Content: json.RawMessage(`""`)}}
		} else {
			writeAnthropicError(w, http.StatusBadRequest, "", "[] is too short for messages", "")
			return
		}
	}

	msgs, err := buildSDKMessages(req.System, req.Messages)
	if err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "", err.Error(), "")
		return
	}

	requestID := uuid.New().String()
	localRequestID := requestID
	respID := "msg_" + requestID
	sdkReq := &sdk.ChatCompletionRequest{
		Messages:  msgs,
		Stream:    req.Stream,
		MaxTokens: sdk.Int(req.MaxTokens),
	}
	if err := applyMessageParameters(&req, sdkReq); err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "", err.Error(), requestID)
		return
	}
	headers := r.Header
	if h.apiKeyPassthrough {
		headers, err = requestAPIKeyHeaders(headers)
		if err != nil {
			writeSDKError(w, err, requestID)
			return
		}
	}
	if !h.acquireInferenceSlot(w, requestID) {
		return
	}
	defer h.releaseInferenceSlot()

	responseModel := req.Model
	backendModel := h.backendModel(req.Model)
	requestStartedAt := time.Now()
	log.Printf("[INFO] request started local_request_id=%q endpoint=/v1/messages stream=%t backend_model=%q served_model_name=%q", localRequestID, req.Stream, backendModel, responseModel)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	completion, err := h.manager.Chat(ctx, backendModel, headers, sdkReq)
	if err != nil {
		log.Printf("[WARN] request failed local_request_id=%q request_id=%s phase=manager_chat duration_ms=%d error=%v", localRequestID, sdk.RequestIDFromError(err), time.Since(requestStartedAt).Milliseconds(), err)
		writeSDKError(w, err, requestID)
		return
	}
	if !req.Stream && completion.RequestID != "" {
		requestID = completion.RequestID
		respID = "msg_" + requestID
	}

	// When the client sent tool_choice="none", defend against a backend
	// that nonetheless returns tool calls — strip them at the proxy.
	toolChoiceNone := isToolChoiceNone(sdkReq.ToolChoice)

	var streamErr error
	if req.Stream {
		streamErr = h.writeStream(w, completion, respID, requestID, responseModel, toolChoiceNone)
		if streamErr != nil {
			// A conversion error can stop consuming before the SDK finishes.
			// Cancel and wait for channel closure before reading its final result.
			cancel()
			if completion.Chunks != nil {
				for range completion.Chunks {
				}
			}
		}
	} else {
		h.writeResponse(w, completion, respID, requestID, responseModel, toolChoiceNone)
		streamErr = completion.Error
	}
	cached := sdk.CachedTokensFromUsage(completion.Usage)
	log.Printf("[INFO] request finished local_request_id=%q request_id=%s stream=%t duration_ms=%d prompt_tokens=%d completion_tokens=%d cached_tokens=%d cache_hit_pct=%s context_error=%v stream_error=%v",
		localRequestID, completion.RequestID, req.Stream, time.Since(requestStartedAt).Milliseconds(),
		completion.Usage.PromptTokens, completion.Usage.CompletionTokens, cached, sdk.CacheHitPct(cached, completion.Usage.PromptTokens),
		r.Context().Err(), streamErr)
}

// Options configures protocol handling with resources owned by the proxy process.
type Options struct {
	Models            []string
	ServedModelName   string
	InferenceSlots    chan struct{}
	Debug             bool
	APIKeyPassthrough bool
}

// NewHandler borrows the manager and concurrency slots; it does not close them.
func NewHandler(manager *sdk.SessionManager, opts Options) http.Handler {
	return &handler{
		manager:           manager,
		models:            opts.Models,
		servedModelName:   opts.ServedModelName,
		inferenceSlots:    opts.InferenceSlots,
		debug:             opts.Debug,
		apiKeyPassthrough: opts.APIKeyPassthrough,
	}
}
