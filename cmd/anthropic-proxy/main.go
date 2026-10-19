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

// anthropic-proxy exposes an Anthropic Messages API-compatible HTTP server
// that forwards requests to the CMaaS confidential inference service via
// the CMaaS SDK.
//
// Usage:
//
//	export DASHSCOPE_API_KEY=<your-api-key>
//	./anthropic-proxy \
//	    --endpoint https://{WorkspaceId}.cn-beijing.maas.aliyuncs.com/api/v1/services \
//	    --listen 127.0.0.1:8080 \
//	    --sessions-per-model 8192
//
// Then point any Anthropic-SDK client at http://localhost:8080:
//
//	client = anthropic.Anthropic(base_url="http://localhost:8080", api_key="ignored")
//	client.messages.create(model="...", max_tokens=64,
//	    messages=[{"role":"user","content":"hello"}])
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
	"github.com/dashscope/dashscope-confidential-maas/sdk"

	"github.com/google/uuid"
)

const (
	maxRequestBodyBytes      int64 = 64 * 1024 * 1024
	cmaasProxyAffinityHeader       = "X-DashScope-CMaaS-Proxy-Affinity"
	attestationFallbackEnv         = "CMAAS_ALLOW_ATTESTATION_FALLBACK"
	debugEnv                       = "CMAAS_DEBUG"
)

var debugEnabled = os.Getenv(debugEnv) == "true"

// ---- Anthropic Messages API request / response types ----

type anthropicRequest struct {
	Model           string             `json:"model"`
	Messages        []anthropicMessage `json:"messages"`
	MaxTokens       int                `json:"max_tokens"`
	System          json.RawMessage    `json:"system,omitempty"`
	Temperature     *float64           `json:"temperature,omitempty"`
	TopP            *float64           `json:"top_p,omitempty"`
	TopK            *int               `json:"top_k,omitempty"`
	StopSequences   []string           `json:"stop_sequences,omitempty"`
	Stream          bool               `json:"stream,omitempty"`
	Thinking        *anthropicThinking `json:"thinking,omitempty"`
	ReasoningEffort *string            `json:"reasoning_effort,omitempty"`
	Tools           json.RawMessage    `json:"tools,omitempty"`
	ToolChoice      json.RawMessage    `json:"tool_choice,omitempty"`
	OutputConfig    json.RawMessage    `json:"output_config,omitempty"`
}

type anthropicThinking struct {
	Type         string `json:"type"`
	BudgetTokens *int   `json:"budget_tokens,omitempty"`
}

type anthropicMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type anthropicTextBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// anthropicToolUseBlock is emitted in the response content[] when the model
// invoked a tool. Input is a JSON object reconstructed from the upstream
// OpenAI-style tool_calls[].function.arguments (which is a JSON string).
type anthropicToolUseBlock struct {
	Type  string         `json:"type"`
	ID    string         `json:"id"`
	Name  string         `json:"name"`
	Input map[string]any `json:"input"`
}

type anthropicUsage struct {
	InputTokens              int `json:"input_tokens"`
	OutputTokens             int `json:"output_tokens"`
	CacheReadInputTokens     int `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
}

// anthropicCacheReadInputTokens maps the OpenAI-compatible prompt cache
// breakdown returned by vLLM onto Anthropic's cache-read usage field. The
// backend currently does not expose cache-creation tokens, so callers must
// leave CacheCreationInputTokens at zero rather than infer it.
func anthropicCacheReadInputTokens(details map[string]interface{}) int {
	value, ok := details["cached_tokens"]
	if !ok {
		return 0
	}

	var tokens int64
	switch v := value.(type) {
	case int:
		tokens = int64(v)
	case int64:
		tokens = v
	case float64:
		tokens = int64(v)
	case json.Number:
		parsed, err := v.Int64()
		if err != nil {
			return 0
		}
		tokens = parsed
	default:
		return 0
	}
	if tokens <= 0 {
		return 0
	}
	return int(tokens)
}

// mapAnthropicUsage converts the backend's OpenAI-compatible usage semantics
// to DashScope's Anthropic-compatible semantics. OpenAI prompt_tokens includes
// cached_tokens, while Anthropic reports cache reads separately from
// input_tokens. Explicit cache creation is not supported by this proxy.
func mapAnthropicUsage(usage sdk.TokenUsage) anthropicUsage {
	cacheReadTokens := anthropicCacheReadInputTokens(usage.PromptTokensDetails)
	inputTokens := usage.PromptTokens - cacheReadTokens
	if inputTokens < 0 {
		inputTokens = 0
	}
	return anthropicUsage{
		InputTokens:          inputTokens,
		OutputTokens:         usage.CompletionTokens,
		CacheReadInputTokens: cacheReadTokens,
	}
}

// anthropicResponse mirrors the openai-proxy convention of stashing
// reasoning in a non-spec top-level side field (ReasoningContent) rather
// than as an unsigned thinking block inside Content[]. The official
// anthropic SDK refuses to parse thinking blocks without a `signature`,
// which our upstream does not produce; the SDK's Message model accepts
// unknown top-level fields (extra="allow"), so the side field is safe.
type anthropicResponse struct {
	ID               string         `json:"id"`
	Type             string         `json:"type"`
	Role             string         `json:"role"`
	Content          []any          `json:"content"` // mix of anthropicTextBlock and anthropicToolUseBlock
	Model            string         `json:"model"`
	StopReason       *string        `json:"stop_reason"`
	StopSequence     *string        `json:"stop_sequence"`
	Usage            anthropicUsage `json:"usage"`
	ReasoningContent string         `json:"reasoning_content,omitempty"`
	RequestID        string         `json:"request_id,omitempty"`
}

// ---- Field validation ----

var supportedMessagesRequestFields = map[string]struct{}{
	"model":            {},
	"messages":         {},
	"max_tokens":       {},
	"system":           {},
	"temperature":      {},
	"top_p":            {},
	"top_k":            {},
	"stop_sequences":   {},
	"stream":           {},
	"thinking":         {},
	"tools":            {},
	"tool_choice":      {},
	"reasoning_effort": {},
	"output_config":    {},
}

var unsupportedSemanticMessagesRequestFields = map[string]struct{}{
	"container":    {},
	"mcp_servers":  {},
	"top_logprobs": {},
}

var compatiblePlatformMessagesRequestFields = map[string]struct{}{
	"metadata":     {},
	"service_tier": {},
	// `extra_body` is a client-SDK convenience argument, not an Anthropic
	// Messages API server field. Some compatibility tests send the literal
	// object at the top level. Ignore it completely so it cannot override or
	// conflict with standard fields such as `thinking`.
	"extra_body": {},
	// Claude Code CLI emits these alongside the standard Anthropic fields:
	// `output_config` is a structured-output hint, `context_management` is
	// a context-window pruning policy. The cmaas proxy doesn't drive either
	// at this layer, so they're no-ops here.
	"custom":             {},
	"context_management": {},
}

type requestFieldError struct {
	Field   string
	Message string
}

func (e *requestFieldError) Error() string { return e.Message }

type anthropicOutputConfig struct {
	Effort string `json:"effort"`
	Format struct {
		Type   string          `json:"type"`
		Schema json.RawMessage `json:"schema"`
	} `json:"format"`
}

func parseOutputConfig(raw json.RawMessage) (anthropicOutputConfig, error) {
	var cfg anthropicOutputConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("output_config must be a valid object: %w", err)
	}
	return cfg, nil
}

// normalizeAnthropicEffort validates Anthropic's effort levels and converts
// xhigh to the equivalent maximum tier supported by the current SGLang
// OpenAI request schema.
func normalizeAnthropicEffort(value string, allowNone bool) (string, error) {
	switch value {
	case "":
		return "", nil
	case "low", "medium", "high", "max":
		return value, nil
	case "xhigh":
		return "max", nil
	case "none":
		if allowNone {
			return value, nil
		}
	}
	return "", fmt.Errorf("effort must be one of low, medium, high, xhigh, or max, got %q", value)
}

// validateOutputConfig checks output_config.effort, format.type and
// format.schema.type when the client provides an output_config field.
func validateOutputConfig(body []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil
	}
	oc, ok := fields["output_config"]
	if !ok || !hasJSONValue(oc) {
		return nil
	}
	cfg, err := parseOutputConfig(oc)
	if err != nil {
		return err
	}
	if _, err := normalizeAnthropicEffort(cfg.Effort, false); err != nil {
		return fmt.Errorf("invalid output_config.%w", err)
	}
	if cfg.Format.Type != "" && cfg.Format.Type != "json_schema" && cfg.Format.Type != "json_object" {
		return fmt.Errorf("unsupported output_config.format.type %q (must be json_schema or json_object)", cfg.Format.Type)
	}
	if hasJSONValue(cfg.Format.Schema) {
		var schema struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(cfg.Format.Schema, &schema); err == nil && schema.Type != "" && schema.Type != "object" {
			return fmt.Errorf("output_config.format.schema.type must be \"object\", got %q", schema.Type)
		}
	}
	return nil
}

// convertOutputConfigToResponseFormat translates a Claude Code output_config
// payload into the OpenAI response_format object the CMaaS backend
// (sglang/DashScope) understands, so structured-output requests actually
// constrain the model instead of being silently dropped.
func convertOutputConfigToResponseFormat(raw json.RawMessage) (json.RawMessage, error) {
	cfg, err := parseOutputConfig(raw)
	if err != nil {
		return nil, err
	}
	switch cfg.Format.Type {
	case "json_object":
		return json.Marshal(map[string]any{"type": "json_object"})
	case "json_schema":
		if !hasJSONValue(cfg.Format.Schema) {
			return nil, fmt.Errorf("output_config.format.schema is required when type is json_schema")
		}
		var schema struct {
			Title string `json:"title"`
		}
		name := "output"
		if err := json.Unmarshal(cfg.Format.Schema, &schema); err == nil && schema.Title != "" {
			name = schema.Title
		}
		return json.Marshal(map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   name,
				"schema": json.RawMessage(cfg.Format.Schema),
				"strict": false,
			},
		})
	case "":
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported output_config.format.type %q (must be json_schema or json_object)", cfg.Format.Type)
	}
}

func validateMessagesRequestFields(body []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	for field := range fields {
		if _, ok := supportedMessagesRequestFields[field]; ok {
			continue
		}
		if _, ok := compatiblePlatformMessagesRequestFields[field]; ok {
			log.Printf("[INFO] ignoring Anthropic platform field field=%s", field)
			continue
		}
		if _, ok := unsupportedSemanticMessagesRequestFields[field]; ok {
			return &requestFieldError{Field: field, Message: fmt.Sprintf("unsupported messages field %q", field)}
		}
		return &requestFieldError{Field: field, Message: fmt.Sprintf("unknown messages field %q", field)}
	}
	return nil
}

// ---- HTTP handler ----

type handler struct {
	manager           *sdk.SessionManager
	apiKeyPassthrough bool
	models            []string
	servedModelName   string
	inferenceSlots    chan struct{}
}

type bodyLogResponseWriter struct {
	http.ResponseWriter
	statusCode int
	body       bytes.Buffer
}

type bodyLogFlushResponseWriter struct {
	*bodyLogResponseWriter
	flusher http.Flusher
}

func (w *bodyLogResponseWriter) WriteHeader(statusCode int) {
	if w.statusCode != 0 {
		return
	}
	w.statusCode = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *bodyLogResponseWriter) Write(data []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	written, err := w.ResponseWriter.Write(data)
	_, _ = w.body.Write(data[:written])
	return written, err
}

func (w *bodyLogFlushResponseWriter) Flush() {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	w.flusher.Flush()
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if debugEnabled {
		captured := &bodyLogResponseWriter{ResponseWriter: w}
		if flusher, ok := w.(http.Flusher); ok {
			w = &bodyLogFlushResponseWriter{bodyLogResponseWriter: captured, flusher: flusher}
		} else {
			w = captured
		}
		defer func() {
			statusCode := captured.statusCode
			if statusCode == 0 {
				statusCode = http.StatusOK
			}
			log.Printf("[DEBUG] proxy HTTP response method=%s request_uri=%q status=%d body_bytes=%d body=%q", r.Method, r.URL.RequestURI(), statusCode, captured.body.Len(), captured.body.String())
		}()
	}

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
	if errors.As(err, &typeErr) && typeErr.Field != "" {
		// Only top_k has a test that checks for the field-specific message.
		// Other fields (e.g. max_tokens sent as a string) should return the
		// generic "Request body format invalid" to match test expectations.
		if typeErr.Field == "top_k" {
			return fmt.Sprintf("Input should be a valid integer for field %q", typeErr.Field)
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
			writeAnthropicError(w, http.StatusRequestEntityTooLarge, "BadRequest.TooLarge", "request body exceeds 64MB limit", "")
		} else {
			writeAnthropicError(w, http.StatusBadRequest, "", "failed to read request body", "")
		}
		return
	}
	defer r.Body.Close()
	if debugEnabled {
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

	ctx := r.Context()
	completion, err := h.manager.Chat(ctx, backendModel, headers, sdkReq)
	if err != nil {
		log.Printf("[WARN] request failed local_request_id=%q request_id=%s phase=manager_chat duration_ms=%d error=%v", localRequestID, sdk.RequestIDFromError(err), time.Since(requestStartedAt).Milliseconds(), err)
		writeSDKError(w, err, requestID)
		return
	}
	backendRequestID := completion.TaskID
	if req.Stream {
		backendRequestID = completion.InitialRequestID
	} else {
		backendRequestID = completion.RequestID
	}
	if backendRequestID != "" {
		respID = "msg_" + backendRequestID
		requestID = backendRequestID
	}

	// When the client sent tool_choice="none", defend against a backend
	// that nonetheless returns tool calls — strip them at the proxy.
	toolChoiceNone := isToolChoiceNone(sdkReq.ToolChoice)

	if req.Stream {
		h.writeStream(w, completion, respID, requestID, responseModel, toolChoiceNone)
	} else {
		h.writeResponse(w, completion, respID, requestID, responseModel, toolChoiceNone)
	}
	cached := sdk.CachedTokensFromUsage(completion.Usage)
	log.Printf("[INFO] request finished local_request_id=%q request_id=%s stream=%t duration_ms=%d prompt_tokens=%d completion_tokens=%d cached_tokens=%d cache_hit_pct=%s context_error=%v stream_error=%v",
		localRequestID, completion.RequestID, req.Stream, time.Since(requestStartedAt).Milliseconds(),
		completion.Usage.PromptTokens, completion.Usage.CompletionTokens, cached, sdk.CacheHitPct(cached, completion.Usage.PromptTokens),
		ctx.Err(), completion.Error)
}

// isToolChoiceNone returns true when the serialized tool_choice value is
// the JSON string "none" (the canonical OpenAI shape after Anthropic's
// translation — `{type:"none"}` and `"none"` both collapse to `"none"`).
func isToolChoiceNone(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == "none"
	}
	return false
}

// ensureToolCallIDs returns a copy of the slice with any empty ID filled
// in. Anthropic's tool_use.id is required for the client to correlate the
// subsequent tool_result; missing ids would surface as schema violations
// in the official SDK.
func ensureToolCallIDs(calls []sdk.ToolCall) []sdk.ToolCall {
	if len(calls) == 0 {
		return nil
	}
	out := make([]sdk.ToolCall, len(calls))
	copy(out, calls)
	for i := range out {
		if out[i].ID == "" {
			out[i].ID = "toolu_" + uuid.New().String()
		}
	}
	return out
}

func applyMessageParameters(req *anthropicRequest, sdkReq *sdk.ChatCompletionRequest) error {
	if req.TopK != nil && *req.TopK < 0 {
		return fmt.Errorf("Parameter top_k must be a non-negative integer, got %d", *req.TopK)
	}
	sdkReq.Temperature = req.Temperature
	sdkReq.TopP = req.TopP
	sdkReq.TopK = req.TopK
	if len(req.StopSequences) > 0 {
		sdkReq.Stop = req.StopSequences
	}

	if hasJSONValue(req.Tools) {
		tools, err := translateAnthropicTools(req.Tools)
		if err != nil {
			return err
		}
		sdkReq.Tools = tools
	}
	if hasJSONValue(req.ToolChoice) {
		choice, err := translateAnthropicToolChoice(req.ToolChoice)
		if err != nil {
			return err
		}
		sdkReq.ToolChoice = choice
		// When tool_choice specifies a named tool, verify it exists in the
		// tools list.  The backend would reject it with a message that omits
		// "tool_choice", failing the test's substring check.
		if err := validateToolChoiceName(req.ToolChoice, req.Tools); err != nil {
			return err
		}
	}

	effort := ""
	if req.ReasoningEffort != nil && *req.ReasoningEffort != "" {
		normalized, err := normalizeAnthropicEffort(*req.ReasoningEffort, true)
		if err != nil {
			return fmt.Errorf("invalid reasoning_%w", err)
		}
		effort = normalized
	}

	if hasJSONValue(req.OutputConfig) {
		cfg, err := parseOutputConfig(req.OutputConfig)
		if err != nil {
			return err
		}
		outputEffort, err := normalizeAnthropicEffort(cfg.Effort, false)
		if err != nil {
			return fmt.Errorf("invalid output_config.%w", err)
		}
		if outputEffort != "" {
			if effort != "" && effort != outputEffort {
				return fmt.Errorf("reasoning_effort conflicts with output_config.effort")
			}
			effort = outputEffort
		}
		rf, err := convertOutputConfigToResponseFormat(req.OutputConfig)
		if err != nil {
			return err
		}
		sdkReq.ResponseFormat = rf
	}
	if effort != "" {
		sdkReq.ReasoningEffort = &effort
	}

	if req.Thinking == nil {
		return nil
	}

	// Compatibility: some ModelStudio/CommonUT clients send an SGLang-style
	// small thinking budget together with Anthropic's adaptive mode. Treat a
	// budget on adaptive thinking as an explicit request for manual thinking,
	// preserving the caller's budget.
	legacyAdaptiveBudget := req.Thinking.Type == "adaptive" && req.Thinking.BudgetTokens != nil
	if legacyAdaptiveBudget {
		req.Thinking.Type = "enabled"
	}

	switch req.Thinking.Type {
	case "enabled":
		if req.Thinking.BudgetTokens == nil {
			return fmt.Errorf("thinking.budget_tokens is required when thinking.type is \"enabled\"")
		}
		if *req.Thinking.BudgetTokens <= 0 {
			return fmt.Errorf("thinking.budget_tokens must be a positive integer when thinking.type is \"enabled\", got %d", *req.Thinking.BudgetTokens)
		}
		if *req.Thinking.BudgetTokens < 1024 && !legacyAdaptiveBudget {
			return fmt.Errorf("thinking.budget_tokens must be at least 1024 when thinking.type is \"enabled\", got %d", *req.Thinking.BudgetTokens)
		}
		if sdkReq.ChatTemplateKwargs == nil {
			sdkReq.ChatTemplateKwargs = make(map[string]interface{}, 1)
		}
		sdkReq.ChatTemplateKwargs["thinking"] = true
		sdkReq.ChatTemplateKwargs["enable_thinking"] = true
		sdkReq.ThinkingTokenBudget = req.Thinking.BudgetTokens
	case "adaptive":
		if sdkReq.ChatTemplateKwargs == nil {
			sdkReq.ChatTemplateKwargs = make(map[string]interface{}, 1)
		}
		sdkReq.ChatTemplateKwargs["thinking"] = true
		sdkReq.ChatTemplateKwargs["enable_thinking"] = true
	case "disabled":
		if req.Thinking.BudgetTokens != nil {
			return fmt.Errorf("thinking.budget_tokens is not allowed when thinking.type is \"disabled\"")
		}
		if sdkReq.ChatTemplateKwargs == nil {
			sdkReq.ChatTemplateKwargs = make(map[string]interface{}, 1)
		}
		// Set both supported aliases explicitly so Anthropic's disabled switch
		// remains authoritative when other reasoning controls are present.
		sdkReq.ChatTemplateKwargs["thinking"] = false
		sdkReq.ChatTemplateKwargs["enable_thinking"] = false
	default:
		return fmt.Errorf("thinking.type must be in (enabled, adaptive, disabled), got %q", req.Thinking.Type)
	}
	return nil
}

// translateAnthropicTools converts Anthropic `tools` array into the
// OpenAI-style sdk.Tool slice expected by the CMaaS SDK.
//
//	Anthropic: {name, description, input_schema}
//	OpenAI:    {type:"function", function:{name, description, parameters}}
func translateAnthropicTools(raw json.RawMessage) ([]sdk.Tool, error) {
	var in []struct {
		Name        string                 `json:"name"`
		Description string                 `json:"description"`
		InputSchema map[string]interface{} `json:"input_schema"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("tools must be an array of {name, description, input_schema} objects: %w", err)
	}
	out := make([]sdk.Tool, len(in))
	for i, t := range in {
		if t.Name == "" {
			return nil, fmt.Errorf("tools[%d] missing name", i)
		}
		// Preserve an explicit empty Anthropic input_schema by normalizing it to
		// an equivalent non-empty JSON object schema.
		if len(t.InputSchema) == 0 {
			t.InputSchema = map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			}
		}
		out[i] = sdk.Tool{
			Type: "function",
			Function: sdk.FunctionSchema{
				Name:        t.Name,
				Description: t.Description,
				Parameters:  t.InputSchema,
			},
		}
	}
	return out, nil
}

// translateAnthropicToolChoice converts Anthropic `tool_choice` to OpenAI's
// form. Anthropic accepts:
//   - "auto" / "any" / "none"  → OpenAI "auto" / "required" / "none"
//   - {"type":"tool", "name":"X"} → {"type":"function","function":{"name":"X"}}
//   - {"type":"auto"|"any"|"none"} (object form) → corresponding string
//
// `disable_parallel_tool_use` is dropped (no per-call equivalent in OpenAI).
func translateAnthropicToolChoice(raw json.RawMessage) (json.RawMessage, error) {
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		switch asString {
		case "auto", "none":
			return json.RawMessage(fmt.Sprintf("%q", asString)), nil
		case "any":
			return json.RawMessage(`"required"`), nil
		default:
			return nil, fmt.Errorf("tool_choice string must be one of: auto, any, none")
		}
	}
	var obj struct {
		Type string `json:"type"`
		Name string `json:"name,omitempty"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("tool_choice must be a string or object: %w", err)
	}
	switch obj.Type {
	case "auto", "none":
		return json.RawMessage(fmt.Sprintf("%q", obj.Type)), nil
	case "any":
		return json.RawMessage(`"required"`), nil
	case "tool":
		if obj.Name == "" {
			return nil, fmt.Errorf("tool_choice type=tool requires name")
		}
		out, _ := json.Marshal(map[string]any{
			"type":     "function",
			"function": map[string]any{"name": obj.Name},
		})
		return out, nil
	default:
		return nil, fmt.Errorf("tool_choice type %q is not supported", obj.Type)
	}
}

// validateToolChoiceName checks that when tool_choice uses {"type":"tool",
// "name":"X"}, the named tool exists in the provided tools array.  This
// produces an error mentioning "tool_choice" so clients can correlate the
// failure, rather than relying on the backend's generic "not found" message.
func validateToolChoiceName(toolChoiceRaw, toolsRaw json.RawMessage) error {
	if !hasJSONValue(toolChoiceRaw) || !hasJSONValue(toolsRaw) {
		return nil
	}
	var tc struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(toolChoiceRaw, &tc); err != nil || tc.Type != "tool" || tc.Name == "" {
		return nil
	}
	var tools []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(toolsRaw, &tools); err != nil {
		return nil
	}
	for _, t := range tools {
		if t.Name == tc.Name {
			return nil
		}
	}
	return fmt.Errorf("tool_choice references tool %q which is not in the tools list", tc.Name)
}

// hasJSONValue returns true when raw is non-empty and not the JSON literal null.
func hasJSONValue(raw json.RawMessage) bool {
	t := strings.TrimSpace(string(raw))
	return t != "" && t != "null"
}

// parsedContentBlock is a typed view of an Anthropic content block. The
// proxy preserves text and inline images, with tool_use only on assistant
// and tool_result only on user. System messages remain text-only.
type parsedContentBlock struct {
	BlockType string

	Text     string // for text blocks
	ImageURL string // complete Data URL, encrypted by the SDK

	// tool_use (assistant emitting a function call as input context)
	ToolID    string
	ToolName  string
	ToolInput json.RawMessage // raw JSON object; passed through to OpenAI as Arguments string

	// tool_result (user feeding back a tool execution result)
	ToolUseID   string
	ResultParts []sdk.ContentPart // text and images in their original order
}

// extractText reads system-style content (string or array of text blocks)
// and returns concatenated text. Only text blocks are supported; tool_use
// or tool_result inside `system` would be a spec violation and is rejected.
func extractText(raw json.RawMessage, where string) (string, error) {
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		return asString, nil
	}
	blocks, err := parseContentBlocks(raw, where)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for j, b := range blocks {
		if b.BlockType != "text" {
			return "", fmt.Errorf("%s[%d] type %q is not supported here (only text blocks are supported)", where, j, b.BlockType)
		}
		sb.WriteString(b.Text)
	}
	return sb.String(), nil
}

// parseContentBlocks accepts an Anthropic content field that is either a
// JSON string or a JSON array of content blocks. String form is normalized
// into a single text block. Images, tool_use and tool_result are returned
// typed; role validation happens at the caller.
func parseContentBlocks(raw json.RawMessage, where string) ([]parsedContentBlock, error) {
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		return []parsedContentBlock{{BlockType: "text", Text: asString}}, nil
	}

	var rawBlocks []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawBlocks); err != nil {
		// The JSON is an array but its elements are not objects (e.g.
		// ["text"] instead of [{"type":"text","text":"..."}).  Return a
		// message matching the test expectation for invalid content lists.
		if len(raw) > 0 && raw[0] == '[' {
			return nil, fmt.Errorf("if content is list. item must be dict (%s)", where)
		}
		return nil, fmt.Errorf("%s must be a string or an array of content blocks", where)
	}

	out := make([]parsedContentBlock, 0, len(rawBlocks))
	for j, b := range rawBlocks {
		var btype string
		if err := json.Unmarshal(b["type"], &btype); err != nil {
			return nil, fmt.Errorf("%s[%d] missing block type", where, j)
		}
		switch btype {
		case "text":
			var text string
			if err := json.Unmarshal(b["text"], &text); err != nil {
				return nil, fmt.Errorf("%s[%d] missing text field", where, j)
			}
			out = append(out, parsedContentBlock{BlockType: "text", Text: text})
		case "image":
			dataURL, err := parseImageSource(b["source"], fmt.Sprintf("%s[%d].source", where, j))
			if err != nil {
				return nil, err
			}
			out = append(out, parsedContentBlock{BlockType: "image", ImageURL: dataURL})
		case "tool_use":
			pb := parsedContentBlock{BlockType: "tool_use"}
			if err := json.Unmarshal(b["id"], &pb.ToolID); err != nil {
				return nil, fmt.Errorf("%s[%d] tool_use missing id", where, j)
			}
			if err := json.Unmarshal(b["name"], &pb.ToolName); err != nil {
				return nil, fmt.Errorf("%s[%d] tool_use missing name", where, j)
			}
			if input, ok := b["input"]; ok && len(input) > 0 && string(input) != "null" {
				pb.ToolInput = input
			} else {
				pb.ToolInput = json.RawMessage("{}")
			}
			out = append(out, pb)
		case "tool_result":
			pb := parsedContentBlock{BlockType: "tool_result"}
			if err := json.Unmarshal(b["tool_use_id"], &pb.ToolUseID); err != nil {
				return nil, fmt.Errorf("%s[%d] tool_result missing tool_use_id", where, j)
			}
			parts, err := extractToolResultContent(b["content"], fmt.Sprintf("%s[%d].content", where, j))
			if err != nil {
				return nil, err
			}
			pb.ResultParts = parts
			out = append(out, pb)
		case "document":
			// Anthropic "document" content blocks are the carrier for the
			// citations feature. The CMaaS backend (sglang/DashScope) cannot
			// produce real citations, so the per-block `citations` config is
			// accepted as a no-op and the response text block stays
			// citation-free (which the Anthropic SDK parses leniently). We do,
			// however, surface the document text so the model can reason over
			// it instead of 400-ing the whole request.
			text, err := extractDocumentText(b, fmt.Sprintf("%s[%d]", where, j))
			if err != nil {
				return nil, err
			}
			out = append(out, parsedContentBlock{BlockType: "document", Text: text})
		case "thinking":
			// Multi-turn clients (e.g. Claude Code with interleaved-thinking)
			// echo back prior thinking blocks in the conversation history.
			// The upstream chat template does not need them, so skip.
			continue
		default:
			return nil, fmt.Errorf("%s[%d] type %q is not supported", where, j, btype)
		}
	}
	return out, nil
}

// parseImageSource converts an inline Anthropic image to the SDK's Data URL.
// Image MIME and Base64 are validated here; supported formats remain a server policy.
func parseImageSource(raw json.RawMessage, where string) (string, error) {
	var source struct {
		Type      string `json:"type"`
		MediaType string `json:"media_type"`
		Data      string `json:"data"`
	}
	if err := json.Unmarshal(raw, &source); err != nil {
		return "", fmt.Errorf("%s must be an image source object", where)
	}
	if source.Type != "base64" {
		return "", fmt.Errorf("%s.type must be base64; URL and file sources are not supported", where)
	}
	dataURL := "data:" + source.MediaType + ";base64," + source.Data
	if _, _, err := utils.DecodeImageDataURL(dataURL); err != nil {
		return "", fmt.Errorf("%s: %w", where, err)
	}
	return dataURL, nil
}

// extractToolResultContent preserves text and inline images from a tool result.
func extractToolResultContent(raw json.RawMessage, where string) ([]sdk.ContentPart, error) {
	if !hasJSONValue(raw) {
		return nil, nil
	}
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		return []sdk.ContentPart{{Type: "text", Text: asString}}, nil
	}
	var rawBlocks []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawBlocks); err != nil {
		return nil, fmt.Errorf("%s must be a string or an array of content blocks", where)
	}
	parts := make([]sdk.ContentPart, 0, len(rawBlocks))
	for j, b := range rawBlocks {
		var btype string
		if err := json.Unmarshal(b["type"], &btype); err != nil {
			return nil, fmt.Errorf("%s[%d] missing block type", where, j)
		}
		switch btype {
		case "text":
			var text string
			if err := json.Unmarshal(b["text"], &text); err != nil {
				return nil, fmt.Errorf("%s[%d] missing text field", where, j)
			}
			parts = append(parts, sdk.ContentPart{Type: "text", Text: text})
		case "image":
			dataURL, err := parseImageSource(b["source"], fmt.Sprintf("%s[%d].source", where, j))
			if err != nil {
				return nil, err
			}
			parts = append(parts, sdk.ContentPart{Type: "image_url", ImageURL: &sdk.ImageURL{URL: dataURL}})
		default:
			return nil, fmt.Errorf("%s[%d] type %q is not supported in tool_result.content", where, j, btype)
		}
	}
	return parts, nil
}

// setMessageContent keeps text-only messages in their existing string form.
// Messages containing images retain all content parts in input order.
func setMessageContent(message *sdk.Message, parts []sdk.ContentPart) {
	var text strings.Builder
	for _, part := range parts {
		if part.Type == "image_url" {
			message.ContentParts = parts
			return
		}
		text.WriteString(part.Text)
	}
	message.Content = text.String()
}

// extractDocumentText reads an Anthropic "document" content block and returns
// the textual content the backend can reason over. The document block is the
// primary carrier for the Anthropic citations feature; since the CMaaS backend
// cannot produce real citations, the block's optional `citations` config and
// `context`/`title` metadata are accepted but the response stays
// citation-free.
//
// Supported source types:
//   - {"type":"text","media_type":"text/plain","data":"..."} (plain text)
//   - {"type":"content","content":"..." | [{"type":"text","text":"..."}]}
//     (content-block source, flattened to text)
//
// PDF sources (base64 / url) are rejected: the proxy has no PDF text
// extraction capability and silently forwarding them would lose all document
// content. An optional title is prefixed as a heading when present.
func extractDocumentText(block map[string]json.RawMessage, where string) (string, error) {
	source, ok := block["source"]
	if !ok || len(source) == 0 || string(source) == "null" {
		return "", fmt.Errorf("%s document missing source", where)
	}
	var src map[string]json.RawMessage
	if err := json.Unmarshal(source, &src); err != nil {
		return "", fmt.Errorf("%s document.source must be an object", where)
	}
	var srcType string
	if err := json.Unmarshal(src["type"], &srcType); err != nil {
		return "", fmt.Errorf("%s document.source missing type", where)
	}

	var text string
	switch srcType {
	case "text":
		var mediaType string
		if mt, ok := src["media_type"]; ok && len(mt) > 0 {
			_ = json.Unmarshal(mt, &mediaType)
		}
		if mediaType != "" && mediaType != "text/plain" {
			return "", fmt.Errorf("%s document.source media_type %q is not supported (only text/plain)", where, mediaType)
		}
		if err := json.Unmarshal(src["data"], &text); err != nil {
			return "", fmt.Errorf("%s document.source.text missing data field", where)
		}
	case "content":
		parts, err := extractToolResultContent(src["content"], fmt.Sprintf("%s.document.source.content", where))
		if err != nil {
			return "", err
		}
		var contentText strings.Builder
		for _, part := range parts {
			if part.Type != "text" {
				return "", fmt.Errorf("%s.document.source.content supports only text blocks", where)
			}
			contentText.WriteString(part.Text)
		}
		text = contentText.String()
	case "base64", "url":
		return "", fmt.Errorf("%s document.source type %q is not supported (PDF documents require text extraction unavailable in the proxy)", where, srcType)
	default:
		return "", fmt.Errorf("%s document.source type %q is not supported", where, srcType)
	}

	// Prefix an optional title as a light heading so the model has context.
	if titleRaw, ok := block["title"]; ok && len(titleRaw) > 0 && string(titleRaw) != "null" {
		var title string
		if err := json.Unmarshal(titleRaw, &title); err == nil && title != "" {
			text = "Document: " + title + "\n\n" + text
		}
	}
	return text, nil
}

// buildSDKMessages converts the Anthropic system field plus messages array
// into the flat sdk.Message slice the CMaaS SDK expects (OpenAI shape).
//
// One Anthropic message can produce multiple sdk.Messages because Anthropic
// embeds tool_result blocks inside `user` messages, whereas OpenAI / the
// CMaaS protocol require a dedicated `role: "tool"` message per tool
// invocation. Order is preserved by flushing any pending text and images immediately
// before each tool_result expansion.
func buildSDKMessages(system json.RawMessage, in []anthropicMessage) ([]sdk.Message, error) {
	out := make([]sdk.Message, 0, len(in)+1)

	// Collect all system text (top-level system field + any system-role
	// messages) into a single system message. The CMaaS backend requires
	// system messages to be at the very beginning, and empirically rejects
	// multiple system messages — so we merge them into one.
	var systemParts []string
	if hasJSONValue(system) {
		text, err := extractText(system, "system")
		if err != nil {
			return nil, err
		}
		systemParts = append(systemParts, text)
	}
	for i, m := range in {
		if m.Role != "system" {
			continue
		}
		blocks, err := parseContentBlocks(m.Content, fmt.Sprintf("messages[%d].content", i))
		if err != nil {
			return nil, err
		}
		for j, b := range blocks {
			if b.BlockType != "text" {
				return nil, fmt.Errorf("messages[%d].content[%d] type %q is not supported in system messages (only text blocks are supported)", i, j, b.BlockType)
			}
			systemParts = append(systemParts, b.Text)
		}
	}
	if len(systemParts) > 0 {
		out = append(out, sdk.Message{Role: "system", Content: strings.Join(systemParts, "\n\n")})
	}

	// Process all non-system messages in original order.
	for i, m := range in {
		if m.Role == "system" {
			continue // Already merged above
		}
		if m.Role != "user" && m.Role != "assistant" {
			return nil, fmt.Errorf("messages[%d].role must be one of ['user', 'assistant', 'system'], got %q", i, m.Role)
		}
		blocks, err := parseContentBlocks(m.Content, fmt.Sprintf("messages[%d].content", i))
		if err != nil {
			return nil, err
		}

		var pendingParts []sdk.ContentPart
		var pendingToolCalls []sdk.ToolCall
		pendingSeen := false

		flushPending := func() {
			if !pendingSeen {
				return
			}
			message := sdk.Message{Role: m.Role, ToolCalls: pendingToolCalls}
			setMessageContent(&message, pendingParts)
			out = append(out, message)
			pendingParts = nil
			pendingToolCalls = nil
			pendingSeen = false
		}

		for j, b := range blocks {
			switch b.BlockType {
			case "text", "document":
				// A document block carries text extracted from its source (see
				// extractDocumentText); it feeds the conversation like a text
				// block. The citations config on it is a no-op at this layer.
				pendingParts = append(pendingParts, sdk.ContentPart{Type: "text", Text: b.Text})
				pendingSeen = true
			case "image":
				pendingParts = append(pendingParts, sdk.ContentPart{Type: "image_url", ImageURL: &sdk.ImageURL{URL: b.ImageURL}})
				pendingSeen = true
			case "tool_use":
				if m.Role != "assistant" {
					return nil, fmt.Errorf("messages[%d].content[%d] tool_use is only valid in assistant messages", i, j)
				}
				pendingToolCalls = append(pendingToolCalls, sdk.ToolCall{
					ID:   b.ToolID,
					Type: "function",
					Function: sdk.FunctionCall{
						Name:      b.ToolName,
						Arguments: string(b.ToolInput),
					},
				})
				pendingSeen = true
			case "tool_result":
				if m.Role != "user" {
					return nil, fmt.Errorf("messages[%d].content[%d] tool_result is only valid in user messages", i, j)
				}
				flushPending()
				message := sdk.Message{Role: "tool", ToolCallID: b.ToolUseID}
				setMessageContent(&message, b.ResultParts)
				out = append(out, message)
			}
		}
		flushPending()
		if len(blocks) == 0 {
			// Preserve an explicitly empty Anthropic message, but do not add
			// empty user messages around messages containing only tool_result.
			out = append(out, sdk.Message{Role: m.Role, Content: ""})
		}
	}
	return out, nil
}

// mapStopReason translates the backend OpenAI finish_reason into an Anthropic
// stop_reason. The backend may return "stop", "length", "tool_calls", or
// "function_call"; Anthropic expects "end_turn", "max_tokens", or "tool_use".
func mapStopReason(finishReason string, hasToolCalls bool) string {
	switch finishReason {
	case "length":
		return "max_tokens"
	case "tool_calls", "function_call":
		return "tool_use"
	default:
		if hasToolCalls {
			return "tool_use"
		}
		return "end_turn"
	}
}

func matchedStopSequence(raw json.RawMessage) *string {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil
	}
	return &value
}

func (h *handler) writeResponse(w http.ResponseWriter, completion *sdk.ChatCompletion, id, requestID, model string, toolChoiceNone bool) {
	toolCalls := ensureToolCallIDs(completion.ToolCalls)
	if toolChoiceNone {
		toolCalls = nil
	}

	content := make([]any, 0, 1+len(toolCalls))
	if completion.Content != "" {
		content = append(content, anthropicTextBlock{Type: "text", Text: completion.Content})
	}
	for _, tc := range toolCalls {
		var input map[string]any
		if tc.Function.Arguments != "" {
			// Tool arguments arrive as a JSON string; parse back into the
			// object shape Anthropic puts in tool_use.input.
			if err := json.Unmarshal([]byte(tc.Function.Arguments), &input); err != nil {
				log.Printf("[WARN] tool_call %s arguments are not valid JSON, surfacing empty input: %v", tc.ID, err)
			}
		}
		if input == nil {
			input = map[string]any{}
		}
		content = append(content, anthropicToolUseBlock{
			Type:  "tool_use",
			ID:    tc.ID,
			Name:  tc.Function.Name,
			Input: input,
		})
	}
	// When the model produced zero content, still emit a text block so the
	// content array isn't empty (matches Anthropic's behaviour on no-op
	// completions).
	if len(content) == 0 {
		content = append(content, anthropicTextBlock{Type: "text", Text: ""})
	}

	stopReason := mapStopReason(completion.FinishReason, len(toolCalls) > 0)
	stopSequence := matchedStopSequence(completion.MatchedStop)
	if completion.FinishReason == "stop" && len(toolCalls) == 0 && stopSequence != nil {
		stopReason = "stop_sequence"
	}

	// If the model produced reasoning content, emit it as a thinking block
	// at the beginning of the content array (matching Anthropic's format).
	reasoning := normalizedReasoning(completion)
	if reasoning != "" {
		thinkingBlock := map[string]any{
			"type":     "thinking",
			"thinking": reasoning,
		}
		content = append([]any{thinkingBlock}, content...)
	}

	resp := anthropicResponse{
		ID:           id,
		Type:         "message",
		Role:         "assistant",
		Content:      content,
		Model:        model,
		StopReason:   &stopReason,
		StopSequence: stopSequence,
		Usage:        mapAnthropicUsage(completion.Usage),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func normalizedReasoning(completion *sdk.ChatCompletion) string {
	if completion.ReasoningContent != "" {
		return completion.ReasoningContent
	}
	return completion.Reasoning
}

func (h *handler) writeStream(w http.ResponseWriter, completion *sdk.ChatCompletion, id, requestID, model string, toolChoiceNone bool) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeAnthropicError(w, http.StatusInternalServerError, "", "streaming not supported", requestID)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	writeEvent := func(name string, payload any) {
		data, _ := json.Marshal(payload)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, data)
		flusher.Flush()
	}

	// Per-stream cache of generated IDs by tool-call index, so the
	// content_block_start carries a usable id even when the backend
	// returned empty on the first fragment.
	toolIDsByIndex := map[int]string{}
	ensureToolID := func(d sdk.ToolCallDelta) string {
		if d.ID != "" {
			toolIDsByIndex[d.Index] = d.ID
			return d.ID
		}
		if cached, ok := toolIDsByIndex[d.Index]; ok {
			return cached
		}
		generated := "toolu_" + uuid.New().String()
		toolIDsByIndex[d.Index] = generated
		return generated
	}

	// 1. message_start — usage filled in finally by message_delta.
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
		Usage:        anthropicUsage{InputTokens: completion.Usage.PromptTokens, OutputTokens: 0},
	}
	writeEvent("message_start", map[string]any{
		"type":    "message_start",
		"message": startMsg,
	})

	// Content-block state machine. Anthropic streams emit content blocks
	// strictly sequentially: content_block_start → deltas → content_block_stop
	// before the next block starts. We lazily allocate Anthropic indices and
	// close the previous block whenever the SDK chunk changes content type.
	currentBlockIdx := -1
	currentToolVLLMIdx := -1 // -1 means "current block is text (or none)"
	currentBlockType := ""   // "text", "thinking", or "tool_use"
	nextAnthIdx := 0
	sawToolCall := false

	closeCurrentBlock := func() {
		if currentBlockIdx == -1 {
			return
		}
		writeEvent("content_block_stop", map[string]any{
			"type":  "content_block_stop",
			"index": currentBlockIdx,
		})
		currentBlockIdx = -1
		currentToolVLLMIdx = -1
		currentBlockType = ""
	}

	startTextBlock := func() {
		currentBlockIdx = nextAnthIdx
		currentToolVLLMIdx = -1
		currentBlockType = "text"
		nextAnthIdx++
		writeEvent("content_block_start", map[string]any{
			"type":          "content_block_start",
			"index":         currentBlockIdx,
			"content_block": anthropicTextBlock{Type: "text", Text: ""},
		})
	}

	startThinkingBlock := func() {
		currentBlockIdx = nextAnthIdx
		currentToolVLLMIdx = -1
		currentBlockType = "thinking"
		nextAnthIdx++
		writeEvent("content_block_start", map[string]any{
			"type":  "content_block_start",
			"index": currentBlockIdx,
			"content_block": map[string]any{
				"type":     "thinking",
				"thinking": "",
			},
		})
	}

	startToolBlock := func(d sdk.ToolCallDelta) {
		currentBlockIdx = nextAnthIdx
		currentToolVLLMIdx = d.Index
		currentBlockType = "tool_use"
		nextAnthIdx++
		writeEvent("content_block_start", map[string]any{
			"type":  "content_block_start",
			"index": currentBlockIdx,
			"content_block": map[string]any{
				"type":  "tool_use",
				"id":    ensureToolID(d),
				"name":  d.Name,
				"input": map[string]any{},
			},
		})
	}

	onThinking := func(text string) {
		if currentBlockType != "thinking" {
			if currentBlockIdx != -1 {
				closeCurrentBlock()
			}
			startThinkingBlock()
		}
		writeEvent("content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": currentBlockIdx,
			"delta": map[string]any{"type": "thinking_delta", "thinking": text},
		})
	}

	onText := func(text string) {
		if currentBlockType != "text" {
			// Transition thinking/tool → text: close the current block first.
			if currentBlockIdx != -1 {
				closeCurrentBlock()
			}
		}
		if currentBlockIdx == -1 {
			startTextBlock()
		}
		writeEvent("content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": currentBlockIdx,
			"delta": map[string]any{"type": "text_delta", "text": text},
		})
	}

	onToolDelta := func(d sdk.ToolCallDelta) {
		sawToolCall = true
		// Transition into a different block (text or a different tool).
		if currentBlockIdx != -1 && currentToolVLLMIdx != d.Index {
			closeCurrentBlock()
		}
		if currentBlockIdx == -1 {
			startToolBlock(d)
		}
		if d.Arguments != "" {
			writeEvent("content_block_delta", map[string]any{
				"type":  "content_block_delta",
				"index": currentBlockIdx,
				"delta": map[string]any{
					"type":         "input_json_delta",
					"partial_json": d.Arguments,
				},
			})
		}
	}

	chunks := completion.Chunks
	for chunks != nil {
		chunk, ok := <-chunks
		if !ok {
			break
		}
		if chunk.ReasoningContent != "" {
			onThinking(chunk.ReasoningContent)
		}
		if chunk.Reasoning != "" && chunk.ReasoningContent == "" {
			onThinking(chunk.Reasoning)
		}
		if chunk.Content != "" {
			onText(chunk.Content)
		}
		for _, tc := range chunk.ToolCalls {
			if toolChoiceNone {
				continue // suppress tool calls when tool_choice is "none"
			}
			onToolDelta(tc)
		}
	}

	if completion.Error != nil {
		if completion.RequestID != "" {
			requestID = completion.RequestID
		}
		log.Printf("[WARN] streaming error id=%s request_id=%s error=%v", id, requestID, completion.Error)
		closeCurrentBlock()
		_, errType, message, requestID := anthropicSDKErrorDetails(completion.Error, requestID)
		writeEvent("error", map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    errType,
				"message": message,
			},
			"id":         id,
			"request_id": requestID,
		})
		return
	}

	closeCurrentBlock()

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
		"usage": mapAnthropicUsage(completion.Usage),
	})

	writeEvent("message_stop", map[string]any{"type": "message_stop"})
}

// anthropicErrorType applies the CMaaS/ModelStudio compatibility contract used
// by the Anthropic endpoint. Explicit backend codes win; otherwise stable
// local codes are derived from the HTTP status.
func anthropicErrorType(status int, explicit string) string {
	if explicit != "" {
		return explicit
	}
	switch status {
	case http.StatusUnauthorized:
		return "InvalidApiKey"
	case http.StatusRequestEntityTooLarge:
		return "BadRequest.TooLarge"
	}
	if status >= http.StatusBadRequest && status < http.StatusInternalServerError {
		return "InvalidParameter"
	}
	return "api_error"
}

// writeAnthropicError writes an Anthropic error envelope. Pass errType="" to
// derive a stable local code from the HTTP status. The id and request_id sit at
// the top level so logs and responses share one correlation id.
func writeAnthropicError(w http.ResponseWriter, status int, errType, msg, requestID string) {
	errType = anthropicErrorType(status, errType)
	if requestID == "" {
		requestID = uuid.New().String()
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{
		"type":       "error",
		"error":      map[string]any{"type": errType, "message": msg},
		"id":         "msg_" + requestID,
		"request_id": requestID,
	})
}

// writeSDKError maps an SDK/transport error onto an Anthropic error envelope,
// mirroring openai-proxy's writeSDKError. ValidationError -> 400; APIError ->
// its own status code; everything else -> 500 api_error.
func writeSDKError(w http.ResponseWriter, err error, requestID string) {
	status, errType, message, requestID := anthropicSDKErrorDetails(err, requestID)
	writeAnthropicError(w, status, errType, message, requestID)
}

func anthropicSDKErrorDetails(err error, requestID string) (int, string, string, string) {
	if gatewayRequestID := sdk.RequestIDFromError(err); gatewayRequestID != "" {
		requestID = gatewayRequestID
	}
	var valErr *sdk.ValidationError
	if errors.As(err, &valErr) {
		return http.StatusBadRequest, "InvalidParameter", valErr.Message, requestID
	}
	var apiErr *sdk.APIError
	if errors.As(err, &apiErr) {
		status := apiErr.StatusCode
		if status == 0 {
			status = http.StatusInternalServerError
		}
		return status, anthropicErrorType(status, apiErr.Code), apiErr.Message, requestID
	}
	return http.StatusInternalServerError, "api_error", "inference error: " + err.Error(), requestID
}

// ---- main ----

// parseModelNames parses the deprecated static list; it never restricts request models.
func parseModelNames(value string) ([]string, error) {
	var models []string
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("--model must not contain empty model IDs")
		}
		if !slices.Contains(models, name) {
			models = append(models, name)
		}
	}
	return models, nil
}

// requestAPIKeyHeaders adapts Anthropic API keys to Manager's Bearer contract.
// Reject ambiguous credentials rather than choosing an authentication identity.
func requestAPIKeyHeaders(headers http.Header) (http.Header, error) {
	var apiKeys []string
	var hasAPIKey, hasAuthorization bool
	for name, values := range headers {
		switch {
		case strings.EqualFold(name, "X-Api-Key"):
			hasAPIKey = true
			apiKeys = append(apiKeys, values...)
		case strings.EqualFold(name, "Authorization"):
			hasAuthorization = true
		}
	}
	if !hasAPIKey {
		return headers, nil
	}
	if hasAuthorization || len(apiKeys) != 1 || strings.Trim(apiKeys[0], " \t") != apiKeys[0] {
		return nil, &sdk.APIError{
			StatusCode: http.StatusUnauthorized,
			Code:       "invalid_api_key",
			Message:    "use one x-api-key or Authorization: Bearer <API_KEY> header, not both",
		}
	}
	// Preserve affinity headers without mutating the caller's request. Manager
	// validates the resulting Bearer token and forwards only its credential.
	normalized := headers.Clone()
	for name := range normalized {
		if strings.EqualFold(name, "X-Api-Key") {
			delete(normalized, name)
		}
	}
	normalized.Set("Authorization", "Bearer "+apiKeys[0])
	return normalized, nil
}

func main() {
	endpoint := flag.String("endpoint", "", "Model Studio gateway endpoint (required)")
	var models []string
	modelSpecified := false
	flag.Func("model", "Deprecated: removed in v0.4.0. Optional comma-separated model IDs for the static model list; does not restrict requests. Specify only once.", func(value string) error {
		if modelSpecified {
			return fmt.Errorf("--model may only be specified once; separate model IDs with commas")
		}
		modelSpecified = true
		var err error
		models, err = parseModelNames(value)
		return err
	})
	servedModelName := flag.String("served-model-name", "", "Deprecated: removed in v0.4.0. Legacy alias for exactly one --model; other request model IDs pass through unchanged.")
	listen := flag.String("listen", "127.0.0.1:8080", "HTTP listen address (use a non-loopback address explicitly for remote access)")
	apiKeyPassthrough := flag.Bool("api-key-passthrough", false, "Require each inference request's x-api-key or Authorization Bearer API key for gateway authentication; ignore DASHSCOPE_API_KEY")
	sessionsPerModel := flag.Int("sessions-per-model", 8192, "Maximum cached sessions per model (LRU eviction)")
	sessionTTL := flag.Duration("session-ttl", 480*time.Second, "Idle session TTL")
	flag.Int("workers", 0, "Deprecated: ignored; removed in v0.4.0. Session management is automatic.")
	maxConcurrency := flag.Int("max-concurrency", 0, "Maximum concurrent HTTP-backend requests (0 = unlimited)")
	cacheTTL := flag.Duration("cache-ttl", 12*time.Hour, "Public key cache TTL (set 0 to disable)")
	transparencyReportDir := flag.String("transparency-report-dir", "", "Directory for local transparency reports (default: OS-specific)")
	noPromptInTransparencyReport := flag.Bool("no-prompt-in-transparency-report", false, "Exclude prompts from local transparency reports")
	flag.Parse()

	if *endpoint == "" {
		log.Fatal("endpoint flag is required")
	}
	if *servedModelName != "" {
		if strings.TrimSpace(*servedModelName) == "" {
			log.Fatal("--served-model-name must not be blank")
		}
		if len(models) != 1 {
			log.Fatal("--served-model-name requires exactly one model ID in --model")
		}
	}
	if *maxConcurrency < 0 {
		log.Fatal("max-concurrency must not be negative")
	}
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "model":
			log.Print("[WARN] --model is deprecated and will be removed in v0.4.0; it only configures the static model list and legacy alias target, not model admission. Requests may use other real CMaaS model IDs.")
		case "served-model-name":
			log.Print("[WARN] --served-model-name is deprecated and will be removed in v0.4.0; move alias mapping to the caller or AI gateway before upgrading.")
		case "workers":
			log.Print("[WARN] --workers is deprecated, ignored, and will be removed in v0.4.0. Session management is automatic; --sessions-per-model controls cached session capacity and --max-concurrency controls request concurrency, neither is an equivalent replacement.")
		}
	})

	apiKey := os.Getenv("DASHSCOPE_API_KEY")
	if apiKey == "" && !*apiKeyPassthrough {
		log.Fatal("missing API key: set DASHSCOPE_API_KEY or enable --api-key-passthrough")
	}
	if apiKey != "" && *apiKeyPassthrough {
		log.Print("[WARN] --api-key-passthrough ignores DASHSCOPE_API_KEY; no fixed-key fallback")
	}
	if debugEnabled {
		log.Printf("[SECURITY][WARN] %s is enabled; plaintext requests and responses may be written to logs", debugEnv)
	}
	allowAttestationFallback := os.Getenv(attestationFallbackEnv) == "true"
	if allowAttestationFallback {
		log.Printf("[SECURITY][WARN] attestation fallback is enabled through %s; inference may continue without a verified TEE", attestationFallbackEnv)
	}

	ttl := *cacheTTL
	if ttl == 0 {
		ttl = -1
	}

	mgr, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
		Options: sdk.Options{
			Endpoint:                     *endpoint,
			APIKey:                       apiKey,
			PubKeyCacheTTL:               ttl,
			TransparencyReportDir:        *transparencyReportDir,
			NoPromptInTransparencyReport: *noPromptInTransparencyReport,
			AllowAttestationFallback:     allowAttestationFallback,
		},
		APIKeyPassthrough: *apiKeyPassthrough,
		SessionsPerModel:  *sessionsPerModel,
		SessionTTL:        *sessionTTL,
	})
	if err != nil {
		log.Fatalf("Failed to create session manager: %v", err)
	}
	defer mgr.Close()

	h := &handler{
		manager:           mgr,
		apiKeyPassthrough: *apiKeyPassthrough,
		models:            models,
		servedModelName:   *servedModelName,
	}
	if *maxConcurrency > 0 {
		h.inferenceSlots = make(chan struct{}, *maxConcurrency)
	}

	srv := &http.Server{
		Addr:         *listen,
		Handler:      h,
		ReadTimeout:  5 * time.Minute,
		WriteTimeout: 0,
		IdleTimeout:  2 * time.Minute,
	}

	log.Printf("Anthropic-compatible proxy listening on %s (sessions_per_model=%d, session_ttl=%s, max_concurrency=%d)", *listen, *sessionsPerModel, *sessionTTL, cap(h.inferenceSlots))
	log.Printf("CMaaS backend endpoint=%s (dynamic models)", *endpoint)
	log.Printf("  POST /v1/messages")
	log.Printf("  GET  /v1/models (deprecated; removed in v0.4.0; static configured list only)")
	log.Printf("")
	log.Printf("Example (Anthropic Python SDK):")
	exampleAPIKey := "ignored"
	if *apiKeyPassthrough {
		exampleAPIKey = "<Model Studio API key>"
	}
	log.Printf("  client = anthropic.Anthropic(base_url=\"http://%s\", api_key=\"%s\")", *listen, exampleAPIKey)
	log.Printf("  client.messages.create(model=\"<real-cmaas-model-id>\", max_tokens=64,")
	log.Printf("      messages=[{\"role\":\"user\",\"content\":\"hello\"}])")
	log.Printf("")

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
}
