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

package main

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dashscope/dashscope-confidential-maas/sdk"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDebugLoggingFollowsCMAASDebugSetting verifies plaintext body logging is disabled by default and enabled explicitly.
func TestDebugLoggingFollowsCMAASDebugSetting(t *testing.T) {
	previousDebug := debugEnabled
	previousLogOutput := log.Writer()
	t.Cleanup(func() {
		debugEnabled = previousDebug
		log.SetOutput(previousLogOutput)
	})

	tests := []struct {
		name          string
		enabled       bool
		expectLogging bool
	}{
		{name: "disabled", enabled: false, expectLogging: false},
		{name: "enabled", enabled: true, expectLogging: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			log.SetOutput(&logs)
			debugEnabled = tt.enabled

			req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"debug_marker":`))
			rr := httptest.NewRecorder()
			(&handler{}).ServeHTTP(rr, req)

			if tt.expectLogging {
				assert.Contains(t, logs.String(), "debug_marker")
				assert.Contains(t, logs.String(), "proxy HTTP response")
			} else {
				assert.NotContains(t, logs.String(), "debug_marker")
				assert.NotContains(t, logs.String(), "proxy HTTP response")
			}
		})
	}
}

type failingRequestReader struct{}

func (failingRequestReader) Read([]byte) (int, error) {
	return 0, errors.New("simulated request read failure")
}

type anthropicErrorEnvelope struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	RequestID string `json:"request_id"`
	Error     struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

func decodeAnthropicError(t *testing.T, rr *httptest.ResponseRecorder) anthropicErrorEnvelope {
	t.Helper()
	var env anthropicErrorEnvelope
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	return env
}

func TestAnthropicErrorTypeContract(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		explicit string
		want     string
	}{
		{name: "validation", status: http.StatusBadRequest, want: "InvalidParameter"},
		{name: "authentication", status: http.StatusUnauthorized, want: "InvalidApiKey"},
		{name: "body too large", status: http.StatusRequestEntityTooLarge, want: "BadRequest.TooLarge"},
		{name: "server", status: http.StatusInternalServerError, want: "api_error"},
		{name: "backend code wins", status: http.StatusBadRequest, explicit: "BackendSpecific", want: "BackendSpecific"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, anthropicErrorType(tt.status, tt.explicit))
		})
	}
}

func TestWriteAnthropicErrorEnvelope(t *testing.T) {
	rr := httptest.NewRecorder()
	writeAnthropicError(rr, http.StatusBadRequest, "", "bad request", "request-1")

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	env := decodeAnthropicError(t, rr)
	assert.Equal(t, "error", env.Type)
	assert.Equal(t, "InvalidParameter", env.Error.Type)
	assert.Equal(t, "bad request", env.Error.Message)
	assert.Equal(t, "request-1", env.RequestID)
	assert.Equal(t, "msg_request-1", env.ID)
}

func TestAnthropicWriteSDKErrorPreservesBackendContract(t *testing.T) {
	rr := httptest.NewRecorder()
	writeSDKError(rr, &sdk.APIError{
		StatusCode: http.StatusTooManyRequests,
		Code:       "Throttling",
		Message:    "rate limited",
		RequestID:  "gateway-request",
	}, "local-request")

	assert.Equal(t, http.StatusTooManyRequests, rr.Code)
	env := decodeAnthropicError(t, rr)
	assert.Equal(t, "Throttling", env.Error.Type)
	assert.Equal(t, "gateway-request", env.RequestID)
}

func TestAnthropicStreamErrorPreservesBackendContract(t *testing.T) {
	rr := httptest.NewRecorder()
	h := &handler{}
	h.writeStream(rr, &sdk.ChatCompletion{
		Error: &sdk.APIError{
			StatusCode: http.StatusTooManyRequests,
			Code:       "Throttling",
			Message:    "rate limited",
		},
	}, "msg_request-1", "request-1", "served-model", false)

	assert.Contains(t, rr.Body.String(), "event: error")
	assert.Contains(t, rr.Body.String(), `"type":"Throttling"`)
	assert.NotContains(t, rr.Body.String(), "event: message_delta")
	assert.NotContains(t, rr.Body.String(), "event: message_stop")
}

// TestAnthropicStreamToolCallFirstUsesSSEHeaders verifies tool-first output cannot bypass Anthropic stream initialization.
func TestAnthropicStreamToolCallFirstUsesSSEHeaders(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_1", Type: "function", Name: "lookup", Arguments: `{}`}}}
	close(chunks)

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{
		Chunks:       chunks,
		FinishReason: "tool_calls",
	}, "msg_request-1", "request-1", "served-model", false)

	result := rr.Result()
	defer result.Body.Close()
	assert.Equal(t, http.StatusOK, result.StatusCode)
	assert.Equal(t, "text/event-stream", result.Header.Get("Content-Type"))
	assert.Equal(t, "no-cache", result.Header.Get("Cache-Control"))
	assert.Equal(t, "keep-alive", result.Header.Get("Connection"))
	assert.Equal(t, "no", result.Header.Get("X-Accel-Buffering"))
	assert.Contains(t, rr.Body.String(), "event: message_start")
	assert.Contains(t, rr.Body.String(), `"type":"tool_use"`)
}

func TestAnthropicSyncMapsMatchedStopSequence(t *testing.T) {
	rr := httptest.NewRecorder()
	(&handler{}).writeResponse(rr, &sdk.ChatCompletion{
		Content:      "ABC",
		FinishReason: "stop",
		MatchedStop:  json.RawMessage(`"STOP"`),
	}, "msg_stop", "request-stop", "served-model", false)

	var resp anthropicResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.NotNil(t, resp.StopReason)
	assert.Equal(t, "stop_sequence", *resp.StopReason)
	require.NotNil(t, resp.StopSequence)
	assert.Equal(t, "STOP", *resp.StopSequence)
}

func TestAnthropicSyncMapsPromptCacheUsage(t *testing.T) {
	rr := httptest.NewRecorder()
	(&handler{}).writeResponse(rr, &sdk.ChatCompletion{
		Content: "cached response",
		Usage: sdk.TokenUsage{
			PromptTokens:        306,
			CompletionTokens:    12,
			PromptTokensDetails: map[string]interface{}{"cached_tokens": float64(192)},
		},
	}, "msg_cache", "request-cache", "served-model", false)

	var resp anthropicResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, 114, resp.Usage.InputTokens)
	assert.Equal(t, 12, resp.Usage.OutputTokens)
	assert.Equal(t, 192, resp.Usage.CacheReadInputTokens)
	assert.Zero(t, resp.Usage.CacheCreationInputTokens)
}

func TestAnthropicStreamMapsPromptCacheUsage(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	close(chunks)
	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{
		Chunks: chunks,
		Usage: sdk.TokenUsage{
			PromptTokens:        306,
			CompletionTokens:    12,
			PromptTokensDetails: map[string]interface{}{"cached_tokens": float64(192)},
		},
	}, "msg_cache", "request-cache", "served-model", false)

	body := rr.Body.String()
	assert.Contains(t, body, `"input_tokens":114`)
	assert.Contains(t, body, `"output_tokens":12`)
	assert.Contains(t, body, `"cache_read_input_tokens":192`)
	assert.Contains(t, body, `"cache_creation_input_tokens":0`)
}

// TestAnthropicImageUsage keeps image tokens in input usage while splitting out cache reads.
func TestAnthropicImageUsage(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("Stream=%t", stream), func(t *testing.T) {
			completion := &sdk.ChatCompletion{Usage: sdk.TokenUsage{
				PromptTokens: 600, CompletionTokens: 2, TotalTokens: 602,
				PromptTokensDetails: map[string]interface{}{"cached_tokens": 32, "image_tokens": 500, "text_tokens": 100},
				InputTokensDetails:  map[string]interface{}{"image_tokens": 500, "text_tokens": 100},
			}}
			rr := httptest.NewRecorder()
			if stream {
				chunks := make(chan sdk.ChatCompletionChunk)
				close(chunks)
				completion.Chunks = chunks
				(&handler{}).writeStream(rr, completion, "msg_image", "request-image", "served-model", false)
			} else {
				(&handler{}).writeResponse(rr, completion, "msg_image", "request-image", "served-model", false)
			}
			assert.Contains(t, rr.Body.String(), `"input_tokens":568`)
			assert.Contains(t, rr.Body.String(), `"output_tokens":2`)
			assert.Contains(t, rr.Body.String(), `"cache_read_input_tokens":32`)
			assert.NotContains(t, rr.Body.String(), `"image_tokens"`)
		})
	}
}

func TestAnthropicCacheReadInputTokens(t *testing.T) {
	tests := []struct {
		name    string
		details map[string]interface{}
		want    int
	}{
		{name: "missing", details: nil, want: 0},
		{name: "integer", details: map[string]interface{}{"cached_tokens": 7}, want: 7},
		{name: "json number", details: map[string]interface{}{"cached_tokens": json.Number("8")}, want: 8},
		{name: "invalid", details: map[string]interface{}{"cached_tokens": "9"}, want: 0},
		{name: "negative", details: map[string]interface{}{"cached_tokens": -1}, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, anthropicCacheReadInputTokens(tt.details))
		})
	}
}

func TestMapAnthropicUsageClampsInvalidCacheBreakdown(t *testing.T) {
	usage := mapAnthropicUsage(sdk.TokenUsage{
		PromptTokens:        10,
		CompletionTokens:    2,
		PromptTokensDetails: map[string]interface{}{"cached_tokens": 11},
	})

	assert.Zero(t, usage.InputTokens)
	assert.Equal(t, 11, usage.CacheReadInputTokens)
	assert.Equal(t, 2, usage.OutputTokens)
	assert.Zero(t, usage.CacheCreationInputTokens)
}

func TestAnthropicStreamMapsMatchedStopSequence(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	close(chunks)
	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{
		Chunks:            chunks,
		FinishReason:      "stop",
		FinishMatchedStop: json.RawMessage(`"STOP"`),
	}, "msg_stop", "request-stop", "served-model", false)

	assert.Contains(t, rr.Body.String(), `"stop_reason":"stop_sequence"`)
	assert.Contains(t, rr.Body.String(), `"stop_sequence":"STOP"`)
}

// TestAnthropicStreamConvertsUnifiedChunks verifies reasoning, text, and tool fragments retain Anthropic content-block ordering.
func TestAnthropicStreamConvertsUnifiedChunks(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 4)
	chunks <- sdk.ChatCompletionChunk{ReasoningContent: "plan"}
	chunks <- sdk.ChatCompletionChunk{Content: "checking"}
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{
		Index:     0,
		ID:        "toolu_1",
		Name:      "get_weather",
		Arguments: `{"city":`,
	}}}
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{
		Index:     0,
		Arguments: `"Hangzhou"}`,
	}}}
	close(chunks)

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{
		Chunks:       chunks,
		FinishReason: "tool_calls",
		Usage:        sdk.TokenUsage{PromptTokens: 2, CompletionTokens: 3, TotalTokens: 5},
	}, "msg_stream", "request-stream", "served-model", false)

	body := rr.Body.String()
	assert.Equal(t, 3, strings.Count(body, "event: content_block_start"))
	assert.Equal(t, 3, strings.Count(body, "event: content_block_stop"))
	assert.Contains(t, body, `"thinking":"plan","type":"thinking_delta"`)
	assert.Contains(t, body, `"text":"checking","type":"text_delta"`)
	assert.Contains(t, body, `"id":"toolu_1","input":{},"name":"get_weather","type":"tool_use"`)
	assert.Contains(t, body, `"partial_json":"{\"city\":"`)
	assert.Contains(t, body, `"partial_json":"\"Hangzhou\"}"`)
	assert.Contains(t, body, `"stop_reason":"tool_use"`)
	assert.Contains(t, body, `"output_tokens":3`)
	assert.Contains(t, body, "event: message_stop")
	assert.Less(t, strings.Index(body, "thinking_delta"), strings.Index(body, "text_delta"))
	assert.Less(t, strings.Index(body, "text_delta"), strings.Index(body, `"type":"tool_use"`))
}

func TestAnthropicDoesNotMapMatchedStopTokenIDToSequence(t *testing.T) {
	rr := httptest.NewRecorder()
	(&handler{}).writeResponse(rr, &sdk.ChatCompletion{
		Content:      "ABC",
		FinishReason: "stop",
		MatchedStop:  json.RawMessage(`109266`),
	}, "msg_stop", "request-stop", "served-model", false)

	var resp anthropicResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.NotNil(t, resp.StopReason)
	assert.Equal(t, "end_turn", *resp.StopReason)
	assert.Nil(t, resp.StopSequence)
}

func TestMessagesUsesRequestTooLargeContract(t *testing.T) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(
		http.MethodPost,
		"/v1/messages",
		strings.NewReader(strings.Repeat("x", int(maxRequestBodyBytes)+1)),
	)
	h := &handler{}

	h.messages(rr, req)

	assert.Equal(t, http.StatusRequestEntityTooLarge, rr.Code)
	env := decodeAnthropicError(t, rr)
	assert.Equal(t, "BadRequest.TooLarge", env.Error.Type)
	assert.Equal(t, "request body exceeds 64MB limit", env.Error.Message)
}

func TestMessagesDoesNotReportOrdinaryReadFailureAsTooLarge(t *testing.T) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	req.Body = io.NopCloser(failingRequestReader{})

	(&handler{}).messages(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	env := decodeAnthropicError(t, rr)
	assert.Equal(t, "InvalidParameter", env.Error.Type)
	assert.Equal(t, "failed to read request body", env.Error.Message)
}

func TestValidateMessagesRequestFieldsIgnoresLiteralExtraBody(t *testing.T) {
	body := []byte(`{
		"model": "served-model",
		"messages": [{"role": "user", "content": "hi"}],
		"max_tokens": 1100,
		"thinking": {"type": "enabled", "budget_tokens": 1024},
		"extra_body": {"enable_thinking": false}
	}`)

	require.NoError(t, validateMessagesRequestFields(body))

	var req anthropicRequest
	require.NoError(t, json.Unmarshal(body, &req))
	require.NotNil(t, req.Thinking)
	assert.Equal(t, "enabled", req.Thinking.Type)
	require.NotNil(t, req.Thinking.BudgetTokens)
	assert.Equal(t, 1024, *req.Thinking.BudgetTokens)
}

func TestApplyMessageParametersForwardsStandardOutputConfigEffort(t *testing.T) {
	req := anthropicRequest{
		OutputConfig: json.RawMessage(`{"effort":"medium"}`),
	}
	var sdkReq sdk.ChatCompletionRequest

	require.NoError(t, applyMessageParameters(&req, &sdkReq))
	require.NotNil(t, sdkReq.ReasoningEffort)
	assert.Equal(t, "medium", *sdkReq.ReasoningEffort)
	assert.Empty(t, sdkReq.ChatTemplateKwargs)
}

func TestApplyMessageParametersMapsXHighEffortToSGLangMax(t *testing.T) {
	req := anthropicRequest{
		OutputConfig: json.RawMessage(`{"effort":"xhigh"}`),
	}
	var sdkReq sdk.ChatCompletionRequest

	require.NoError(t, applyMessageParameters(&req, &sdkReq))
	require.NotNil(t, sdkReq.ReasoningEffort)
	assert.Equal(t, "max", *sdkReq.ReasoningEffort)
}

func TestApplyMessageParametersMergesCompatibleReasoningEffort(t *testing.T) {
	compatEffort := "high"
	req := anthropicRequest{
		ReasoningEffort: &compatEffort,
		OutputConfig:    json.RawMessage(`{"effort":"high"}`),
	}
	var sdkReq sdk.ChatCompletionRequest

	require.NoError(t, applyMessageParameters(&req, &sdkReq))
	require.NotNil(t, sdkReq.ReasoningEffort)
	assert.Equal(t, "high", *sdkReq.ReasoningEffort)
}

func TestApplyMessageParametersRejectsConflictingReasoningEffort(t *testing.T) {
	compatEffort := "low"
	req := anthropicRequest{
		ReasoningEffort: &compatEffort,
		OutputConfig:    json.RawMessage(`{"effort":"high"}`),
	}

	err := applyMessageParameters(&req, &sdk.ChatCompletionRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reasoning_effort conflicts with output_config.effort")
}

func TestValidateOutputConfigRejectsInvalidEffort(t *testing.T) {
	err := validateOutputConfig([]byte(`{"output_config":{"effort":"adaptive"}}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "output_config.effort")
}

func TestApplyMessageParametersValidatesThinkingBudgetShape(t *testing.T) {
	zero := 0
	belowMinimum := 1023
	minimum := 1024
	tests := []struct {
		name     string
		thinking *anthropicThinking
		want     string
	}{
		{
			name:     "enabled requires budget",
			thinking: &anthropicThinking{Type: "enabled"},
			want:     `thinking.budget_tokens is required when thinking.type is "enabled"`,
		},
		{
			name:     "enabled enforces minimum",
			thinking: &anthropicThinking{Type: "enabled", BudgetTokens: &belowMinimum},
			want:     "thinking.budget_tokens must be at least 1024",
		},
		{
			name:     "adaptive rejects zero budget after compatibility normalization",
			thinking: &anthropicThinking{Type: "adaptive", BudgetTokens: &zero},
			want:     "thinking.budget_tokens must be a positive integer",
		},
		{
			name:     "disabled rejects budget",
			thinking: &anthropicThinking{Type: "disabled", BudgetTokens: &minimum},
			want:     `thinking.budget_tokens is not allowed when thinking.type is "disabled"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := applyMessageParameters(
				&anthropicRequest{Thinking: tt.thinking},
				&sdk.ChatCompletionRequest{},
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestApplyMessageParametersAcceptsValidThinkingBudgetShapes(t *testing.T) {
	legacyBudget := 100
	minimum := 1024
	tests := []struct {
		name     string
		thinking *anthropicThinking
		enabled  bool
		budget   *int
		wantType string
	}{
		{
			name:     "enabled with minimum budget",
			thinking: &anthropicThinking{Type: "enabled", BudgetTokens: &minimum},
			enabled:  true,
			budget:   &minimum,
			wantType: "enabled",
		},
		{
			name:     "adaptive with legacy budget is normalized to enabled",
			thinking: &anthropicThinking{Type: "adaptive", BudgetTokens: &legacyBudget},
			enabled:  true,
			budget:   &legacyBudget,
			wantType: "enabled",
		},
		{
			name:     "adaptive without budget",
			thinking: &anthropicThinking{Type: "adaptive"},
			enabled:  true,
			wantType: "adaptive",
		},
		{
			name:     "disabled without budget",
			thinking: &anthropicThinking{Type: "disabled"},
			enabled:  false,
			wantType: "disabled",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sdkReq sdk.ChatCompletionRequest
			require.NoError(t, applyMessageParameters(
				&anthropicRequest{Thinking: tt.thinking},
				&sdkReq,
			))
			assert.Equal(t, tt.enabled, sdkReq.ChatTemplateKwargs["enable_thinking"])
			assert.Equal(t, tt.enabled, sdkReq.ChatTemplateKwargs["thinking"])
			assert.Equal(t, tt.budget, sdkReq.ThinkingTokenBudget)
			assert.Equal(t, tt.wantType, tt.thinking.Type)
		})
	}
}

func TestBuildSDKMessagesDoesNotInsertEmptyMessagesAroundToolResult(t *testing.T) {
	messages := []anthropicMessage{
		{Role: "user", Content: json.RawMessage(`"What is the weather?"`)},
		{Role: "assistant", Content: json.RawMessage(`[{"type":"tool_use","id":"toolu_001","name":"get_weather","input":{"location":"San Francisco"}}]`)},
		{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"toolu_001","content":"sunny"}]`)},
	}

	got, err := buildSDKMessages(nil, messages)
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, "user", got[0].Role)
	assert.Equal(t, "assistant", got[1].Role)
	require.Len(t, got[1].ToolCalls, 1)
	assert.Equal(t, "tool", got[2].Role)
	assert.Equal(t, "toolu_001", got[2].ToolCallID)
	assert.Equal(t, "sunny", got[2].Content)
}

func TestTranslateAnthropicToolsNormalizesEmptyInputSchema(t *testing.T) {
	tools, err := translateAnthropicTools(json.RawMessage(`[{"name":"get_current_time","input_schema":{}}]`))
	require.NoError(t, err)
	require.Len(t, tools, 1)
	assert.Equal(t, "object", tools[0].Function.Parameters["type"])
	assert.Equal(t, map[string]interface{}{}, tools[0].Function.Parameters["properties"])
}

// TestRequestsPassThroughAPIKey verifies credential adaptation, rejection and fixed-key compatibility on both paths.
func TestRequestsPassThroughAPIKey(t *testing.T) {
	t.Setenv("CMAAS_GATEWAY_EXTRA_HEADERS", "")
	for _, passthrough := range []bool{false, true} {
		t.Run(fmt.Sprintf("passthrough=%t", passthrough), func(t *testing.T) {
			calls := make(chan struct{}, 128)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls <- struct{}{}
				wantKey := "fixed-key"
				if passthrough {
					wantKey = "request-key"
				}
				assert.Equal(t, "Bearer "+wantKey, r.Header.Get("Authorization"))
				assert.Empty(t, r.Header.Get("X-Api-Key"))
				assert.Empty(t, r.Header.Get("X-Untrusted"))
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprint(w, `{"code":"AccessDenied","message":"model permission denied","request_id":"gateway-auth-id"}`)
			}))
			defer server.Close()
			mgr, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
				Options: sdk.Options{
					Endpoint: server.URL + "/api/v1/services", APIKey: "fixed-key",
					DisableTransparencyReport: true,
				},
				APIKeyPassthrough: passthrough,
			})
			require.NoError(t, err)
			defer mgr.Close()
			h := &handler{manager: mgr, apiKeyPassthrough: passthrough}
			wantCalls := 0
			for _, path := range []string{"/v1/messages", "/messages"} {
				for _, stream := range []bool{false, true} {
					for _, tc := range []struct {
						name    string
						headers http.Header
						valid   bool
					}{
						{name: "missing"},
						{name: "native key", headers: http.Header{"X-Api-Key": {"request-key"}}, valid: true},
						{name: "lowercase native key", headers: http.Header{"x-api-key": {"request-key"}}, valid: true},
						{name: "bearer", headers: http.Header{"Authorization": {"Bearer request-key"}}, valid: true},
						{name: "empty key", headers: http.Header{"X-Api-Key": {""}}},
						{name: "leading whitespace", headers: http.Header{"X-Api-Key": {" request-key"}}},
						{name: "unsafe header", headers: http.Header{"X-Api-Key": {"request-key\r\nInjected: secret"}}},
						{name: "duplicate key", headers: http.Header{"X-Api-Key": {"request-key", "request-key"}}},
						{name: "case colliding key", headers: http.Header{"X-Api-Key": {"request-key"}, "x-api-key": {"secret"}}},
						{name: "both credentials", headers: http.Header{"X-Api-Key": {"request-key"}, "Authorization": {"Bearer secret"}}},
						{name: "same credentials", headers: http.Header{"X-Api-Key": {"request-key"}, "authorization": {"Bearer request-key"}}},
						{name: "empty authorization with key", headers: http.Header{"X-Api-Key": {"request-key"}, "Authorization": {""}}},
						{name: "invalid authorization", headers: http.Header{"Authorization": {"Basic secret"}}},
						{name: "duplicate authorization", headers: http.Header{"Authorization": {"Bearer request-key", "Bearer secret"}}},
					} {
						t.Run(fmt.Sprintf("%s/stream=%t/%s", path, stream, tc.name), func(t *testing.T) {
							req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(fmt.Sprintf(`{"model":"model","max_tokens":16,"messages":[{"role":"user","content":"hello"}],"stream":%t}`, stream)))
							for name, values := range tc.headers {
								req.Header[name] = append([]string(nil), values...)
							}
							req.Header.Set("X-Untrusted", "not-forwarded")
							req.Header.Set(cmaasProxyAffinityHeader, "same-affinity")
							original := req.Header.Clone()
							rr := httptest.NewRecorder()
							h.ServeHTTP(rr, req)
							assert.Equal(t, original, req.Header, "credential adaptation must not mutate request headers")
							if !passthrough || tc.valid {
								wantCalls++
								assert.Equal(t, http.StatusForbidden, rr.Code)
								assert.Contains(t, rr.Body.String(), `"type":"AccessDenied"`)
								assert.Contains(t, rr.Body.String(), `"request_id":"gateway-auth-id"`)
							} else {
								assert.Equal(t, http.StatusUnauthorized, rr.Code)
								assert.Contains(t, rr.Body.String(), `"type":"invalid_api_key"`)
							}
							assert.NotContains(t, rr.Body.String(), "secret")
							assert.NotContains(t, rr.Body.String(), "request-key")
							assert.NotContains(t, rr.Body.String(), "fixed-key")
						})
					}
				}
			}
			assert.Len(t, calls, wantCalls, "invalid credentials must not trigger negotiation in passthrough mode")
		})
	}
}

// TestRequestsPreserveOpaqueAPIKey checks both credential headers reach the gateway without key-format assumptions.
func TestRequestsPreserveOpaqueAPIKey(t *testing.T) {
	t.Setenv("CMAAS_GATEWAY_EXTRA_HEADERS", "")
	const key = "opaque:@,=+/% Key"
	calls := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- r.Header.Get("Authorization")
		assert.Empty(t, r.Header.Get("X-Api-Key"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"code":"AccessDenied","message":"denied"}`)
	}))
	defer server.Close()
	mgr, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
		Options:           sdk.Options{Endpoint: server.URL, DisableTransparencyReport: true},
		APIKeyPassthrough: true,
	})
	require.NoError(t, err)
	defer mgr.Close()
	h := &handler{manager: mgr, apiKeyPassthrough: true}
	for _, header := range []string{"x-api-key", "Authorization"} {
		for _, stream := range []bool{false, true} {
			req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(fmt.Sprintf(`{"model":"model","max_tokens":16,"messages":[{"role":"user","content":"hello"}],"stream":%t}`, stream)))
			value := key
			if header == "Authorization" {
				value = "Bearer " + key
			}
			req.Header.Set(header, value)
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			assert.Equal(t, http.StatusForbidden, rr.Code, "key validity must be decided by the gateway")
		}
	}
	close(calls)
	require.Len(t, calls, 4)
	for authorization := range calls {
		assert.Equal(t, "Bearer "+key, authorization)
	}
}

// TestRequestAPIKeyHeadersPreservesAffinity verifies native key conversion keeps affinity metadata intact.
func TestRequestAPIKeyHeadersPreservesAffinity(t *testing.T) {
	headers := http.Header{"X-Api-Key": {"request-key"}}
	headers.Set(cmaasProxyAffinityHeader, "same-affinity")
	normalized, err := requestAPIKeyHeaders(headers)
	require.NoError(t, err)
	assert.Equal(t, "Bearer request-key", normalized.Get("Authorization"))
	assert.Equal(t, "same-affinity", normalized.Get(cmaasProxyAffinityHeader))
	assert.Empty(t, normalized.Get("X-Api-Key"))
	assert.Equal(t, "request-key", headers.Get("X-Api-Key"))
	assert.Empty(t, headers.Get("Authorization"))
}

// TestRequestsForwardModel checks the model sent by each handler, stopping at key negotiation.
func TestRequestsForwardModel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Model string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"code": "AccessDenied", "message": request.Model, "request_id": "gateway-id",
		})
	}))
	t.Cleanup(server.Close)
	mgr, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
		Options: sdk.Options{
			Endpoint: server.URL + "/api/v1/services", APIKey: "test-only",
			DisableTransparencyReport: true,
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { mgr.Close() })
	for _, tc := range []struct {
		name                   string
		models                 []string
		alias, requested, want string
	}{
		{name: "no configuration", requested: "C", want: "C"},
		{name: "outside single model", models: []string{"A"}, requested: "C", want: "C"},
		{name: "outside model list", models: []string{"A", "B"}, requested: "C", want: "C"},
		{name: "alias", models: []string{"A"}, alias: "alias-A", requested: "alias-A", want: "A"},
		{name: "real alias target", models: []string{"A"}, alias: "alias-A", requested: "A", want: "A"},
		{name: "outside alias", models: []string{"A"}, alias: "alias-A", requested: "C", want: "C"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &handler{manager: mgr, models: tc.models, servedModelName: tc.alias}
			body := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hello"}],"max_tokens":16}`, tc.requested)
			req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body))
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
			var response struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
				RequestID string `json:"request_id"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
			assert.Equal(t, tc.want, response.Error.Message)
			assert.Equal(t, "gateway-id", response.RequestID)

		})
	}
}

// TestParseModelNames covers comma lists, trimming, deduplication, and empty entries.
func TestParseModelNames(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"A", []string{"A"}},
		{" A, B,A ", []string{"A", "B"}},
		{"", nil}, {" ", nil}, {"A,", nil}, {",A", nil}, {"A,,B", nil},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := parseModelNames(tc.input)
			if tc.want == nil {
				require.ErrorContains(t, err, "empty model IDs")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestStaticModelLists covers both paths, empty arrays, multiple models, and alias presentation.
func TestStaticModelLists(t *testing.T) {
	for _, tc := range []struct {
		h    handler
		want []string
	}{
		{},
		{h: handler{models: []string{"A"}}, want: []string{"A"}},
		{h: handler{models: []string{"A", "B"}}, want: []string{"A", "B"}},
		{h: handler{models: []string{"A"}, servedModelName: "alias"}, want: []string{"alias"}},
	} {
		for _, path := range []string{"/v1/models", "/models"} {
			rr := httptest.NewRecorder()
			tc.h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
			require.Equal(t, http.StatusOK, rr.Code)
			var resp struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
				FirstID *string `json:"first_id"`
				LastID  *string `json:"last_id"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			require.NotNil(t, resp.Data)
			require.Len(t, resp.Data, len(tc.want))
			for i, name := range tc.want {
				assert.Equal(t, name, resp.Data[i].ID)
			}
			if len(tc.want) == 0 {
				assert.Nil(t, resp.FirstID)
				assert.Nil(t, resp.LastID)
			} else {
				require.NotNil(t, resp.FirstID)
				require.NotNil(t, resp.LastID)
				assert.Equal(t, tc.want[0], *resp.FirstID)
				assert.Equal(t, tc.want[len(tc.want)-1], *resp.LastID)
			}

		}
	}
}

// TestRequestsRejectEmptyModel checks every inference entry point before any backend call.
func TestRequestsRejectEmptyModel(t *testing.T) {
	for _, value := range []string{"", "   "} {
		body := fmt.Sprintf(`{"model":%q,"stream":%t,"messages":[{"role":"user","content":"hello"}],"max_tokens":16}`, value, false)
		rr := httptest.NewRecorder()
		(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		env := decodeAnthropicError(t, rr)
		assert.Equal(t, "InvalidParameter", env.Error.Type)
		assert.Equal(t, "model must be a non-empty string", env.Error.Message)
	}
}

// TestBuildSDKMessagesPreservesImages checks multiple images and text order across history.
func TestBuildSDKMessagesPreservesImages(t *testing.T) {
	for _, mediaType := range []string{"image/jpeg", "image/png", "image/gif", "image/webp", "image/bmp", "image/tiff"} {
		t.Run(mediaType, func(t *testing.T) {
			// Payload bytes are opaque to protocol conversion; the runtime validates the image format.
			image := fmt.Sprintf(`{"type":"image","source":{"type":"base64","media_type":%q,"data":"aGVsbG8="},"cache_control":{"type":"ephemeral"}}`, mediaType)
			input := []anthropicMessage{
				{Role: "user", Content: json.RawMessage(`[{"type":"text","text":"before"},` + image + `,{"type":"text","text":"between"},` + image + `,{"type":"text","text":"after"}]`)},
				{Role: "assistant", Content: json.RawMessage(`"description"`)},
				{Role: "user", Content: json.RawMessage(`"What changed?"`)},
			}
			original := append([]byte(nil), input[0].Content...)
			got, err := buildSDKMessages(json.RawMessage(`"system text"`), input)
			require.NoError(t, err)
			require.Len(t, got, 4)
			assert.Equal(t, "system text", got[0].Content)
			assert.Empty(t, got[1].Content)
			assert.Equal(t, []sdk.ContentPart{
				{Type: "text", Text: "before"},
				{Type: "image_url", ImageURL: &sdk.ImageURL{URL: "data:" + mediaType + ";base64,aGVsbG8="}},
				{Type: "text", Text: "between"},
				{Type: "image_url", ImageURL: &sdk.ImageURL{URL: "data:" + mediaType + ";base64,aGVsbG8="}},
				{Type: "text", Text: "after"},
			}, got[1].ContentParts)
			assert.Equal(t, "description", got[2].Content)
			assert.Equal(t, "What changed?", got[3].Content)
			assert.Equal(t, original, []byte(input[0].Content))
			serialized, err := json.Marshal(got[1])
			require.NoError(t, err)
			var wire struct {
				Content []sdk.ContentPart `json:"content"`
			}
			require.NoError(t, json.Unmarshal(serialized, &wire))
			assert.Equal(t, got[1].ContentParts, wire.Content)
		})
	}
}

// TestBuildSDKMessagesPreservesToolResultImages keeps tool IDs and adjacent message boundaries.
func TestBuildSDKMessagesPreservesToolResultImages(t *testing.T) {
	for _, mediaType := range []string{"image/png", "image/bmp", "image/tiff"} {
		t.Run(mediaType, func(t *testing.T) {
			image := fmt.Sprintf(`{"type":"image","source":{"type":"base64","media_type":%q,"data":"aGVsbG8="}}`, mediaType)
			got, err := buildSDKMessages(nil, []anthropicMessage{
				{Role: "assistant", Content: json.RawMessage(`[{"type":"tool_use","id":"call-a","name":"read_image","input":{"path":"a.png"}},{"type":"tool_use","id":"call-b","name":"read_image","input":{"path":"b.png"}}]`)},
				{Role: "user", Content: json.RawMessage(`[` + image + `,{"type":"tool_result","tool_use_id":"call-a","content":[{"type":"text","text":"first"},` + image + `,{"type":"text","text":"last"}]},{"type":"tool_result","tool_use_id":"call-b","content":[` + image + `]},{"type":"text","text":"compare"},` + image + `]`)},
			})
			require.NoError(t, err)
			require.Len(t, got, 5)
			assert.Equal(t, []string{"assistant", "user", "tool", "tool", "user"}, []string{got[0].Role, got[1].Role, got[2].Role, got[3].Role, got[4].Role})
			require.Len(t, got[0].ToolCalls, 2)
			assert.Equal(t, "call-a", got[0].ToolCalls[0].ID)
			assert.Equal(t, "call-b", got[0].ToolCalls[1].ID)
			assert.Equal(t, "call-a", got[2].ToolCallID)
			assert.Equal(t, "call-b", got[3].ToolCallID)
			require.Len(t, got[1].ContentParts, 1)
			require.Len(t, got[2].ContentParts, 3)
			assert.Equal(t, "first", got[2].ContentParts[0].Text)
			assert.Equal(t, "data:"+mediaType+";base64,aGVsbG8=", got[2].ContentParts[1].ImageURL.URL)
			assert.Equal(t, "last", got[2].ContentParts[2].Text)
			require.Len(t, got[3].ContentParts, 1)
			require.Len(t, got[4].ContentParts, 2)
			assert.Equal(t, "compare", got[4].ContentParts[0].Text)
		})
	}
}

// TestBuildSDKMessagesKeepsTextOnlyContent preserves existing text and empty tool results.
func TestBuildSDKMessagesKeepsTextOnlyContent(t *testing.T) {
	for _, content := range []string{`"ab"`, `[{"type":"text","text":"a"},{"type":"text","text":"b"}]`, `[]`, `null`} {
		t.Run(content, func(t *testing.T) {
			got, err := buildSDKMessages(nil, []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"call-a","content":` + content + `}]`)}})
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Nil(t, got[0].ContentParts)
			assert.Equal(t, "call-a", got[0].ToolCallID)
			if content == `[]` || content == `null` {
				assert.Empty(t, got[0].Content)
			} else {
				assert.Equal(t, "ab", got[0].Content)
			}
		})
	}
	got, err := buildSDKMessages(nil, []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"text","text":"a"},{"type":"document","source":{"type":"content","content":[{"type":"text","text":"b"},{"type":"text","text":"c"}]}}]`)}})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "abc", got[0].Content)
	assert.Nil(t, got[0].ContentParts)
}

// TestMessagesRejectsInvalidImagesBeforeSDK checks both response modes without a manager or network.
func TestMessagesRejectsInvalidImagesBeforeSDK(t *testing.T) {
	for _, source := range []string{
		`null`, `[]`, `"bad"`, `{}`, `{"type":7}`, `{"type":"base64","media_type":7,"data":"YQ=="}`,
		`{"type":"url","url":"https://example.com/private-image"}`,
		`{"type":"file","file_id":"private-file"}`,
		`{"type":"base64","media_type":"image/*","data":"YQ=="}`,
		`{"type":"base64","media_type":"","data":"YQ=="}`,
		`{"type":"base64","media_type":"not-a-mime","data":"YQ=="}`,
		`{"type":"base64","media_type":"text/plain","data":"YQ=="}`,
		`{"type":"base64","media_type":"image/png","data":""}`,
		`{"type":"base64","media_type":"image/png","data":null}`,
		`{"type":"base64","media_type":"image/png","data":123}`,
		`{"type":"base64","media_type":"image/png","data":"secret-invalid-data"}`,
		`{"type":"base64","media_type":"image/png","data":"YR=="}`,
		`{"type":"base64","media_type":"image/png","data":"data:image/png;base64,YQ=="}`,
	} {
		for _, stream := range []bool{false, true} {
			for _, nested := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/stream=%t/tool=%t", source, stream, nested), func(t *testing.T) {
					block := `{"type":"image","source":` + source + `}`
					if nested {
						block = `{"type":"tool_result","tool_use_id":"call-a","content":[` + block + `]}`
					}
					body := fmt.Sprintf(`{"model":"test","max_tokens":16,"stream":%t,"messages":[{"role":"user","content":[%s]}]}`, stream, block)
					rr := httptest.NewRecorder()
					(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))
					require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
					assert.Contains(t, rr.Header().Get("Content-Type"), "application/json")
					assert.Contains(t, rr.Body.String(), "InvalidParameter")
					assert.Contains(t, rr.Body.String(), "source")
					assert.NotContains(t, rr.Body.String(), "secret-invalid-data")
					assert.NotContains(t, rr.Body.String(), "private-image")
				})
			}
		}
	}
}

// TestBuildSDKMessagesRejectsImagesInTextOnlyFields preserves system and document boundaries.
func TestBuildSDKMessagesRejectsImagesInTextOnlyFields(t *testing.T) {
	image := `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"YQ=="}}`
	_, err := buildSDKMessages(json.RawMessage(`[`+image+`]`), nil)
	require.ErrorContains(t, err, "only text blocks")
	_, err = buildSDKMessages(nil, []anthropicMessage{{Role: "system", Content: json.RawMessage(`[` + image + `]`)}})
	require.ErrorContains(t, err, "only text blocks")
	_, err = buildSDKMessages(nil, []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"document","source":{"type":"content","content":[` + image + `]}}]`)}})
	require.ErrorContains(t, err, "supports only text blocks")
}
