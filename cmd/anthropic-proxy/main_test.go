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
	"encoding/json"
	"errors"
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
	h := &handler{httpBackend: true}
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

func TestAnthropicStreamMapsMatchedStopSequence(t *testing.T) {
	deltas := make(chan sdk.StreamDelta)
	close(deltas)
	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{
		Deltas:            deltas,
		FinishReason:      "stop",
		FinishMatchedStop: json.RawMessage(`"STOP"`),
	}, "msg_stop", "request-stop", "served-model", false)

	assert.Contains(t, rr.Body.String(), `"stop_reason":"stop_sequence"`)
	assert.Contains(t, rr.Body.String(), `"stop_sequence":"STOP"`)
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

func TestValidateRequestedModelUsesInvalidParameter(t *testing.T) {
	rr := httptest.NewRecorder()
	h := &handler{model: "served-model"}

	assert.False(t, h.validateRequestedModel(rr, "unknown-model"))
	assert.Equal(t, http.StatusBadRequest, rr.Code)
	env := decodeAnthropicError(t, rr)
	assert.Equal(t, "InvalidParameter", env.Error.Type)
	assert.Contains(t, env.Error.Message, "unknown-model")
}

func TestMessagesUsesAuthenticationContract(t *testing.T) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`))
	h := &handler{clientAPIKey: "expected"}

	h.messages(rr, req)

	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	env := decodeAnthropicError(t, rr)
	assert.Equal(t, "InvalidApiKey", env.Error.Type)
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
			assert.Equal(t, tt.budget, sdkReq.ThinkingTokenBudget)
			assert.Equal(t, tt.wantType, tt.thinking.Type)
		})
	}
}
