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
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// TestHandlerStreamOutcomeLogging exercises the final handler log through the
// real SessionManager and encrypted SSE decoder. No production TEE is involved.
func TestHandlerStreamOutcomeLogging(t *testing.T) {
	for _, tc := range []struct {
		name          string
		toolName      string
		wantError     string
		writeFailure  bool
		interleaved   bool
		toolReference bool
	}{
		{"NamedTool", "lookup", "<nil>", false, false, false},
		{"UnnamedTool", "", "tool call at index 0 is missing a non-empty name", false, false, false},
		{"InterleavedTools", "lookup", "<nil>", false, true, false},
		{"DownstreamFailureCancelsUpstream", "lookup", "failed to write content_block_delta: downstream disconnected", true, true, false},
		{"ToolReference", "get_weather", "<nil>", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(previous)
			signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			serverPEM, err := utils.ConvertECDSAPubKeyToPEM(&signingKey.PublicKey)
			require.NoError(t, err)
			keys := make(chan []byte, 1)
			cancelled := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					Input      map[string]interface{} `json:"input"`
					Parameters map[string]interface{} `json:"parameters"`
				}
				require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
				if request.Input["action"] == "key_negotiation" {
					clientPublic, err := utils.ParseECDSAPubKeyFromPEM(request.Input["client_public_key"].(string))
					require.NoError(t, err)
					clientRaw, err := utils.MarshalECDHPublicKey(clientPublic)
					require.NoError(t, err)
					ephemeral, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					require.NoError(t, err)
					ephemeralRaw, err := utils.MarshalECDHPublicKey(&ephemeral.PublicKey)
					require.NoError(t, err)
					ephemeralPEM, err := utils.ConvertECDSAPubKeyToPEM(&ephemeral.PublicKey)
					require.NoError(t, err)
					signature, err := utils.SignECDSAPublicKey(&ephemeral.PublicKey, signingKey)
					require.NoError(t, err)
					shared, err := utils.ComputeECDHSharedSecret(ephemeral, clientRaw)
					require.NoError(t, err)
					key, err := utils.DeriveSessionKey(shared, clientRaw, ephemeralRaw)
					require.NoError(t, err)
					keys <- key
					require.NoError(t, json.NewEncoder(w).Encode(map[string]interface{}{"output": sdk.KeyNegotiationOutput{
						ProtocolVersion: 1, SessionKeyID: "test-key",
						AttestationBundle: attestation.AttestationBundle{ServerPublicKey: serverPEM, EphemeralKeyShare: ephemeralPEM, Signature: base64.StdEncoding.EncodeToString(signature)},
					}}))
					return
				}
				require.Equal(t, "inference", request.Input["action"])
				key := <-keys
				if tc.toolReference {
					// Observe the actual SDK wire request, not just the converter output.
					decrypt := func(value string) string {
						data, err := base64.StdEncoding.DecodeString(value)
						require.NoError(t, err)
						plain, err := utils.DecryptWithAESGCM(data, key)
						require.NoError(t, err)
						return string(plain)
					}
					data, err := json.Marshal(request.Input["messages"])
					require.NoError(t, err)
					assert.NotContains(t, string(data), "get_weather")
					assert.NotContains(t, string(data), "weather-secret")
					var messages []sdk.Message
					require.NoError(t, json.Unmarshal(data, &messages))
					require.Len(t, messages, 3)
					assert.Equal(t, "find-1", messages[2].ToolCallID)
					assert.JSONEq(t, `{"name":"get_weather","description":"weather-secret","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}`, decrypt(messages[2].Content))
					var tools []sdk.Tool
					require.NoError(t, json.Unmarshal([]byte(decrypt(request.Parameters["tools"].(string))), &tools))
					require.Len(t, tools, 2)
					assert.Equal(t, "find_tools", tools[0].Function.Name)
					assert.Equal(t, "get_weather", tools[1].Function.Name)
				}
				encrypt := func(value string) string {
					if value == "" {
						return ""
					}
					data, err := utils.EncryptWithAESGCM([]byte(value), key)
					require.NoError(t, err)
					return base64.StdEncoding.EncodeToString(data)
				}
				index := 0
				if tc.interleaved {
					w.Header().Set("Content-Type", "text/event-stream")
					for i, toolIndex := range []int{0, 1, 0} {
						index := toolIndex
						arguments := []string{`{"value":`, `{}`, `1}`}[i]
						frame := map[string]interface{}{
							"request_id": "req-log-test",
							"output":     sdk.InferenceOutput{ProtocolVersion: 1, Choices: []sdk.InferenceChoice{{Index: 0, Delta: &sdk.ResponseMessage{ToolCalls: []sdk.ToolCall{{Index: &index, ID: fmt.Sprintf("call_%d", index), Type: "function", Function: sdk.FunctionCall{Name: encrypt(tc.toolName), Arguments: encrypt(arguments)}}}}}}},
						}
						data, err := json.Marshal(frame)
						require.NoError(t, err)
						fmt.Fprintf(w, "data: %s\n\n", data)
						w.(http.Flusher).Flush()
					}
					if !tc.writeFailure {
						fmt.Fprint(w, "data: {\"request_id\":\"req-log-test\",\"output\":{\"choices\":[{\"index\":0,\"finish_reason\":\"tool_calls\"}]},\"usage\":{\"input_tokens\":3,\"output_tokens\":5}}\n\n")
						return
					}
					// No finish event: the downstream failure must cancel the
					// active upstream, rather than waiting for it to finish.
					select {
					case <-r.Context().Done():
						close(cancelled)
					case <-time.After(5 * time.Second):
						assert.Fail(t, "downstream failure did not cancel upstream")
					}
					return
				}
				frame := map[string]interface{}{
					"request_id": "req-log-test",
					"output":     sdk.InferenceOutput{ProtocolVersion: 1, Choices: []sdk.InferenceChoice{{Index: 0, FinishReason: "tool_calls", Delta: &sdk.ResponseMessage{ToolCalls: []sdk.ToolCall{{Index: &index, ID: "call_log", Type: "function", Function: sdk.FunctionCall{Name: encrypt(tc.toolName), Arguments: encrypt(`{}`)}}}}}}},
					"usage":      map[string]int{"input_tokens": 3, "output_tokens": 5},
				}
				data, err := json.Marshal(frame)
				require.NoError(t, err)
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "data: %s\n\n", data)
			}))
			defer server.Close()
			manager, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{Options: sdk.Options{Endpoint: server.URL, APIKey: "fixture", DisableTransparencyReport: true, AllowAttestationFallback: true}, ShortSessionShards: 1})
			require.NoError(t, err)
			defer manager.Close()
			rr := httptest.NewRecorder()
			var writer http.ResponseWriter = rr
			if tc.writeFailure {
				writer = &toolStreamFailWriter{ResponseRecorder: rr, failOn: "input_json_delta", err: errors.New("downstream disconnected")}
			}
			body := `{"model":"fixture","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"test"}]}`
			if tc.toolReference {
				body = `{"model":"fixture","max_tokens":16,"stream":true,"tools":[{"name":"find_tools","input_schema":{}},{"name":"get_weather","description":"weather-secret","input_schema":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]},"defer_loading":true}],"messages":[{"role":"user","content":"weather"},{"role":"assistant","content":[{"type":"tool_use","id":"find-1","name":"find_tools","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"find-1","content":[{"type":"tool_reference","tool_name":"get_weather"}]}]}]}`
			}
			(&handler{manager: manager}).ServeHTTP(writer, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))
			manager.Close()
			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Contains(t, logs.String(), "request finished")
			assert.Contains(t, logs.String(), "request_id=req-log-test")
			assert.Contains(t, rr.Body.String(), `"id":"msg_req-log-test"`)
			if tc.toolReference {
				assert.Contains(t, rr.Body.String(), `"name":"get_weather"`)
				assert.Contains(t, rr.Body.String(), "event: message_stop")
			}
			assert.Contains(t, logs.String(), "stream_error="+tc.wantError)
			assert.Contains(t, logs.String(), "context_error=<nil>", "internal cancellation must not be reported as client cancellation")
			if tc.writeFailure {
				select {
				case <-cancelled:
				case <-time.After(5 * time.Second):
					require.FailNow(t, "upstream cancellation was not observed")
				}
			}
			if tc.wantError != "<nil>" {
				if !tc.writeFailure {
					assert.Contains(t, rr.Body.String(), "event: error")
					assert.Contains(t, logs.String(), "[WARN] streaming error")
				}
				assert.NotContains(t, rr.Body.String(), "event: message_stop")
				assert.NotContains(t, logs.String(), "stream_error=<nil>")
			} else {
				assert.Contains(t, rr.Body.String(), "event: message_stop")
				if tc.interleaved {
					blocks := collectToolStreamBlocks(t, rr.Body.String())
					assertToolStreamHistoryRoundTrip(t, blocks, []sdk.ToolCall{
						{ID: "call_0", Type: "function", Function: sdk.FunctionCall{Name: "lookup", Arguments: `{"value":1}`}},
						{ID: "call_1", Type: "function", Function: sdk.FunctionCall{Name: "lookup", Arguments: `{}`}},
					})
				}
			}
		})
	}
}

// TestHandlerDebugLogging verifies the per-handler setting controls plaintext request logging.
func TestHandlerDebugLogging(t *testing.T) {
	previousLogOutput := log.Writer()
	t.Cleanup(func() {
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

			req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"debug_marker":`))
			rr := httptest.NewRecorder()
			(&handler{debug: tt.enabled}).ServeHTTP(rr, req)

			if tt.expectLogging {
				assert.Contains(t, logs.String(), "debug_marker")
			} else {
				assert.NotContains(t, logs.String(), "debug_marker")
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

// TestMessagesRejectsStringThinkingBudget verifies the field-specific error before streaming starts.
func TestMessagesRejectsStringThinkingBudget(t *testing.T) {
	body := `{
		"model": "test-model",
		"messages": [{"role": "user", "content": "hello"}],
		"max_tokens": 2048,
		"thinking": {"type": "enabled", "budget_tokens": "1024"},
		"stream": true
	}`
	rr := httptest.NewRecorder()
	(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))

	require.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	env := decodeAnthropicError(t, rr)
	assert.Equal(t, "error", env.Type)
	assert.Equal(t, "InvalidParameter", env.Error.Type)
	assert.Equal(t, "thinking.budget_tokens must be an integer", env.Error.Message)
}

// TestMessagesRejectsInvalidMaxTokensType verifies field-specific errors before SDK invocation or SSE output.
func TestMessagesRejectsInvalidMaxTokensType(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{name: "string", value: `"a"`},
		{name: "fraction", value: `1.5`},
		{name: "boolean", value: `true`},
		{name: "object", value: `{}`},
		{name: "array", value: `[]`},
	}
	for _, tt := range tests {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", tt.name, stream), func(t *testing.T) {
				body := fmt.Sprintf(`{"model":"test-model","messages":[{"role":"user","content":"hello"}],"max_tokens":%s,"stream":%t}`, tt.value, stream)
				rr := httptest.NewRecorder()
				(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))

				require.Equal(t, http.StatusBadRequest, rr.Code)
				assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
				env := decodeAnthropicError(t, rr)
				assert.Equal(t, "error", env.Type)
				assert.Equal(t, "InvalidParameter", env.Error.Type)
				assert.Equal(t, "max_tokens must be an integer", env.Error.Message)
				assert.NotEmpty(t, env.RequestID)
				assert.Equal(t, "msg_"+env.RequestID, env.ID)
			})
		}
	}
}

// TestMessagesRejectsStringStream verifies the field-specific error before SDK invocation.
func TestMessagesRejectsStringStream(t *testing.T) {
	body := `{"model":"test-model","messages":[{"role":"user","content":"hello"}],"max_tokens":16,"stream":"yes"}`
	rr := httptest.NewRecorder()
	(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	env := decodeAnthropicError(t, rr)
	assert.Equal(t, "error", env.Type)
	assert.Equal(t, "InvalidParameter", env.Error.Type)
	assert.Equal(t, "stream must be a boolean", env.Error.Message)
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
	startEvent := strings.SplitN(rr.Body.String(), "\n\n", 2)[0]
	assert.Contains(t, startEvent, `"input_tokens":0`)
	assert.Contains(t, startEvent, `"output_tokens":0`)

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
	usage := mapAnthropicUsage(&sdk.ChatCompletion{Usage: sdk.TokenUsage{
		PromptTokens:        10,
		CompletionTokens:    2,
		PromptTokensDetails: map[string]interface{}{"cached_tokens": 11},
	}})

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
	chunks := make(chan sdk.ChatCompletionChunk, 6)
	chunks <- sdk.ChatCompletionChunk{ReasoningContent: "plan"}
	chunks <- sdk.ChatCompletionChunk{Content: "checking"}
	// This argument fragment is buffered until the tool name arrives. Nothing
	// has been emitted for it, so the next text fragment belongs to the same block.
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: `{"city":`}}}
	chunks <- sdk.ChatCompletionChunk{Content: "..."}
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{
		Index: 0,
		ID:    "toolu_1",
		Name:  "get_weather",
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
	blocks := collectToolStreamBlocks(t, body)
	require.Len(t, blocks, 3)
	assert.Equal(t, "checking...", blocks[1].Text)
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

// TestMessagesUsesRequestTooLargeContract preserves the 413 envelope above the body limit.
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
	assert.Equal(t, "request body exceeds 128 MiB limit", env.Error.Message)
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

func TestValidateMessagesRequestFieldsIgnoresOptionalPlatformFields(t *testing.T) {
	// Accepted platform fields must not enter the Chat request.
	for _, body := range []string{
		`{"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"permission_mode":"auto"}}]}`,
		`{"diagnostics":{"previous_message_id":null}}`,
		`{"diagnostics":{"previous_message_id":"msg_previous"}}`,
		`{"speed":"fast","inference_geo":"us"}`,
		`{"container":"container_id"}`,
		`{"container":null}`,
		`{"mcp_servers":[{"type":"url","name":"docs","url":"https://docs.example.com/mcp"}]}`,
		`{"thread":{"type":"continue","previous_message_id":"msg_previous"}}`,
		`{"top_logprobs":2}`,
		`{"output_format":{"type":"json_schema","schema":{"type":"object"}}}`,
	} {
		require.NoError(t, validateMessagesRequestFields([]byte(body)), body)
		var req anthropicRequest
		require.NoError(t, json.Unmarshal([]byte(body), &req))
		assert.Equal(t, anthropicRequest{}, req, body)
	}
}

func TestMessagesRejectsTopLevelCacheControl(t *testing.T) {
	// Distinguish an unsupported Anthropic option from an unknown field.
	rr := httptest.NewRecorder()
	body := `{"model":"test","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"cache_control":{"type":"ephemeral"}}`
	(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))
	require.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, `unsupported messages field "cache_control"`, decodeAnthropicError(t, rr).Error.Message)
}

func TestValidateMessagesRequestFieldsRejectsInvalidContainerTypes(t *testing.T) {
	// Only string IDs and null are accepted as container values.
	for _, value := range []string{`{"id":"container_id"}`, `[]`, `1`, `false`} {
		err := validateMessagesRequestFields([]byte(`{"container":` + value + `}`))
		require.ErrorContains(t, err, "CMaaS does not support container configuration objects")
	}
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

// TestMessagesEffortForwarding checks the JSON a caller can send to /v1/messages.
func TestMessagesEffortForwarding(t *testing.T) {
	for _, tc := range []struct {
		body string
		want string
	}{
		{`{"reasoning_effort":"low"}`, ""},
		{`{"reasoning_effort":{"unexpected":true}}`, ""},
		{`{"reasoning_effort":"none","output_config":{"effort":"xhigh"}}`, "xhigh"},
		{`{"reasoning_effort":[],"output_config":{"effort":"low"}}`, "low"},
		{`{"output_config":{"effort":"medium"}}`, "medium"},
		{`{"output_config":{"effort":"high"}}`, "high"},
		{`{"output_config":{"effort":"high","format":null}}`, "high"},
		{`{"output_config":{"effort":"max"}}`, "max"},
		{`{"output_config":{"effort":null}}`, ""},
		{`{"output_config":{"effort":""}}`, ""},
	} {
		t.Run(tc.body, func(t *testing.T) {
			body := []byte(tc.body)
			require.NoError(t, validateMessagesRequestFields(body))
			require.NoError(t, validateOutputConfig(body))
			var req anthropicRequest
			require.NoError(t, json.Unmarshal(body, &req))
			var sdkReq sdk.ChatCompletionRequest
			require.NoError(t, convertMessagesRequest(&req, &sdkReq))
			assert.Empty(t, sdkReq.ChatTemplateKwargs)
			if tc.want == "" {
				assert.Nil(t, sdkReq.ReasoningEffort)
				return
			}
			require.NotNil(t, sdkReq.ReasoningEffort)
			assert.Equal(t, tc.want, *sdkReq.ReasoningEffort)
		})
	}
}

// Explicit text uses the default Chat output format.
func TestMessagesTextOutputFormat(t *testing.T) {
	body := []byte(`{"output_config":{"format":{"type":"text"}}}`)
	require.NoError(t, validateOutputConfig(body))
	var req anthropicRequest
	require.NoError(t, json.Unmarshal(body, &req))
	var chat sdk.ChatCompletionRequest
	require.NoError(t, convertMessagesRequest(&req, &chat))
	assert.Nil(t, chat.ResponseFormat)
}

// A format object must select an output type before inference.
func TestMessagesRequiresOutputFormatType(t *testing.T) {
	for _, format := range []string{`{}`, `{"schema":{"type":"integer"}}`, `{"type":""}`, `{"type":null}`} {
		t.Run(format, func(t *testing.T) {
			body := `{"model":"test","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"output_config":{"format":` + format + `}}`
			rr := httptest.NewRecorder()
			(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))
			require.Equal(t, http.StatusBadRequest, rr.Code)
			apiErr := decodeAnthropicError(t, rr).Error
			assert.Equal(t, "InvalidParameter", apiErr.Type)
			assert.Equal(t, "output_config.format.type is required", apiErr.Message)
		})
	}
}

func TestMessagesPreservesOutputSchemaRootTypes(t *testing.T) {
	for _, tc := range []struct{ name, schema string }{
		{"array", `{"type":"array","items":{"type":"string"},"minItems":1}`},
		{"string", `{"type":"string","enum":["marker"]}`},
		{"integer", `{"type":"integer","enum":[42]}`},
		{"number", `{"type":"number","enum":[1.5]}`},
		{"boolean", `{"type":"boolean"}`},
		{"null", `{"type":"null"}`},
		{"object", `{"type":"object","properties":{"value":{"type":"string"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(`{"output_config":{"format":{"type":"json_schema","schema":` + tc.schema + `}}}`)
			require.NoError(t, validateOutputConfig(body))
			var req anthropicRequest
			require.NoError(t, json.Unmarshal(body, &req))
			var chat sdk.ChatCompletionRequest
			require.NoError(t, convertMessagesRequest(&req, &chat))
			assert.JSONEq(t, `{"type":"json_schema","json_schema":{"name":"output","strict":false,"schema":`+tc.schema+`}}`, string(chat.ResponseFormat))
		})
	}
}

// TestMessagesRejectsInvalidOutputEffort verifies validation runs before inference.
func TestMessagesRejectsInvalidOutputEffort(t *testing.T) {
	for _, effort := range []string{`"none"`, `"minimal"`, `"adaptive"`, `{}`, `7`} {
		t.Run(effort, func(t *testing.T) {
			body := `{"model":"test","messages":[{"role":"user","content":"hi"}],"max_tokens":16,"reasoning_effort":"low","output_config":{"effort":` + effort + `}}`
			rr := httptest.NewRecorder()
			(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))
			require.Equal(t, http.StatusBadRequest, rr.Code)
			apiErr := decodeAnthropicError(t, rr).Error
			assert.Equal(t, "InvalidParameter", apiErr.Type)
			assert.Contains(t, apiErr.Message, "effort")
		})
	}
}

func TestMessagesRejectsInvalidThinkingBudget(t *testing.T) {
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
			err := convertMessagesRequest(
				&anthropicRequest{Thinking: tt.thinking},
				&sdk.ChatCompletionRequest{},
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestMessagesAcceptsValidThinkingBudget(t *testing.T) {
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
			require.NoError(t, convertMessagesRequest(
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

func TestBuildSDKMessagesReplaysThinking(t *testing.T) {
	// Replay both a proxy response and a saved block without a signature.
	rr := httptest.NewRecorder()
	(&handler{}).writeResponse(rr, &sdk.ChatCompletion{
		ReasoningContent: "先检查。\n  ", Content: "answer",
	}, "msg_test", "", "test-model", false)
	var response anthropicMessage
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
	assert.JSONEq(t, `[{"type":"thinking","thinking":"先检查。\n  ","signature":""},{"type":"text","text":"answer"}]`, string(response.Content))

	messages, err := buildSDKMessages(nil, []anthropicMessage{
		{Role: "user", Content: json.RawMessage(`"question"`)},
		response,
		{Role: "user", Content: json.RawMessage(`"follow-up"`)},
		{Role: "assistant", Content: json.RawMessage(`[{"type":"thinking","thinking":"old unsigned block"}]`)},
	}, nil)
	require.NoError(t, err)
	assert.Equal(t, []sdk.Message{
		{Role: "user", Content: "question"},
		{Role: "assistant", ReasoningContent: "先检查。\n  ", Content: "answer"},
		{Role: "user", Content: "follow-up"},
		{Role: "assistant", ReasoningContent: "old unsigned block"},
	}, messages)
}

func TestBuildSDKMessagesThinkingBoundaries(t *testing.T) {
	// Ignored thinking blocks must not discard valid text or tool results.
	content := json.RawMessage(`[
		{"type":"thinking","thinking":"summary","signature":"opaque"},
		{"type":"thinking"},
		{"type":"thinking","thinking":null},
		{"type":"thinking","thinking":{}},
		{"type":"thinking","thinking":"","signature":""},
		{"type":"text","text":"visible"}
	]`)
	messages, err := buildSDKMessages(nil, []anthropicMessage{{Role: "assistant", Content: content}}, nil)
	require.NoError(t, err)
	assert.Equal(t, []sdk.Message{{Role: "assistant", Content: "visible", ReasoningContent: "summary"}}, messages)

	messages, err = buildSDKMessages(content, []anthropicMessage{
		{Role: "system", Content: content}, {Role: "user", Content: content},
		{Role: "user", Content: json.RawMessage(`[{"type":"thinking","thinking":"skip"},{"type":"tool_result","tool_use_id":"call","content":"ok"}]`)},
	}, nil)
	require.NoError(t, err)
	assert.Equal(t, []sdk.Message{
		{Role: "system", Content: "visible\n\nvisible"}, {Role: "user", Content: "visible"},
		{Role: "tool", ToolCallID: "call", Content: "ok"},
	}, messages)

	_, err = buildSDKMessages(nil, []anthropicMessage{{Role: "assistant", Content: json.RawMessage(`[{"type":"redacted_thinking","data":"opaque"}]`)}}, nil)
	require.ErrorContains(t, err, "is not supported")
}

func TestBuildSDKMessagesDoesNotInsertEmptyMessagesAroundToolResult(t *testing.T) {
	messages := []anthropicMessage{
		{Role: "user", Content: json.RawMessage(`"What is the weather?"`)},
		{Role: "assistant", Content: json.RawMessage(`[{"type":"tool_use","id":"toolu_001","name":"get_weather","input":{"location":"San Francisco"}}]`)},
		{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"toolu_001","content":"sunny"}]`)},
	}

	got, err := buildSDKMessages(nil, messages, nil)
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

func TestTranslateAnthropicToolsSkipsMCPToolset(t *testing.T) {
	// Preserve the order and validation of local tools mixed with a remote toolset.
	tools, err := translateAnthropicTools(json.RawMessage(`[{"name":"lookup"},{"type":"mcp_toolset","mcp_server_name":"docs"},{"name":"summarize"}]`))
	require.NoError(t, err)
	require.Len(t, tools, 2)
	assert.Equal(t, "lookup", tools[0].Function.Name)
	assert.Equal(t, "summarize", tools[1].Function.Name)

	_, err = translateAnthropicTools(json.RawMessage(`[{"type":"mcp_toolset","mcp_server_name":"docs"},{}]`))
	require.ErrorContains(t, err, "tools[1] missing name")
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
			got, err := buildSDKMessages(json.RawMessage(`"system text"`), input, nil)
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
			}, nil)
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

func TestBuildSDKMessagesPreservesToolResultDocument(t *testing.T) {
	// Keep the document in the tool reply, in order with surrounding text.
	input := []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"read_1","content":[{"type":"text","text":"before:"},{"type":"document","title":"Record","source":{"type":"text","media_type":"text/plain","data":"line 1\nline 2"}},{"type":"text","text":":after"}]}]`)}}
	got, err := buildSDKMessages(nil, input, nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "tool", got[0].Role)
	assert.Equal(t, "read_1", got[0].ToolCallID)
	assert.Equal(t, "before:Document: Record\n\nline 1\nline 2:after", got[0].Content)
}

func TestBuildSDKMessagesRejectsInvalidToolResultDocument(t *testing.T) {
	for _, source := range []string{
		`{"type":"content","content":"text"}`, `{"type":"url"}`, `{"type":"base64"}`, `{"type":"file"}`,
		`{"type":"text","media_type":"application/pdf","data":"abc"}`, `{"type":"text","media_type":"text/plain","data":null}`,
	} {
		t.Run(source, func(t *testing.T) {
			input := []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"read_1","content":[{"type":"document","source":` + source + `}]}]`)}}
			_, err := buildSDKMessages(nil, input, nil)
			require.ErrorContains(t, err, "messages[0].content[0].content[0].source")
		})
	}
}

func TestBuildSDKMessagesRejectsNestedDocument(t *testing.T) {
	// A document inside a content-block source is not a tool result.
	input := []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"document","source":{"type":"content","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"nested"}}]}}]`)}}
	_, err := buildSDKMessages(nil, input, nil)
	require.ErrorContains(t, err, `type "document" is not supported`)
}

func TestBuildSDKMessagesPreservesToolSearchResult(t *testing.T) {
	// Only retrieved data goes into the tool reply, in its original order.
	const fields = `"source":"kb://record","title":"Record","content":[{"type":"text","text":"first"},{"type":"text","text":"second"}]`
	for _, citations := range []string{"", `,"citations":{"enabled":false}`, `,"citations":{"enabled":true}`} {
		input := []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"read_1","content":[
			{"type":"text","text":"before"},{"type":"search_result",` + fields + citations + `},{"type":"text","text":"after"}]}]`)}}
		got, err := buildSDKMessages(nil, input, nil)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "tool", got[0].Role)
		assert.Equal(t, "read_1", got[0].ToolCallID)
		lines := strings.Split(got[0].Content, "\n")
		require.Len(t, lines, 3)
		assert.Equal(t, "before", lines[0])
		assert.JSONEq(t, "{"+fields+"}", lines[1])
		assert.Equal(t, "after", lines[2])
	}
}

func TestBuildSDKMessagesPreservesPartialSearchResults(t *testing.T) {
	// Preserve supplied JSON values, including nulls, and leave missing fields out.
	for _, fields := range []string{
		`"content":[{"type":"text","text":""},{"type":"text","text":"record"}]`,
		`"source":null,"title":123,"content":"record"`,
		`"source":"kb://record"`,
	} {
		input := []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"read_1","content":[{"type":"search_result",` + fields + `}]}]`)}}
		got, err := buildSDKMessages(nil, input, nil)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.JSONEq(t, "{"+fields+"}", got[0].Content)
	}
}

func TestBuildSDKMessagesRejectsSearchResultInOrdinaryMessage(t *testing.T) {
	input := []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"search_result","source":"kb://record","title":"Record","content":[{"type":"text","text":"ok"}]}]`)}}
	_, err := buildSDKMessages(nil, input, nil)
	require.ErrorContains(t, err, `type "search_result" is not supported`)
}

func TestBuildSDKMessagesPreservesToolReferences(t *testing.T) {
	// Preserve reference names, mixed content order, and tool-call associations across turns.
	for _, withImage := range []bool{false, true} {
		t.Run(fmt.Sprintf("image=%t", withImage), func(t *testing.T) {
			image := ""
			if withImage {
				image = `,{"type":"image","source":{"type":"base64","media_type":"image/png","data":"aGVsbG8="}}`
			}
			input := []anthropicMessage{
				{Role: "assistant", Content: json.RawMessage(`[{"type":"tool_use","id":"find-1","name":"find_tools","input":{"query":"weather"}}]`)},
				{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"find-1","content":[{"type":"text","text":"before"},{"type":"tool_reference","tool_name":"get_weather","cache_control":{"type":"ephemeral"}}` + image + `,{"type":"tool_reference","tool_name":"get_time"},{"type":"text","text":"after"}]}]`)},
				{Role: "assistant", Content: json.RawMessage(`[{"type":"tool_use","id":"weather-1","name":"get_weather","input":{"city":"Hangzhou"}}]`)},
				{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"weather-1","content":"sunny"}]`)},
			}
			tools := json.RawMessage(`[{"name":"get_weather","description":"Weather lookup","input_schema":{"type":"object"}},{"name":"get_time","description":"Time lookup","input_schema":{"type":"object"}}]`)
			original := append([]byte(nil), input[1].Content...)
			var converted sdk.ChatCompletionRequest
			require.NoError(t, convertMessagesRequest(&anthropicRequest{Messages: input, Tools: tools}, &converted))
			got := converted.Messages
			require.Len(t, got, 4)
			assert.Equal(t, "tool", got[1].Role)
			assert.Equal(t, "find-1", got[1].ToolCallID)
			weather := `{"name":"get_weather","description":"Weather lookup","parameters":{"type":"object"}}`
			clock := `{"name":"get_time","description":"Time lookup","parameters":{"type":"object"}}`
			if withImage {
				require.Len(t, got[1].ContentParts, 5)
				assert.Equal(t, sdk.ContentPart{Type: "text", Text: "before"}, got[1].ContentParts[0])
				assert.JSONEq(t, weather, got[1].ContentParts[1].Text)
				assert.Equal(t, sdk.ContentPart{Type: "image_url", ImageURL: &sdk.ImageURL{URL: "data:image/png;base64,aGVsbG8="}}, got[1].ContentParts[2])
				assert.JSONEq(t, clock, got[1].ContentParts[3].Text)
				assert.Equal(t, sdk.ContentPart{Type: "text", Text: "after"}, got[1].ContentParts[4])
			} else {
				assert.Equal(t, "before\n"+weather+"\n\n"+clock+"\nafter", got[1].Content)
			}
			assert.Equal(t, "get_weather", got[2].ToolCalls[0].Function.Name)
			assert.JSONEq(t, `{"city":"Hangzhou"}`, got[2].ToolCalls[0].Function.Arguments)
			assert.Equal(t, "weather-1", got[3].ToolCallID)
			assert.Equal(t, "sunny", got[3].Content)
			assert.Equal(t, original, []byte(input[1].Content))
		})
	}
}

// TestToolReferenceKeepsOtherTools checks that resolving a reference preserves the caller's tool list.
func TestToolReferenceKeepsOtherTools(t *testing.T) {
	var req anthropicRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"tools": [
			{"name":"find_tools","input_schema":{"type":"object"}},
			{"name":"lookup","input_schema":{"type":"object"}},
			{"name":"unreferenced","input_schema":{"type":"object"},"defer_loading":true}
		],
		"messages": [
			{"role":"assistant","content":[{"type":"tool_use","id":"find-1","name":"find_tools","input":{}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"find-1","content":[{"type":"tool_reference","tool_name":"lookup"}]}]}
		]
	}`), &req))
	var converted sdk.ChatCompletionRequest
	require.NoError(t, convertMessagesRequest(&req, &converted))
	require.Len(t, converted.Tools, 3)
	assert.Equal(t, "unreferenced", converted.Tools[2].Function.Name)
	require.Len(t, converted.Messages, 2)
	assert.JSONEq(t, `{"name":"lookup","parameters":{"type":"object"}}`, converted.Messages[1].Content)
}

// Messages, top_k and tools report validation errors in their original order.
func TestMessagesValidationOrder(t *testing.T) {
	for _, tc := range []struct{ name, content, tools, topK, want string }{
		{"MisplacedReference", `[{"type":"tool_reference","tool_name":"lookup"}]`, `[]`, "-1", "place it inside tool_result.content"},
		{"InvalidMessageAndTools", `[{"type":"other"}]`, `{}`, "-1", `type "other" is not supported`},
		{"InvalidTopKAndTools", `"test"`, `{}`, "-1", "top_k must be a non-negative integer"},
		{"ValidReferenceWithInvalidSiblingTool", `[{"type":"tool_result","tool_use_id":"search","content":[{"type":"tool_reference","tool_name":"lookup"}]}]`, `[{"name":"find_tools","input_schema":{}},{"name":"lookup","input_schema":{}},{"input_schema":{}}]`, "1", "tools[2] missing name"},
		{"MisplacedReferenceWithInvalidTools", `[{"type":"tool_reference","tool_name":"lookup"}]`, `{}`, "1", "place it inside tool_result.content"},
		{"InvalidTools", `"test"`, `{}`, "1", "tools must be an array"},
		{"ReferenceWithoutDefinitions", `[{"type":"tool_result","tool_use_id":"search","content":[{"type":"tool_reference","tool_name":"lookup"}]}]`, `null`, "1", `tool_name "lookup" has no matching definition in tools`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"model":"test","max_tokens":16,"top_k":%s,"tools":%s,"messages":[{"role":"user","content":%s}]}`, tc.topK, tc.tools, tc.content)
			rr := httptest.NewRecorder()
			(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))
			require.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Contains(t, decodeAnthropicError(t, rr).Error.Message, tc.want)
		})
	}
}

func TestMessagesRejectsInvalidToolReferences(t *testing.T) {
	// Reject malformed names and unsupported block locations before SDK invocation in both response modes.
	for _, stream := range []bool{false, true} {
		for _, tc := range []struct{ name, content, want string }{
			{"MissingName", `[{"type":"tool_result","tool_use_id":"find-1","content":[{"type":"tool_reference"}]}]`, "tool_name must be a non-empty string"},
			{"NullName", `[{"type":"tool_result","tool_use_id":"find-1","content":[{"type":"tool_reference","tool_name":null}]}]`, "tool_name must be a non-empty string"},
			{"WrongNameType", `[{"type":"tool_result","tool_use_id":"find-1","content":[{"type":"tool_reference","tool_name":123}]}]`, "tool_name must be a non-empty string"},
			{"BlankName", `[{"type":"tool_result","tool_use_id":"find-1","content":[{"type":"tool_reference","tool_name":" "}]}]`, "tool_name must be a non-empty string"},
			{"Unresolved", `[{"type":"tool_result","tool_use_id":"find-1","content":[{"type":"tool_reference","tool_name":"unknown"}]}]`, `tool_name "unknown" has no matching definition in tools`},
			{"TopLevel", `[{"type":"tool_reference","tool_name":"get_weather"}]`, `messages[0].content[0] type "tool_reference" is not supported here; place it inside tool_result.content`},
			{"Document", `[{"type":"document","source":{"type":"content","content":[{"type":"tool_reference","tool_name":"get_weather"}]}}]`, `type "tool_reference" is not supported`},
			{"OtherType", `[{"type":"tool_result","tool_use_id":"find-1","content":[{"type":"unknown"}]}]`, `type "unknown" is not supported`},
		} {
			t.Run(fmt.Sprintf("%s/stream=%t", tc.name, stream), func(t *testing.T) {
				body := fmt.Sprintf(`{"model":"test","max_tokens":16,"tools":[{"name":"get_weather","input_schema":{"type":"object"}}],"stream":%t,"messages":[{"role":"user","content":%s}]}`, stream, tc.content)
				rr := httptest.NewRecorder()
				(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))
				require.Equal(t, http.StatusBadRequest, rr.Code)
				assert.Contains(t, decodeAnthropicError(t, rr).Error.Message, tc.want)
			})
		}
	}
}

// TestBuildSDKMessagesKeepsTextOnlyContent preserves existing text and empty tool results.
func TestBuildSDKMessagesKeepsTextOnlyContent(t *testing.T) {
	for _, content := range []string{`"ab"`, `[{"type":"text","text":"a"},{"type":"text","text":"b"}]`, `[]`, `null`} {
		t.Run(content, func(t *testing.T) {
			got, err := buildSDKMessages(nil, []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"call-a","content":` + content + `}]`)}}, nil)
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
	got, err := buildSDKMessages(nil, []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"text","text":"a"},{"type":"document","source":{"type":"content","content":[{"type":"text","text":"b"},{"type":"text","text":"c"}]}}]`)}}, nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "abc", got[0].Content)
	assert.Nil(t, got[0].ContentParts)
}

// TestMessagesRequiresImageSourceFields reports the missing field in the original image block.
func TestMessagesRequiresImageSourceFields(t *testing.T) {
	for _, tc := range []struct {
		name, block, field string
	}{
		{"MissingSource", `{"type":"image"}`, "source"},
		{"NullSource", `{"type":"image","source":null}`, "source"},
		{"MissingData", `{"type":"image","source":{"type":"base64","media_type":"image/png"}}`, "source.data"},
		{"NullData", `{"type":"image","source":{"type":"base64","media_type":"image/png","data":null}}`, "source.data"},
		{"EmptyData", `{"type":"image","source":{"type":"base64","media_type":"image/png","data":""}}`, "source.data"},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", tc.name, stream), func(t *testing.T) {
				body := fmt.Sprintf(`{"model":"test","max_tokens":16,"stream":%t,"messages":[{"role":"user","content":[%s]}]}`, stream, tc.block)
				rr := httptest.NewRecorder()
				(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))
				assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				env := decodeAnthropicError(t, rr)
				assert.Equal(t, "InvalidParameter", env.Error.Type)
				assert.Equal(t, "messages[0].content[0]."+tc.field+" is required", env.Error.Message)
			})
		}
	}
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
	_, err := buildSDKMessages(json.RawMessage(`[`+image+`]`), nil, nil)
	require.ErrorContains(t, err, "only text blocks")
	_, err = buildSDKMessages(nil, []anthropicMessage{{Role: "system", Content: json.RawMessage(`[` + image + `]`)}}, nil)
	require.ErrorContains(t, err, "only text blocks")
	_, err = buildSDKMessages(nil, []anthropicMessage{{Role: "user", Content: json.RawMessage(`[{"type":"document","source":{"type":"content","content":[` + image + `]}}]`)}}, nil)
	require.ErrorContains(t, err, "supports only text blocks")
}

// TestBuildSDKMessagesDoesNotForwardUnnamedToolUsePair exercises the proposed
// outbound safety guard independently of streaming. Either rejecting invalid
// history or dropping the unnamed call AND its matching result is safe; silently
// forwarding function.name="" to the backend is not. A valid pair is retained
// if the implementation chooses to filter instead of reject the request.
func TestBuildSDKMessagesDoesNotForwardUnnamedToolUsePair(t *testing.T) {
	tests := []struct {
		label string
		name  string
	}{
		{label: "empty_name", name: ""},
		{label: "whitespace_only_name", name: " \t"},
		{label: "valid_name", name: "get_weather"},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			content, err := json.Marshal([]map[string]any{
				{"type": "tool_use", "id": "call_weather", "name": tt.name, "input": map[string]any{"city": "Hangzhou"}},
				{"type": "tool_use", "id": "call_time", "name": "get_time", "input": map[string]any{}},
			})
			require.NoError(t, err)
			messages, err := buildSDKMessages(nil, []anthropicMessage{
				{Role: "assistant", Content: content},
				{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"call_weather","content":"sunny"},{"type":"tool_result","tool_use_id":"call_time","content":"12:00"}]`)},
			}, nil)
			invalid := strings.TrimSpace(tt.name) == ""
			if invalid && err != nil {
				return // Rejecting invalid history prevents any backend request.
			}
			require.NoError(t, err)
			calls := make(map[string]string)
			results := make(map[string]bool)
			for _, message := range messages {
				for _, call := range message.ToolCalls {
					assert.NotEmpty(t, strings.TrimSpace(call.Function.Name), "unnamed tool_call must not reach the backend")
					calls[call.ID] = call.Function.Name
				}
				if message.Role == "tool" {
					results[message.ToolCallID] = true
				}
			}
			assert.Equal(t, "get_time", calls["call_time"])
			assert.True(t, results["call_time"], "valid tool_result must be preserved")
			if invalid {
				assert.NotContains(t, calls, "call_weather", "drop invalid tool_call if not rejecting the request")
				assert.NotContains(t, results, "call_weather", "drop its corresponding tool_result too")
			} else {
				assert.Equal(t, tt.name, calls["call_weather"])
				assert.True(t, results["call_weather"])
			}
		})
	}
}

func TestAnthropicMessagesRejectsInvalidToolNamesBeforeBackend(t *testing.T) {
	tests := []struct {
		label string
		name  json.RawMessage
	}{
		{label: "empty", name: json.RawMessage(`""`)},
		{label: "whitespace", name: json.RawMessage(`" \t"`)},
		{label: "null", name: json.RawMessage(`null`)},
		{label: "missing"},
		{label: "wrong_type", name: json.RawMessage(`42`)},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			block := map[string]any{"type": "tool_use", "id": "call_invalid", "input": map[string]any{}}
			if tt.name != nil {
				block["name"] = tt.name
			}
			content, err := json.Marshal([]map[string]any{block})
			require.NoError(t, err)
			request := anthropicRequest{
				Model: "served-model", MaxTokens: 16,
				Messages: []anthropicMessage{
					{Role: "assistant", Content: content},
					{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"call_invalid","content":"ok"}]`)},
				},
			}
			for _, stream := range []bool{false, true} {
				label := "non_streaming"
				if stream {
					label = "streaming"
				}
				t.Run(label, func(t *testing.T) {
					request.Stream = stream
					body, err := json.Marshal(request)
					require.NoError(t, err)
					rr := httptest.NewRecorder()
					// No manager: validation must fail before attempting a backend call.
					(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(string(body))))
					assert.Equal(t, http.StatusBadRequest, rr.Code)
					env := decodeAnthropicError(t, rr)
					assert.Equal(t, "InvalidParameter", env.Error.Type)
					assert.Contains(t, env.Error.Message, "tool_use")
					assert.Contains(t, env.Error.Message, "name")
					assert.NotEmpty(t, env.RequestID)
				})
			}
		})
	}
}

// toolStreamBlock is a client-side snapshot, assembled by Anthropic block index,
// not by backend tool index or tool ID. Only the start event supplies ID/name;
// input_json_delta events supply argument fragments, never missing metadata.
type toolStreamBlock struct {
	Type      string          `json:"type"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	Text      string          `json:"text,omitempty"`
	Thinking  string          `json:"thinking,omitempty"`
	Signature *string         `json:"signature,omitempty"`
}

func collectToolStreamBlocks(t *testing.T, body string) []toolStreamBlock {
	t.Helper()
	var blocks []toolStreamBlock
	positions := make(map[int]int)
	arguments := make(map[int]string)
	active := make(map[int]bool)
	startedTool := false
	nextStopIndex := 0
	signatureIndex := -1
	var eventTypes []string
	for _, frame := range strings.Split(strings.TrimSpace(body), "\n\n") {
		lines := strings.Split(frame, "\n")
		require.Len(t, lines, 2, "unexpected SSE frame: %s", frame)
		require.True(t, strings.HasPrefix(lines[0], "event: "))
		require.True(t, strings.HasPrefix(lines[1], "data: "))
		var event struct {
			Type         string          `json:"type"`
			Index        int             `json:"index"`
			ContentBlock toolStreamBlock `json:"content_block"`
			Delta        struct {
				Type        string  `json:"type"`
				PartialJSON string  `json:"partial_json"`
				Text        string  `json:"text"`
				Thinking    string  `json:"thinking"`
				Signature   *string `json:"signature"`
				StopReason  string  `json:"stop_reason"`
			} `json:"delta"`
		}
		require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(lines[1], "data: ")), &event))
		require.Equal(t, strings.TrimPrefix(lines[0], "event: "), event.Type)
		eventTypes = append(eventTypes, event.Type)
		if signatureIndex >= 0 {
			require.Equal(t, "content_block_stop", event.Type)
			require.Equal(t, signatureIndex, event.Index)
		}
		switch event.Type {
		case "content_block_start":
			if event.ContentBlock.Type == "thinking" {
				require.NotNil(t, event.ContentBlock.Signature)
				assert.Empty(t, *event.ContentBlock.Signature)
			} else {
				assert.Nil(t, event.ContentBlock.Signature)
			}
			if !startedTool {
				require.Empty(t, active, "close the preceding ordinary block before starting block %d", event.Index)
			}
			if event.ContentBlock.Type == "tool_use" {
				startedTool = true
			}
			require.Equal(t, len(blocks), event.Index, "started block indices must be contiguous")
			_, exists := positions[event.Index]
			require.False(t, exists, "block index %d was started twice", event.Index)
			positions[event.Index] = len(blocks)
			blocks = append(blocks, event.ContentBlock)
			active[event.Index] = true
		case "content_block_delta":
			require.True(t, active[event.Index], "delta targets a closed or unstarted block")
			position, exists := positions[event.Index]
			require.True(t, exists)
			switch event.Delta.Type {
			case "input_json_delta":
				require.Equal(t, "tool_use", blocks[position].Type)
				arguments[event.Index] += event.Delta.PartialJSON
			case "text_delta":
				require.Equal(t, "text", blocks[position].Type)
				blocks[position].Text += event.Delta.Text
			case "thinking_delta":
				require.Equal(t, "thinking", blocks[position].Type)
				blocks[position].Thinking += event.Delta.Thinking
			case "signature_delta":
				require.Equal(t, "thinking", blocks[position].Type)
				require.NotNil(t, event.Delta.Signature)
				assert.Empty(t, *event.Delta.Signature)
				signatureIndex = event.Index
			}
		case "content_block_stop":
			require.Equal(t, nextStopIndex, event.Index, "clients consuming completed blocks must receive them in message order")
			nextStopIndex++
			require.True(t, active[event.Index], "stop targets a closed or unstarted block")
			if blocks[positions[event.Index]].Type == "thinking" {
				require.Equal(t, event.Index, signatureIndex, "thinking must end with a signature_delta")
			}
			signatureIndex = -1
			if input, exists := arguments[event.Index]; exists {
				blocks[positions[event.Index]].Input = json.RawMessage(input)
			}
			delete(active, event.Index)
		case "message_delta":
			require.Empty(t, active, "message completion must follow every block stop")
			assert.Equal(t, "tool_use", event.Delta.StopReason)
		case "error":
			require.FailNowf(t, "unexpected streaming error", "%s", frame)
		}
	}
	require.NotEmpty(t, eventTypes)
	assert.Equal(t, "message_start", eventTypes[0])
	assert.Equal(t, "message_stop", eventTypes[len(eventTypes)-1])
	assert.Empty(t, active, "all content blocks must be stopped")
	return blocks
}

func assertToolStreamHistoryRoundTrip(t *testing.T, blocks []toolStreamBlock, want []sdk.ToolCall) sdk.Message {
	t.Helper()
	content, err := json.Marshal(blocks)
	require.NoError(t, err)
	results := make([]map[string]any, 0, len(want))
	for _, call := range want {
		results = append(results, map[string]any{
			"type": "tool_result", "tool_use_id": call.ID, "content": "ok",
		})
	}
	resultContent, err := json.Marshal(results)
	require.NoError(t, err)
	messages, err := buildSDKMessages(nil, []anthropicMessage{
		{Role: "assistant", Content: content},
		{Role: "user", Content: resultContent},
	}, nil)
	require.NoError(t, err)
	require.Len(t, messages, 1+len(want))
	assert.Equal(t, "assistant", messages[0].Role)
	require.Len(t, messages[0].ToolCalls, len(want))
	for i, call := range want {
		assert.Equal(t, call.ID, messages[0].ToolCalls[i].ID)
		assert.Equal(t, call.Function.Name, messages[0].ToolCalls[i].Function.Name)
		assert.JSONEq(t, call.Function.Arguments, messages[0].ToolCalls[i].Function.Arguments)
		assert.Equal(t, "tool", messages[i+1].Role)
		assert.Equal(t, call.ID, messages[i+1].ToolCallID)
	}
	// Verify the actual wire field too, rather than only the Go struct field.
	wire, err := json.Marshal(messages[0])
	require.NoError(t, err)
	var history struct {
		ToolCalls []struct {
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		} `json:"tool_calls"`
	}
	require.NoError(t, json.Unmarshal(wire, &history))
	require.Len(t, history.ToolCalls, len(want))
	for i, call := range want {
		assert.Equal(t, call.Function.Name, history.ToolCalls[i].Function.Name)
	}
	return messages[0]
}

// TestAnthropicStreamToolCallAssembly replays backend chunks into the real SSE
// writer and assembles them as a client would. Expectations describe the fixed
// behavior: one complete, named tool_use per backend tool index,
// even when text interrupts its arguments. No live model/session is needed.
func TestAnthropicStreamToolCallAssembly(t *testing.T) {
	weather := sdk.ToolCall{ID: "call_weather", Type: "function", Function: sdk.FunctionCall{
		Name: "get_weather", Arguments: `{"city":"Hangzhou"}`,
	}}
	timeCall := sdk.ToolCall{ID: "call_time", Type: "function", Function: sdk.FunctionCall{
		Name: "get_time", Arguments: `{"zone":"Asia/Shanghai"}`,
	}}
	weatherStart := sdk.ToolCallDelta{Index: 0, ID: weather.ID, Name: weather.Function.Name, Arguments: `{"city":"Hangzhou"`}
	weatherEnd := sdk.ToolCallDelta{Index: 0, Arguments: `}`}
	timeStart := sdk.ToolCallDelta{Index: 1, ID: timeCall.ID, Name: timeCall.Function.Name, Arguments: `{"zone":"Asia/Shanghai"`}
	timeEnd := sdk.ToolCallDelta{Index: 1, Arguments: `}`}
	toolChunk := func(deltas ...sdk.ToolCallDelta) sdk.ChatCompletionChunk {
		return sdk.ChatCompletionChunk{ToolCalls: deltas}
	}
	tests := []struct {
		name   string
		chunks []sdk.ChatCompletionChunk
		want   []sdk.ToolCall
		text   string
	}{
		{
			name:   "continuous_arguments",
			chunks: []sdk.ChatCompletionChunk{toolChunk(weatherStart), toolChunk(weatherEnd)},
			want:   []sdk.ToolCall{weather},
		},
		{
			name:   "newline_between_argument_fragments",
			chunks: []sdk.ChatCompletionChunk{toolChunk(weatherStart), {Content: "\n"}, toolChunk(weatherEnd)},
			want:   []sdk.ToolCall{weather}, text: "\n",
		},
		{
			name:   "newline_and_remaining_arguments_in_same_chunk",
			chunks: []sdk.ChatCompletionChunk{toolChunk(weatherStart), {Content: "\n", ToolCalls: []sdk.ToolCallDelta{weatherEnd}}},
			want:   []sdk.ToolCall{weather}, text: "\n",
		},
		{
			name:   "tool_boundary_in_same_chunk",
			chunks: []sdk.ChatCompletionChunk{toolChunk(weatherStart), toolChunk(weatherEnd, timeStart), toolChunk(timeEnd)},
			want:   []sdk.ToolCall{weather, timeCall},
		},
		{
			name:   "sequential_tools_in_one_chunk",
			chunks: []sdk.ChatCompletionChunk{toolChunk(weatherStart, weatherEnd, timeStart, timeEnd)},
			want:   []sdk.ToolCall{weather, timeCall},
		},
		{
			name:   "sequential_tools",
			chunks: []sdk.ChatCompletionChunk{toolChunk(weatherStart), toolChunk(weatherEnd), toolChunk(timeStart), toolChunk(timeEnd)},
			want:   []sdk.ToolCall{weather, timeCall},
		},
		{
			name:   "interleaved_tools_across_chunks",
			chunks: []sdk.ChatCompletionChunk{toolChunk(weatherStart), toolChunk(timeStart), toolChunk(weatherEnd), toolChunk(timeEnd)},
			want:   []sdk.ToolCall{weather, timeCall},
		},
		{
			name:   "interleaved_tools_in_one_chunk",
			chunks: []sdk.ChatCompletionChunk{toolChunk(weatherStart, timeStart, weatherEnd, timeEnd)},
			want:   []sdk.ToolCall{weather, timeCall},
		},
		{
			name: "metadata_return_does_not_reopen_tool",
			chunks: []sdk.ChatCompletionChunk{
				toolChunk(weatherStart), toolChunk(timeStart),
				toolChunk(sdk.ToolCallDelta{Index: 0, ID: "ignored_id", Name: "ignored_name"}),
				toolChunk(weatherEnd, timeEnd),
			},
			want: []sdk.ToolCall{weather, timeCall},
		},
		{
			name: "delayed_name_does_not_block_another_tool",
			chunks: []sdk.ChatCompletionChunk{
				toolChunk(sdk.ToolCallDelta{Index: 7, Arguments: weatherStart.Arguments}),
				{Content: "checking\n"},
				toolChunk(timeStart, timeEnd),
				toolChunk(sdk.ToolCallDelta{Index: 7, ID: weather.ID, Name: weather.Function.Name, Arguments: weatherEnd.Arguments}),
			},
			// Allocate output indices when metadata permits starting each block.
			want: []sdk.ToolCall{timeCall, weather}, text: "checking\n",
		},
		{
			name: "delayed_metadata_with_interleaved_output",
			chunks: []sdk.ChatCompletionChunk{
				toolChunk(sdk.ToolCallDelta{Index: 0, Arguments: weatherStart.Arguments}),
				{Content: "checking\n"},
				toolChunk(sdk.ToolCallDelta{Index: 0, ID: weather.ID, Name: weather.Function.Name, Arguments: weatherEnd.Arguments}),
				toolChunk(timeStart, timeEnd),
			},
			want: []sdk.ToolCall{weather, timeCall}, text: "checking\n",
		},
		{
			name: "sparse_tool_indices",
			chunks: []sdk.ChatCompletionChunk{
				toolChunk(sdk.ToolCallDelta{Index: 7, ID: weather.ID, Name: weather.Function.Name, Arguments: weatherStart.Arguments}),
				toolChunk(sdk.ToolCallDelta{Index: 7, Arguments: weatherEnd.Arguments}),
				toolChunk(sdk.ToolCallDelta{Index: 3, ID: timeCall.ID, Name: timeCall.Function.Name, Arguments: timeStart.Arguments}),
				toolChunk(sdk.ToolCallDelta{Index: 3, Arguments: timeEnd.Arguments}),
			},
			want: []sdk.ToolCall{weather, timeCall},
		},
		{
			name:   "name_only_parameterless_tool",
			chunks: []sdk.ChatCompletionChunk{toolChunk(sdk.ToolCallDelta{Index: 0, ID: "call_ping", Name: "ping"})},
			want:   []sdk.ToolCall{{ID: "call_ping", Type: "function", Function: sdk.FunctionCall{Name: "ping", Arguments: `{}`}}},
		},
		{
			name: "complete_json_is_not_a_tool_finish_marker",
			chunks: []sdk.ChatCompletionChunk{
				toolChunk(sdk.ToolCallDelta{Index: 0, ID: weather.ID, Name: weather.Function.Name, Arguments: weather.Function.Arguments}),
				{Content: "\n", ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: " "}}},
			},
			want: []sdk.ToolCall{{ID: weather.ID, Type: "function", Function: sdk.FunctionCall{Name: weather.Function.Name, Arguments: weather.Function.Arguments + " "}}},
			text: "\n",
		},
		{
			name: "empty_tool_fragments_are_ignored",
			chunks: []sdk.ChatCompletionChunk{
				toolChunk(weatherStart), toolChunk(sdk.ToolCallDelta{Index: 11}), toolChunk(weatherEnd),
			},
			want: []sdk.ToolCall{weather},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Run("stream=false", func(t *testing.T) {
				rr := httptest.NewRecorder()
				(&handler{}).writeResponse(rr, &sdk.ChatCompletion{
					Content: tt.text, ToolCalls: tt.want, FinishReason: "tool_calls",
				}, "msg_sync", "request-sync", "served-model", false)
				var response struct {
					Content []toolStreamBlock `json:"content"`
				}
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
				assertToolStreamHistoryRoundTrip(t, response.Content, tt.want)
			})
			t.Run("stream=true", func(t *testing.T) {
				chunks := make(chan sdk.ChatCompletionChunk, len(tt.chunks))
				for _, chunk := range tt.chunks {
					chunks <- chunk
				}
				close(chunks)
				rr := httptest.NewRecorder()
				(&handler{}).writeStream(rr, &sdk.ChatCompletion{
					Chunks: chunks, FinishReason: "tool_calls",
				}, "msg_stream", "request-stream", "served-model", false)
				blocks := collectToolStreamBlocks(t, rr.Body.String())
				byID := make(map[string]sdk.ToolCall, len(tt.want))
				for _, call := range tt.want {
					byID[call.ID] = call
				}
				seen := make(map[string]bool)
				toolCount := 0
				var text strings.Builder
				for index, block := range blocks {
					if block.Type == "text" {
						text.WriteString(block.Text)
						continue
					}
					if block.Type != "tool_use" {
						continue
					}
					toolCount++
					t.Logf("block[%d]: id=%q name=%q input=%s", index, block.ID, block.Name, block.Input)
					assert.False(t, seen[block.ID], "duplicate tool_use ID %q", block.ID)
					seen[block.ID] = true
					assert.NotEmpty(t, block.Name, "tool_use %q lost its function name", block.ID)
					call, exists := byID[block.ID]
					assert.True(t, exists, "unexpected tool_use ID %q", block.ID)
					assert.Equal(t, call.Function.Name, block.Name)
					assert.True(t, json.Valid(block.Input), "tool_use %q has split/incomplete JSON: %s", block.ID, block.Input)
					assert.Equal(t, call.Function.Arguments, string(block.Input), "all argument fragments must belong to one block")
				}
				assert.Equal(t, len(tt.want), toolCount, "one tool_use block per backend tool index")
				assert.Equal(t, tt.text, text.String(), "text must not be silently dropped")
				if !t.Failed() {
					assertToolStreamHistoryRoundTrip(t, blocks, tt.want)
				}
			})
		})
	}
}

func TestAnthropicStreamPreservesFirstAppearanceOrder(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 6)
	for _, chunk := range []sdk.ChatCompletionChunk{
		{ReasoningContent: "plan", Content: "before"},
		{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_a", Name: "first", Arguments: `{"a":`}}},
		{Content: "between", ReasoningContent: "reconsider"},
		{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: `1}`}}},
		{ToolCalls: []sdk.ToolCallDelta{{Index: 1, ID: "call_b", Name: "second", Arguments: `{}`}}},
		{Content: "after", Reasoning: "fallback"},
	} {
		chunks <- chunk
	}
	close(chunks)
	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{Chunks: chunks, FinishReason: "tool_calls"}, "msg_order", "request-order", "served-model", false)
	blocks := collectToolStreamBlocks(t, rr.Body.String())
	var kinds []string
	for _, block := range blocks {
		kinds = append(kinds, block.Type)
	}
	require.Equal(t, []string{"thinking", "text", "tool_use", "thinking", "text", "tool_use", "thinking", "text"}, kinds)
	assert.Equal(t, `{"a":1}`, string(blocks[2].Input))
	assert.Equal(t, "between", blocks[4].Text)
	assert.Equal(t, "after", blocks[7].Text)
	history := assertToolStreamHistoryRoundTrip(t, blocks, []sdk.ToolCall{
		{ID: "call_a", Type: "function", Function: sdk.FunctionCall{Name: "first", Arguments: `{"a":1}`}},
		{ID: "call_b", Type: "function", Function: sdk.FunctionCall{Name: "second", Arguments: `{}`}},
	})
	assert.Equal(t, "planreconsiderfallback", history.ReasoningContent)
	assert.Equal(t, "beforebetweenafter", history.Content)
}

// Flush snapshots cross the goroutine boundary via a channel. The test never
// reads the recorder concurrently with writeStream, so race detection can also
// verify streaming progress before the upstream channel is closed.
type toolStreamProgressRecorder struct {
	*httptest.ResponseRecorder
	progress chan string
}

// Fail a selected event to verify write failures reach the handler's upstream
// cancellation path rather than consuming an indefinitely running backend.
type toolStreamFailWriter struct {
	*httptest.ResponseRecorder
	failOn string
	err    error
}

func (w *toolStreamFailWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.failOn) {
		return 0, w.err
	}
	return w.ResponseRecorder.Write(p)
}

func TestAnthropicStreamReturnsWriteFailures(t *testing.T) {
	for _, event := range []string{"message_start", "content_block_start", "content_block_delta", "content_block_stop", "message_delta", "message_stop"} {
		t.Run(event, func(t *testing.T) {
			chunks := make(chan sdk.ChatCompletionChunk, 1)
			chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Name: "lookup", Arguments: `{}`}}}
			close(chunks)
			writeErr := errors.New("downstream disconnected")
			w := &toolStreamFailWriter{ResponseRecorder: httptest.NewRecorder(), failOn: "event: " + event + "\n", err: writeErr}
			err := (&handler{}).writeStream(w, &sdk.ChatCompletion{Chunks: chunks, FinishReason: "tool_calls"}, "msg_write", "req_write", "fixture", false)
			assert.ErrorIs(t, err, writeErr)
			assert.NotContains(t, w.Body.String(), "event: message_stop")
			assert.NotContains(t, w.Body.String(), "event: error", "cannot send an SSE error on a failed transport")
		})
	}
}

func (r *toolStreamProgressRecorder) Flush() {
	r.ResponseRecorder.Flush()
	r.progress <- r.Body.String()
}

func TestAnthropicStreamToolArgumentsRemainLive(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	rr := &toolStreamProgressRecorder{ResponseRecorder: httptest.NewRecorder(), progress: make(chan string, 32)}
	done := make(chan struct{})
	closed := false
	go func() {
		defer close(done)
		(&handler{}).writeStream(rr, &sdk.ChatCompletion{Chunks: chunks, FinishReason: "tool_calls"}, "msg_live", "request-live", "served-model", false)
	}()
	t.Cleanup(func() {
		if !closed {
			close(chunks)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			assert.Fail(t, "stream writer did not terminate")
		}
	})
	waitFor := func(fragment string) string {
		t.Helper()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			select {
			case body := <-rr.progress:
				if strings.Contains(body, fragment) {
					return body
				}
			case <-timer.C:
				require.FailNowf(t, "fragment was not streamed before EOF", "%q", fragment)
				return ""
			}
		}
	}
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_live", Name: "lookup", Arguments: `{"q":`}}}
	waitFor(`"partial_json":"{\"q\":"`)
	chunks <- sdk.ChatCompletionChunk{Content: "\n", ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: `"test"}`}}}
	body := waitFor(`"partial_json":"\"test\"}"`)
	assert.Equal(t, 2, strings.Count(body, "event: content_block_start"))
	assert.NotContains(t, body, "event: content_block_stop", "tool must stay open across the newline")
	assert.Contains(t, body, `"text_delta"`, "text must stream while the tool remains open")
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 1, ID: "call_next", Name: "next", Arguments: `{"b":`}}}
	body = waitFor(`"name":"next"`)
	assert.NotContains(t, body, "event: content_block_stop", "starting B must not close A or the text block")
	assert.Contains(t, body, `"text_delta"`)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 1, Arguments: `2}`}}}
	body = waitFor(`"partial_json":"2}"`)
	assert.NotContains(t, body, "event: message_stop", "B must stream before upstream completion")
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: " "}}}
	body = waitFor(`"partial_json":" "`)
	assert.Equal(t, 3, strings.Count(body, "event: content_block_start"), "returning to A must reuse its block")
	assert.NotContains(t, body, "event: content_block_stop", "all blocks remain open until successful upstream completion")
	close(chunks)
	closed = true
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "stream writer did not terminate")
	}
	blocks := collectToolStreamBlocks(t, rr.Body.String())
	require.Len(t, blocks, 3)
	assert.Equal(t, `{"q":"test"} `, string(blocks[0].Input))
	assert.Equal(t, "\n", blocks[1].Text)
	assert.Equal(t, `{"b":2}`, string(blocks[2].Input))
}

func TestAnthropicStreamGeneratedToolIDsRemainStable(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 3)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Name: "first", Arguments: `{"a":`}}}
	chunks <- sdk.ChatCompletionChunk{Content: "\n", ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "late_backend_id", Arguments: `1}`}}}
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 1, Name: "second", Arguments: `{}`}}}
	close(chunks)
	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{Chunks: chunks, FinishReason: "tool_calls"}, "msg_ids", "request-ids", "served-model", false)
	blocks := collectToolStreamBlocks(t, rr.Body.String())
	require.Len(t, blocks, 3)
	assert.True(t, strings.HasPrefix(blocks[0].ID, "toolu_"))
	assert.True(t, strings.HasPrefix(blocks[2].ID, "toolu_"))
	assert.NotEqual(t, blocks[0].ID, blocks[2].ID)
	assert.NotContains(t, rr.Body.String(), "late_backend_id", "already-emitted IDs cannot change")
	assert.Equal(t, "first", blocks[0].Name)
	assert.Equal(t, `{"a":1}`, string(blocks[0].Input))
}

func TestAnthropicStreamPreservesDeltaBoundaries(t *testing.T) {
	const fragments = 32
	fragment := strings.Repeat("x", 2048)
	chunks := make(chan sdk.ChatCompletionChunk, fragments+3)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_first", Name: "first", Arguments: `{}`}}}
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 1, ID: "call_large", Name: "large", Arguments: `{"text":"`}}}
	for i := 0; i < fragments; i++ {
		chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 1, Arguments: fragment}}}
	}
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 1, Arguments: `"}`}}}
	close(chunks)
	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{Chunks: chunks, FinishReason: "tool_calls"}, "msg_large", "request-large", "served-model", false)
	blocks := collectToolStreamBlocks(t, rr.Body.String())
	require.Len(t, blocks, 2)
	assert.Equal(t, `{"text":"`+strings.Repeat(fragment, fragments)+`"}`, string(blocks[1].Input))
	for _, frame := range strings.Split(strings.TrimSpace(rr.Body.String()), "\n\n") {
		assert.Less(t, len(frame), 4096, "small fragments must not become a giant SSE event")
	}
	assert.Equal(t, fragments+3, strings.Count(rr.Body.String(), `"input_json_delta"`))
}

func TestAnthropicStreamRejectsUnnamedTools(t *testing.T) {
	tests := []struct {
		label  string
		name   string
		queued bool
	}{
		{label: "missing_head_name"},
		{label: "whitespace_head_name", name: " \t"},
		{label: "missing_queued_name", queued: true},
		{label: "whitespace_queued_name", name: " \t", queued: true},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			chunks := make(chan sdk.ChatCompletionChunk, 3)
			wantStarted := 0
			if tt.queued {
				chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_valid", Name: "lookup", Arguments: `{}`}}}
				wantStarted = 1
			}
			chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 1, ID: "call_invalid", Name: tt.name, Arguments: `{}`}}}
			// An unnamed tool must not block independent text output.
			chunks <- sdk.ChatCompletionChunk{Content: "buffered"}
			close(chunks)
			rr := httptest.NewRecorder()
			completion := &sdk.ChatCompletion{Chunks: chunks, FinishReason: "tool_calls"}
			err := (&handler{}).writeStream(rr, completion, "msg_invalid", "request-invalid", "served-model", false)
			assert.EqualError(t, err, "tool call at index 1 is missing a non-empty name")
			assert.NoError(t, completion.Error, "conversion errors must not overwrite the SDK's upstream result")
			body := rr.Body.String()
			assert.Contains(t, body, "event: error")
			assert.Contains(t, body, "tool call at index 1 is missing a non-empty name")
			assert.Contains(t, body, `"request_id":"request-invalid"`)
			assert.NotContains(t, body, "call_invalid")
			assert.Contains(t, body, "buffered", "independent text must not wait for tool metadata")
			assert.NotContains(t, body, "event: message_delta")
			assert.NotContains(t, body, "event: message_stop")
			assert.Equal(t, wantStarted+1, strings.Count(body, "event: content_block_start"))
			assert.NotContains(t, body, "event: content_block_stop", "an invalid stream must not finalize tools")
		})
	}
}

func TestAnthropicStreamBackendErrorLeavesBlocksUnfinished(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 2)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_valid", Name: "lookup", Arguments: `{"q":`}}}
	chunks <- sdk.ChatCompletionChunk{Content: "streamed", ToolCalls: []sdk.ToolCallDelta{
		{Index: 1, ID: "call_invalid", Arguments: `{`},
		{Index: 2, ID: "call_second", Name: "second", Arguments: `{}`},
	}}
	close(chunks)
	rr := httptest.NewRecorder()
	upstreamErr := errors.New("upstream disconnected")
	err := (&handler{}).writeStream(rr, &sdk.ChatCompletion{
		Chunks: chunks, Error: upstreamErr, RequestID: "backend-request",
	}, "msg_error", "local-request", "served-model", false)
	assert.ErrorIs(t, err, upstreamErr, "the final request log must retain upstream errors too")
	body := rr.Body.String()
	assert.Contains(t, body, "upstream disconnected")
	assert.Contains(t, body, `"request_id":"backend-request"`)
	assert.NotContains(t, body, "missing a non-empty name", "backend error takes precedence over incomplete metadata")
	assert.Contains(t, body, "streamed", "text already streamed before the backend failed")
	assert.Contains(t, body, "call_second", "an unnamed tool must not block another tool")
	assert.NotContains(t, body, "call_invalid")
	assert.NotContains(t, body, "event: message_stop")
	assert.NotContains(t, body, "event: content_block_stop", "partial tools must not become executable")
}

func TestAnthropicStreamToolChoiceNoneIgnoresUnnamedTools(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{Content: "ok", ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: `{}`}}}
	close(chunks)
	rr := httptest.NewRecorder()
	err := (&handler{}).writeStream(rr, &sdk.ChatCompletion{Chunks: chunks, FinishReason: "stop"}, "msg_none", "request-none", "served-model", true)
	assert.NoError(t, err)
	body := rr.Body.String()
	assert.Contains(t, body, `"text":"ok"`)
	assert.Contains(t, body, `"stop_reason":"end_turn"`)
	assert.Contains(t, body, "event: message_stop")
	assert.NotContains(t, body, `"tool_use"`)
	assert.NotContains(t, body, "event: error")
}

// TestAnthropicStreamShortToolBeforeLongTool measures actual HTTP body inactivity,
// not a response-header timeout or a whole-request deadline. These fixture timings
// are deliberately short; they are not recommended production timeout settings.
func TestAnthropicStreamShortToolBeforeLongTool(t *testing.T) {
	const fragments = 30
	const interval = 25 * time.Millisecond
	for _, tc := range []struct {
		name        string
		shortFirst  bool
		idle        time.Duration
		wantTimeout bool
		stall       bool
	}{
		{"LongToolOnly", false, 250 * time.Millisecond, false, false},
		{"ShortThenLongKeepsAlive", true, 250 * time.Millisecond, false, false},
		{"ShortThenLongCompletes", true, 2 * time.Second, false, false},
		{"ShortThenLongUpstreamStalls", true, 250 * time.Millisecond, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var produced atomic.Int64
			finished := make(chan error, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				chunks := make(chan sdk.ChatCompletionChunk)
				completion := &sdk.ChatCompletion{Chunks: chunks, FinishReason: "tool_calls"}
				go func() {
					defer close(chunks)
					send := func(d sdk.ToolCallDelta) bool {
						select {
						case chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{d}}:
							return true
						case <-r.Context().Done():
							completion.Error = r.Context().Err()
							return false
						}
					}
					if tc.shortFirst && !send(sdk.ToolCallDelta{Index: 0, ID: "call_a", Name: "short", Arguments: `{}`}) {
						return
					}
					if !send(sdk.ToolCallDelta{Index: 1, ID: "call_b", Name: "long", Arguments: `{"text":"`}) {
						return
					}
					ticker := time.NewTicker(interval)
					defer ticker.Stop()
					for i := 0; i < fragments; i++ {
						if tc.stall && i == 9 {
							<-r.Context().Done()
							completion.Error = r.Context().Err()
							return
						}
						select {
						case <-ticker.C:
						case <-r.Context().Done():
							completion.Error = r.Context().Err()
							return
						}
						if !send(sdk.ToolCallDelta{Index: 1, Arguments: strings.Repeat("x", 4096)}) {
							return
						}
						produced.Add(1)
					}
					send(sdk.ToolCallDelta{Index: 1, Arguments: `"}`})
				}()
				finished <- (&handler{}).writeStream(w, completion, "msg_buffer", "req_buffer", "fixture", false)
			}))
			t.Cleanup(server.Close)
			conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 5*time.Second)
			require.NoError(t, err)
			t.Cleanup(func() { conn.Close() })
			req, err := http.NewRequest(http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			require.NoError(t, req.Write(conn))
			response, err := http.ReadResponse(bufio.NewReader(conn), req)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, response.StatusCode)
			start, last := time.Now(), time.Now()
			var maxGap, firstB time.Duration
			var body strings.Builder
			scanner := bufio.NewScanner(response.Body)
			for {
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(tc.idle)))
				if !scanner.Scan() {
					break
				}
				line := scanner.Text()
				body.WriteString(line + "\n")
				if strings.Contains(line, `"name":"long"`) {
					firstB = time.Since(start)
				}
				if line == "" {
					now := time.Now()
					if gap := now.Sub(last); gap > maxGap {
						maxGap = gap
					}
					last = now
				}
			}
			duration := time.Since(start)
			atEnd := produced.Load()
			if tc.wantTimeout {
				var timeout net.Error
				require.ErrorAs(t, scanner.Err(), &timeout)
				assert.True(t, timeout.Timeout())
				assert.Equal(t, int64(9), atEnd, "upstream stalls after nine fragments")
				assert.Less(t, atEnd, int64(fragments))
				assert.Positive(t, firstB, "B must already be visible before the upstream stalls")
				assert.NotContains(t, body.String(), "event: message_stop")
			} else {
				require.NoError(t, scanner.Err())
				blocks := collectToolStreamBlocks(t, body.String())
				wantBlocks := 1
				if tc.shortFirst {
					wantBlocks = 2
				}
				require.Len(t, blocks, wantBlocks)
				assert.Equal(t, `{"text":"`+strings.Repeat("x", fragments*4096)+`"}`, string(blocks[len(blocks)-1].Input))
				assert.Positive(t, firstB)
				assert.Less(t, firstB, fragments*interval/2, "B must start before its arguments finish")
			}
			conn.Close()
			select {
			case streamErr := <-finished:
				if tc.wantTimeout {
					assert.ErrorIs(t, streamErr, context.Canceled)
				} else {
					assert.NoError(t, streamErr)
				}
			case <-time.After(5 * time.Second):
				require.FailNow(t, "stream did not stop after downstream closure")
			}
			t.Logf("short_first=%t idle_ms=%d duration_ms=%.2f max_completed_event_gap_ms=%.2f first_b_ms=%.2f produced=%d/%d timeout=%t", tc.shortFirst, tc.idle.Milliseconds(), float64(duration)/float64(time.Millisecond), float64(maxGap)/float64(time.Millisecond), float64(firstB)/float64(time.Millisecond), atEnd, fragments, tc.wantTimeout)
		})
	}
}

// A discard writer avoids attributing a recorder's complete response buffer to
// the converter. The byte counter also verifies that the output really streams.
type toolBufferDiscardWriter struct {
	header http.Header
	bytes  atomic.Int64
}

func (w *toolBufferDiscardWriter) Header() http.Header { return w.header }
func (w *toolBufferDiscardWriter) WriteHeader(int)     {}
func (w *toolBufferDiscardWriter) Flush()              {}
func (w *toolBufferDiscardWriter) Write(p []byte) (int, error) {
	w.bytes.Add(int64(len(p)))
	return len(p), nil
}

// TestAnthropicStreamBufferMemory is opt-in because forced process-wide GC is a
// measurement tool, not a stable CI assertion. Run without -race, alone in the
// process. HeapAlloc deltas are live Go heap, not RSS or peak process memory.
func TestAnthropicStreamBufferMemory(t *testing.T) {
	if os.Getenv("CMAAS_STREAM_BUFFER_PROBE") != "1" {
		t.Skip("set CMAAS_STREAM_BUFFER_PROBE=1 to measure live buffering")
	}
	for _, mib := range []int{1, 8, 32} {
		for repeat := 0; repeat < 3; repeat++ {
			// Alternate execution order to reduce systematic warmup bias.
			for _, shortFirst := range []bool{repeat%2 == 0, repeat%2 != 0} {
				t.Run(fmt.Sprintf("MiB%dRepeat%dShortFirst%t", mib, repeat, shortFirst), func(t *testing.T) {
					writer := &toolBufferDiscardWriter{header: make(http.Header)}
					chunks := make(chan sdk.ChatCompletionChunk)
					done := make(chan error, 1)
					go func() {
						done <- (&handler{}).writeStream(writer, &sdk.ChatCompletion{Chunks: chunks, FinishReason: "tool_calls"}, "msg_memory", "req_memory", "fixture", false)
					}()
					send := func(d sdk.ToolCallDelta) { chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{d}} }
					if shortFirst {
						send(sdk.ToolCallDelta{Index: 0, ID: "call_a", Name: "short", Arguments: `{}`})
					}
					send(sdk.ToolCallDelta{Index: 1, ID: "call_b", Name: "long", Arguments: `{"text":"`})
					// An empty chunk is a barrier: receiving it means the previous
					// chunk has finished enqueue/drain. It adds no retained payload.
					chunks <- sdk.ChatCompletionChunk{}
					runtime.GC()
					var before, held, after runtime.MemStats
					runtime.ReadMemStats(&before)
					for i := 0; i < mib*1024*1024/4096; i++ {
						// Each fragment owns a different allocation, like decrypted
						// input. Reusing one string would conceal retained memory.
						send(sdk.ToolCallDelta{Index: 1, Arguments: strings.Repeat("x", 4096)})
					}
					chunks <- sdk.ChatCompletionChunk{}
					runtime.GC()
					runtime.ReadMemStats(&held)
					emittedBeforeFinish := writer.bytes.Load()
					assert.Greater(t, emittedBeforeFinish, int64(mib*1024*1024), "B must stream even behind a short tool A")
					send(sdk.ToolCallDelta{Index: 1, Arguments: `"}`})
					close(chunks)
					require.NoError(t, <-done)
					assert.Greater(t, writer.bytes.Load(), int64(mib*1024*1024))
					runtime.GC()
					runtime.ReadMemStats(&after)
					t.Logf("payload_mib=%d short_first=%t held_heap_delta=%d after_heap_delta=%d total_alloc_delta=%d emitted_before_finish=%d", mib, shortFirst, int64(held.HeapAlloc)-int64(before.HeapAlloc), int64(after.HeapAlloc)-int64(before.HeapAlloc), after.TotalAlloc-before.TotalAlloc, emittedBeforeFinish)
				})
			}
		}
	}
}

// TestMessagesStreamGatewayID verifies that the first event identifies the attempt
// that produced output, including failures and empty streams before any delta.
func TestMessagesStreamGatewayID(t *testing.T) {
	for _, tc := range []struct {
		name      string
		chunk     bool
		requestID string
		err       error
		want      string
	}{
		{"retry before first chunk", true, "retry", nil, "retry"},
		{"empty success", false, "retry", nil, "retry"},
		{"reopen failed", false, "initial", &sdk.APIError{RequestID: "failed-retry", Message: "reopen failed"}, "failed-retry"},
		{"no upstream ID", false, "", nil, "local"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chunks := make(chan sdk.ChatCompletionChunk)
			completion := &sdk.ChatCompletion{InitialRequestID: "initial", Chunks: chunks, FinishReason: "stop"}
			go func() {
				defer close(chunks)
				completion.RequestID = tc.requestID
				completion.Error = tc.err
				if tc.chunk {
					chunks <- sdk.ChatCompletionChunk{Content: "first"}
				}
			}()
			rr := httptest.NewRecorder()
			err := (&handler{}).writeStream(rr, completion, "msg_local", "local", "model", false)
			require.ErrorIs(t, err, tc.err)
			frames := strings.Split(rr.Body.String(), "\n\n")
			require.Contains(t, frames[0], `"id":"msg_`+tc.want+`"`)
			if tc.requestID == "" {
				assert.NotContains(t, rr.Result().Header, "x-request-id")
			} else {
				assert.Equal(t, []string{tc.want}, rr.Result().Header["x-request-id"])
			}
			if tc.chunk {
				assert.Contains(t, rr.Body.String(), `"first"`)
			}
		})
	}
}
