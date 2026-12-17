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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/internal/proxy/openai/responseapi"
	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

type fakeBackend struct {
	t                *testing.T
	serverSigningKey *ecdsa.PrivateKey
	serverPubKeyPEM  string
	sessionKeys      map[string][]byte
	replyContent     string
	finishReason     string
	usageRaw         json.RawMessage
	lastParameters   map[string]interface{}
	lastInput        map[string]interface{}
	inspectRequest   func(action string, headers http.Header, body []byte)

	// Optional reasoning and tool calls are encrypted like replyContent.
	replyReasoning string
	replyToolCalls []sdk.ToolCall

	// failInferenceTimes makes the first N inference calls return a 502 error.
	failInferenceTimes int32
	inferenceCalls     int32

	serviceTier string
}

func newFakeBackend(t *testing.T, reply string) *fakeBackend {
	t.Helper()
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pem, err := utils.ConvertECDSAPubKeyToPEM(&sk.PublicKey)
	require.NoError(t, err)
	return &fakeBackend{
		t:                t,
		serverSigningKey: sk,
		serverPubKeyPEM:  pem,
		sessionKeys:      make(map[string][]byte),
		replyContent:     reply,
		finishReason:     "stop",
		usageRaw:         json.RawMessage(`{"input_tokens":3,"output_tokens":5,"total_tokens":8}`),
	}
}

func (b *fakeBackend) handle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input      map[string]interface{} `json:"input"`
		Parameters map[string]interface{} `json:"parameters"`
	}
	body, _ := io.ReadAll(r.Body)
	require.NoError(b.t, json.Unmarshal(body, &req))
	action, _ := req.Input["action"].(string)
	if b.inspectRequest != nil {
		b.inspectRequest(action, r.Header, body)
	}
	if action == "inference" {
		b.lastParameters = req.Parameters
		b.lastInput = req.Input
	}
	sessionID := r.Header.Get("X-DashScope-SessionId")

	switch action {
	case "key_negotiation":
		clientPubKeyPEM, _ := req.Input["client_public_key"].(string)
		clientPub, err := utils.ParseECDSAPubKeyFromPEM(clientPubKeyPEM)
		require.NoError(b.t, err)
		clientPubRaw, err := utils.MarshalECDHPublicKey(clientPub)
		require.NoError(b.t, err)

		eph, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(b.t, err)
		ephRaw, err := utils.MarshalECDHPublicKey(&eph.PublicKey)
		require.NoError(b.t, err)
		ephPEM, err := utils.ConvertECDSAPubKeyToPEM(&eph.PublicKey)
		require.NoError(b.t, err)
		sig, err := utils.SignECDSAPublicKey(&eph.PublicKey, b.serverSigningKey)
		require.NoError(b.t, err)

		shared, err := utils.ComputeECDHSharedSecret(eph, clientPubRaw)
		require.NoError(b.t, err)
		key, err := utils.DeriveSessionKey(shared, clientPubRaw, ephRaw)
		require.NoError(b.t, err)
		b.sessionKeys[sessionID] = key

		out, err := json.Marshal(sdk.KeyNegotiationOutput{
			ProtocolVersion: 1,
			SessionKeyID:    "kid-1",
			AttestationBundle: attestation.AttestationBundle{
				ServerPublicKey:   b.serverPubKeyPEM,
				EphemeralKeyShare: ephPEM,
				Signature:         base64.StdEncoding.EncodeToString(sig),
			},
		})
		require.NoError(b.t, err)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"output": json.RawMessage(out),
			"usage":  json.RawMessage(`{}`),
		})
	case "inference":
		if n := atomic.AddInt32(&b.inferenceCalls, 1); n <= atomic.LoadInt32(&b.failInferenceTimes) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"code":"route_proxy_failed","message":"route process connection failed","request_id":null}`))
			return
		}
		key := b.sessionKeys[sessionID]
		require.NotEmpty(b.t, key)
		if stream, _ := req.Parameters["stream"].(bool); stream {
			b.writeStreamInference(w, key)
			return
		}
		encrypted, err := encryptResponsesContent(b.replyContent, key)
		require.NoError(b.t, err)
		message := &sdk.ResponseMessage{Role: "assistant", Content: encrypted}
		if b.replyReasoning != "" {
			encReasoning, err := encryptResponsesContent(b.replyReasoning, key)
			require.NoError(b.t, err)
			message.ReasoningContent = encReasoning
		}
		for i, tc := range b.replyToolCalls {
			encName, err := encryptResponsesContent(tc.Function.Name, key)
			require.NoError(b.t, err)
			encArgs, err := encryptResponsesContent(tc.Function.Arguments, key)
			require.NoError(b.t, err)
			idx := i
			message.ToolCalls = append(message.ToolCalls, sdk.ToolCall{
				Index:    &idx,
				ID:       tc.ID,
				Type:     "function",
				Function: sdk.FunctionCall{Name: encName, Arguments: encArgs},
			})
		}
		outRaw, err := json.Marshal(sdk.InferenceOutput{
			ProtocolVersion: 1,
			Choices: []sdk.InferenceChoice{{
				Index:        0,
				FinishReason: b.finishReason,
				Message:      message,
			}},
		})
		require.NoError(b.t, err)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "req-fake")
		frame := map[string]any{"request_id": "req-fake", "output": json.RawMessage(outRaw), "usage": b.usageRaw}
		if b.serviceTier != "" {
			frame["x_service_tier"] = b.serviceTier
		}
		require.NoError(b.t, json.NewEncoder(w).Encode(frame))
	default:
		require.FailNowf(b.t, "unexpected action", "%q", action)
	}
}

// encryptResponsesContent mirrors sdk.encryptContent (unexported): AES-GCM
// with the session key and base64-encoded.
func encryptResponsesContent(content string, key []byte) (string, error) {
	ct, err := utils.EncryptWithAESGCM([]byte(content), key)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ct), nil
}

// writeStreamInference answers a streaming inference request with the CMaaS
// SSE framing: one encrypted content delta, then a finish frame with usage.
func (b *fakeBackend) writeStreamInference(w http.ResponseWriter, key []byte) {
	b.t.Helper()
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("X-Request-Id", "req-fake")

	encrypted, err := encryptResponsesContent(b.replyContent, key)
	require.NoError(b.t, err)
	message := &sdk.ResponseMessage{Role: "assistant", Content: encrypted}
	if b.replyReasoning != "" {
		message.ReasoningContent, err = encryptResponsesContent(b.replyReasoning, key)
		require.NoError(b.t, err)
	}
	for i, call := range b.replyToolCalls {
		name, err := encryptResponsesContent(call.Function.Name, key)
		require.NoError(b.t, err)
		args, err := encryptResponsesContent(call.Function.Arguments, key)
		require.NoError(b.t, err)
		idx := i
		message.ToolCalls = append(message.ToolCalls, sdk.ToolCall{Index: &idx, ID: call.ID, Type: "function", Function: sdk.FunctionCall{Name: name, Arguments: args}})
	}
	deltaRaw, err := json.Marshal(sdk.InferenceOutput{
		ProtocolVersion: 1,
		Choices: []sdk.InferenceChoice{{
			Index: 0,
			Delta: message,
		}},
	})
	require.NoError(b.t, err)
	finishRaw, err := json.Marshal(sdk.InferenceOutput{
		ProtocolVersion: 1,
		Choices: []sdk.InferenceChoice{{
			Index:        0,
			FinishReason: b.finishReason,
		}},
	})
	require.NoError(b.t, err)

	delta := map[string]any{"request_id": "req-fake", "output": json.RawMessage(deltaRaw)}
	if b.serviceTier != "" {
		delta["x_service_tier"] = b.serviceTier
	}
	deltaFrame, err := json.Marshal(delta)
	require.NoError(b.t, err)
	finishFrame, err := json.Marshal(map[string]interface{}{
		"request_id": "req-fake",
		"output":     json.RawMessage(finishRaw),
		"usage":      b.usageRaw,
	})
	require.NoError(b.t, err)

	flusher, _ := w.(http.Flusher)
	_, err = w.Write([]byte("data: " + string(deltaFrame) + "\n\n"))
	require.NoError(b.t, err)
	if flusher != nil {
		flusher.Flush()
	}
	_, err = w.Write([]byte("data: " + string(finishFrame) + "\n\n"))
	require.NoError(b.t, err)
	if flusher != nil {
		flusher.Flush()
	}
}

func newSessionManagerHandler(t *testing.T, backend *fakeBackend) (*handler, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(backend.handle))
	mgr, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
		Options: sdk.Options{
			Endpoint:                  srv.URL + "/api/v1/services",
			APIKey:                    "test",
			DisableTransparencyReport: true,
			AllowAttestationFallback:  true,
		},
		ShortSessionShards: 1,
	})
	require.NoError(t, err)

	h := &handler{
		manager: mgr,
		models:  []string{"test-model"},
	}
	cleanup := func() {
		mgr.Close()
		srv.Close()
	}
	return h, cleanup
}

// TestResponsesEndpointNonStreamThinkBlankContentToolCall preserves all model output.
func TestResponsesEndpointNonStreamThinkBlankContentToolCall(t *testing.T) {
	backend := newFakeBackend(t, "\n\n")
	backend.replyReasoning = "The user asks for the Beijing weather"
	backend.replyToolCalls = []sdk.ToolCall{{
		ID:   "call_0",
		Type: "function",
		Function: sdk.FunctionCall{
			Name:      "get_weather",
			Arguments: `{"city":"北京"}`,
		},
	}}
	backend.finishReason = "tool_calls"
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"北京天气怎么样","enable_thinking":true}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp responseapi.ResponsesResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.Len(t, resp.Output, 3)
	assert.Equal(t, "reasoning", resp.Output[0].Type)
	assert.Equal(t, "message", resp.Output[1].Type)
	assert.Equal(t, "\n\n", resp.Output[1].Content[0].Text)
	assert.Equal(t, "function_call", resp.Output[2].Type)
}

func TestResponsesEndpointNonStreamReturnsResponsesResult(t *testing.T) {
	backend := newFakeBackend(t, "Hello from the model")
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"say hi"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp responseapi.ResponsesResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, "response", resp.Object)
	assert.Equal(t, "completed", resp.Status)
	assert.Equal(t, "Hello from the model", resp.OutputText)
	require.Len(t, resp.Output, 1)
	assert.Equal(t, "message", resp.Output[0].Type)
	require.Len(t, resp.Output[0].Content, 1)
	assert.Equal(t, "Hello from the model", resp.Output[0].Content[0].Text)
	require.NotNil(t, resp.Usage)
	assert.Equal(t, 8, resp.Usage.TotalTokens)
}

func TestResponsesEndpointNonStreamSurfacesCachedAndReasoningTokenDetails(t *testing.T) {
	backend := newFakeBackend(t, "cached reply")
	backend.usageRaw = json.RawMessage(`{"input_tokens":10,"output_tokens":5,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":7},"output_tokens_details":{"reasoning_tokens":3}}`)
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"say hi"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp responseapi.ResponsesResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.NotNil(t, resp.Usage)
	assert.Equal(t, 15, resp.Usage.TotalTokens)
	require.NotNil(t, resp.Usage.InputTokensDetails)
	assert.Equal(t, float64(7), resp.Usage.InputTokensDetails["cached_tokens"])
	require.NotNil(t, resp.Usage.OutputTokensDetails)
	assert.Equal(t, float64(3), resp.Usage.OutputTokensDetails["reasoning_tokens"])
}

func TestResponsesEndpointUsageXDetails(t *testing.T) {
	imageDetail := `{"input_tokens":2550,"output_tokens":280,"total_tokens":2830,"input_tokens_details":{"text_tokens":47,"image_tokens":2503},"output_tokens_details":{"text_tokens":88,"reasoning_tokens":191},"image_tokens":2503,"prompt_tokens_details":{"cached_tokens":0},"x_billing_type":"response_api"}`
	imageExpected := `{"input_tokens":2550,"input_tokens_details":{"cached_tokens":0},"output_tokens":280,"output_tokens_details":{"reasoning_tokens":191},"total_tokens":2830,"x_details":[` + imageDetail + `]}`
	referenceUsage := `{"input_tokens":2550,"input_tokens_details":{"cached_tokens":0,"cache_write_tokens":0},"output_tokens":280,"output_tokens_details":{"reasoning_tokens":191},"total_tokens":2830,"x_details":[` + imageDetail + `]}`
	secondModalityExpected := `{"input_tokens":600,"input_tokens_details":{"cached_tokens":32},"output_tokens":2,"output_tokens_details":{"reasoning_tokens":1},"total_tokens":602,"x_details":[{"input_tokens":600,"output_tokens":2,"total_tokens":602,"input_tokens_details":{"text_tokens":580,"image_tokens":20},"output_tokens_details":{"reasoning_tokens":1},"image_tokens":20,"prompt_tokens_details":{"cached_tokens":32},"x_billing_type":"response_api"}]}`
	multiUsage := `{"input_tokens":600,"output_tokens":2,"total_tokens":602,"input_tokens_details":{"cached_tokens":32},"output_tokens_details":{"reasoning_tokens":1},"x_details":[{"input_tokens":500,"output_tokens":1,"total_tokens":501,"input_tokens_details":{"image_tokens":400,"text_tokens":100},"output_tokens_details":{"reasoning_tokens":1},"x_billing_type":"response_api"},{"input_tokens":100,"output_tokens":1,"total_tokens":101,"input_tokens_details":{"image_tokens":0,"text_tokens":100},"output_tokens_details":{"text_tokens":1},"x_billing_type":"response_api","extension":{"source":"second"}}]}`
	for _, stream := range []bool{false, true} {
		mode := "nonstream"
		if stream {
			mode = "stream"
		}
		for _, tc := range []struct {
			name, wire, expected string
		}{
			{"Image", `{"input_tokens":2550,"output_tokens":280,"total_tokens":2830,"prompt_tokens_details":{"cached_tokens":0},"input_tokens_details":{"text_tokens":47,"image_tokens":2503},"output_tokens_details":{"text_tokens":88,"reasoning_tokens":191},"image_tokens":2503}`, imageExpected},
			{"LegacyImage", `{"input_tokens":2550,"output_tokens":280,"total_tokens":2830,"prompt_tokens_details":{"cached_tokens":0,"text_tokens":47,"image_tokens":2503},"output_tokens_details":{"text_tokens":88,"reasoning_tokens":191}}`, imageExpected},
			{"Reference", referenceUsage, referenceUsage},
			{"SecondModality", `{"input_tokens":600,"output_tokens":2,"total_tokens":602,"prompt_tokens_details":{"cached_tokens":32},"input_tokens_details":{"text_tokens":580,"image_tokens":20},"output_tokens_details":{"reasoning_tokens":1}}`, secondModalityExpected},
			{"LegacySecondModality", `{"input_tokens":600,"output_tokens":2,"total_tokens":602,"prompt_tokens_details":{"cached_tokens":32,"text_tokens":580,"image_tokens":20},"output_tokens_details":{"reasoning_tokens":1}}`, secondModalityExpected},
			{"ZeroSecondModality", `{"input_tokens":600,"output_tokens":2,"total_tokens":602,"input_tokens_details":{"text_tokens":600,"image_tokens":0}}`, `{"input_tokens":600,"output_tokens":2,"total_tokens":602,"x_details":[{"input_tokens":600,"output_tokens":2,"total_tokens":602,"input_tokens_details":{"text_tokens":600,"image_tokens":0},"image_tokens":0,"x_billing_type":"response_api"}]}`},
			{"TextOnly", `{"input_tokens":600,"output_tokens":2,"total_tokens":602,"prompt_tokens_details":{"cached_tokens":32}}`, `{"input_tokens":600,"input_tokens_details":{"cached_tokens":32},"output_tokens":2,"total_tokens":602,"x_details":[{"input_tokens":600,"output_tokens":2,"total_tokens":602,"prompt_tokens_details":{"cached_tokens":32},"x_billing_type":"response_api"}]}`},
			{"ZeroUsage", `{"input_tokens":0,"output_tokens":0,"total_tokens":0}`, `{"input_tokens":0,"output_tokens":0,"total_tokens":0}`},
			{"ZeroModality", `{"input_tokens":0,"output_tokens":0,"total_tokens":0,"input_tokens_details":{"image_tokens":0}}`, `{"input_tokens":0,"output_tokens":0,"total_tokens":0,"x_details":[{"input_tokens":0,"output_tokens":0,"total_tokens":0,"input_tokens_details":{"image_tokens":0},"image_tokens":0,"x_billing_type":"response_api"}]}`},
			{"MultipleDetails", multiUsage, multiUsage},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				backend := newFakeBackend(t, "usage reply")
				backend.usageRaw = json.RawMessage(tc.wire)
				h, cleanup := newSessionManagerHandler(t, backend)
				defer cleanup()
				body, err := json.Marshal(map[string]interface{}{"model": "test-model", "input": "hi", "stream": stream})
				require.NoError(t, err)
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body)))
				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				var result map[string]interface{}
				if !stream {
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &result))
				} else {
					completed := 0
					for _, frame := range strings.Split(rr.Body.String(), "\n\n") {
						for _, line := range strings.Split(frame, "\n") {
							if !strings.HasPrefix(line, "data: ") {
								continue
							}
							var event map[string]interface{}
							require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event))
							if event["type"] == "response.completed" {
								completed++
								result, _ = event["response"].(map[string]interface{})
							} else if response, ok := event["response"].(map[string]interface{}); ok {
								assert.NotContains(t, response, "usage")
							}
						}
					}
					require.Equal(t, 1, completed)
				}
				require.NotNil(t, result)
				assert.Equal(t, "completed", result["status"])
				usage, err := json.Marshal(result["usage"])
				require.NoError(t, err)
				assert.JSONEq(t, tc.expected, string(usage))
			})
		}
	}
}

func TestResponsesEndpointServesRepeatedRequests(t *testing.T) {
	backend := newFakeBackend(t, "ok")
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"hi"}`)
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	}

	assert.Equal(t, 1, len(backend.sessionKeys), "same client should reuse one session")
}

func TestResponsesEndpointForwardsThinkingParameters(t *testing.T) {
	backend := newFakeBackend(t, "thoughtful reply")
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"hi","enable_thinking":true,"reasoning":{"effort":"xhigh"},"thinking_budget":512,"max_output_tokens":2048}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NotNil(t, backend.lastParameters)
	assert.Equal(t, "xhigh", backend.lastParameters["reasoning_effort"])
	kwargs, ok := backend.lastParameters["chat_template_kwargs"].(map[string]interface{})
	require.True(t, ok, "chat_template_kwargs missing: %#v", backend.lastParameters)
	assert.Equal(t, true, kwargs["enable_thinking"])
	assert.Equal(t, float64(512), backend.lastParameters["thinking_token_budget"])
	assert.Equal(t, float64(2048), backend.lastParameters["max_tokens"])

	var resp responseapi.ResponsesResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.NotNil(t, resp.Reasoning, "response should echo reasoning options")
	assert.Equal(t, "xhigh", resp.Reasoning.Effort)
}

func TestResponsesEndpointNonStreamSurfacesTruncationIncompleteDetails(t *testing.T) {
	backend := newFakeBackend(t, "0123456789abcdef")
	backend.finishReason = "length"
	backend.usageRaw = json.RawMessage(`{"input_tokens":3,"output_tokens":16,"total_tokens":19}`)
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"tell me a long story","max_output_tokens":16}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp responseapi.ResponsesResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, "incomplete", resp.Status)
	require.NotNil(t, resp.IncompleteDetails, "incomplete_details must not be null when truncated")
	assert.Equal(t, "max_output_tokens", resp.IncompleteDetails.Reason)
	require.NotNil(t, resp.Usage)
	assert.Equal(t, 16, resp.Usage.OutputTokens)
	require.NotNil(t, resp.MaxOutputTokens, "max_output_tokens must echo the request value")
	assert.Equal(t, 16, *resp.MaxOutputTokens)
	assert.Contains(t, rr.Body.String(), `"incomplete_details":{"reason":"max_output_tokens"}`)
	assert.Contains(t, rr.Body.String(), `"max_output_tokens":16`)
}

func TestResponsesEndpointNonStreamCompletedHasNullIncompleteDetails(t *testing.T) {
	backend := newFakeBackend(t, "hi")
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"hi","max_output_tokens":16}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp responseapi.ResponsesResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, "completed", resp.Status)
	assert.Nil(t, resp.IncompleteDetails)
	assert.Contains(t, rr.Body.String(), `"incomplete_details":null`)
}

func TestResponsesEndpointRejectsOutOfRangeParamsBeforeUpstream(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		wantMessage string
	}{
		{
			name:        "assistant invalid content type",
			body:        `{"model":"test-model","input":[{"type":"message","role":"assistant","content":[{"type":"input_text","text":"春天确实美"},{"type":"output_text11","text":"那你写首诗"}]}]}`,
			wantMessage: "Invalid content type: output_text11. Supported types for assistant role are: 'input_text', 'output_text'.",
		},
		{
			name:        "tool missing type",
			body:        `{"model":"test-model","input":"calculate 100 factorial","tools":[{"server_protocol":"streamableHttp","server_label":"calculator","server_url":"https://mcp.example.com"}]}`,
			wantMessage: "each tool must have a non-empty type",
		},
		{
			name:        "top_p negative",
			body:        `{"model":"test-model","input":"hi","top_p":-1}`,
			wantMessage: "Invalid 'top_p': -1. Expected a value between (0,1], but got -1 instead.",
		},
		{
			name:        "top_p above one",
			body:        `{"model":"test-model","input":"hi","top_p":1.5}`,
			wantMessage: "Invalid 'top_p': 1.5. Expected a value between (0,1], but got 1.5 instead.",
		},
		{
			name:        "temperature negative",
			body:        `{"model":"test-model","input":"hi","temperature":-1}`,
			wantMessage: "Invalid 'temperature': -1. Expected a value between [0,2), but got -1 instead.",
		},
		{
			name:        "temperature two",
			body:        `{"model":"test-model","input":"hi","temperature":2}`,
			wantMessage: "Invalid 'temperature': 2. Expected a value between [0,2), but got 2 instead.",
		},
		{
			name:        "max_output_tokens zero",
			body:        `{"model":"test-model","input":"hi","max_output_tokens":0}`,
			wantMessage: "Invalid 'max_output_tokens': 0. Expected a value >= 16, but got 0 instead.",
		},
		{
			name:        "max_output_tokens below minimum",
			body:        `{"model":"test-model","input":"hi","max_output_tokens":15}`,
			wantMessage: "Invalid 'max_output_tokens': 15. Expected a value >= 16, but got 15 instead.",
		},
		{
			name:        "thinking_budget negative",
			body:        `{"model":"test-model","input":"hi","thinking_budget":-1}`,
			wantMessage: "Invalid 'thinking_budget': -1. Expected a value >= 0, but got -1 instead.",
		},
		{
			name:        "reasoning effort invalid enum",
			body:        `{"model":"test-model","input":"hi","reasoning":{"effort":"123"}}`,
			wantMessage: "Invalid 'reasoning.effort': 123. Supported values are: ('none','minimal','low','medium','high','xhigh','max').",
		},
		{
			name:        "reasoning effort whitespace only",
			body:        `{"model":"test-model","input":"hi","reasoning":{"effort":"  "}}`,
			wantMessage: "Invalid 'reasoning.effort':   . Supported values are: ('none','minimal','low','medium','high','xhigh','max').",
		},
		{
			name:        "empty string input",
			body:        `{"model":"test-model","input":""}`,
			wantMessage: "Invalid 'input': input is required and must not be empty.",
		},
		{
			name:        "missing input",
			body:        `{"model":"test-model"}`,
			wantMessage: "Missing required parameter: 'input'",
		},
		{
			name:        "empty array input",
			body:        `{"model":"test-model","input":[]}`,
			wantMessage: "Role must be in [system/user/assistant/developer/tool]",
		},
		{
			name:        "instructions only without input",
			body:        `{"model":"test-model","instructions":"be brief"}`,
			wantMessage: "Missing required parameter: 'input'",
		},
		{
			name:        "top_logprobs negative",
			body:        `{"model":"test-model","input":"hi","top_logprobs":-1}`,
			wantMessage: "Invalid 'top_logprobs': -1. Expected an integer in range [0, 5].",
		},
		{
			name:        "top_logprobs above five",
			body:        `{"model":"test-model","input":"hi","top_logprobs":9}`,
			wantMessage: "Invalid 'top_logprobs': 9. Expected an integer in range [0, 5].",
		},
		{
			name:        "user invalid content type",
			body:        `{"model":"test-model","input":[{"type":"message","role":"user","content":[{"type":"input_test","text":"hi"}]}]}`,
			wantMessage: "Invalid content type: input_test. Supported types for user role are: 'input_text', 'input_image'.",
		},
		{
			name:        "user input_file not supported",
			body:        `{"model":"test-model","input":[{"type":"message","role":"user","content":[{"type":"input_file","file_url":"https://example.com/a.pdf"}]}]}`,
			wantMessage: "Currently not support input_file.",
		},
		{
			name:        "developer invalid content type",
			body:        `{"model":"test-model","input":[{"type":"message","role":"developer","content":[{"type":"input_text11","text":"hi"}]}]}`,
			wantMessage: "Invalid content type: input_text11. Supported types for developer role are: 'input_text'.",
		},
		{
			name:        "system invalid content type",
			body:        `{"model":"test-model","input":[{"type":"message","role":"system","content":[{"type":"input_text11","text":"hi"}]}]}`,
			wantMessage: "Invalid content type: input_text11. Supported types for system role are: 'input_text'.",
		},
		{
			name:        "previous_response_id not supported",
			body:        `{"model":"test-model","input":"hi","previous_response_id":"resp_abc"}`,
			wantMessage: "Currently not support previous_response_id.",
		},
		{
			name:        "store true not supported",
			body:        `{"model":"test-model","input":"hi","store":true}`,
			wantMessage: "Currently not support store.",
		},
		{
			name:        "conversation not supported",
			body:        `{"model":"test-model","input":"hi","conversation":"conv_abc"}`,
			wantMessage: "Currently not support conversation.",
		},
		{
			name:        "conversation object not supported",
			body:        `{"model":"test-model","input":"hi","conversation":{"id":"conv_abc"}}`,
			wantMessage: "Currently not support conversation.",
		},
		{
			name:        "code_interpreter tool not supported",
			body:        `{"model":"test-model","input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto"}}]}`,
			wantMessage: "Currently not support code_interpreter.",
		},
		{
			name:        "file_search tool not supported",
			body:        `{"model":"test-model","input":"hi","tools":[{"type":"file_search","vector_store_ids":["vs_1"]}]}`,
			wantMessage: "Currently not support file_search.",
		},
		{
			name:        "web_extractor tool not supported",
			body:        `{"model":"test-model","input":"hi","tools":[{"type":"web_extractor"}]}`,
			wantMessage: "Currently not support web_extractor.",
		},
		{
			name:        "web_search_image tool not supported",
			body:        `{"model":"test-model","input":"hi","tools":[{"type":"web_search_image"}]}`,
			wantMessage: "Currently not support web_search_image.",
		},
		{
			name:        "image_search tool not supported",
			body:        `{"model":"test-model","input":"hi","tools":[{"type":"image_search"}]}`,
			wantMessage: "Currently not support image_search.",
		},
		{
			name:        "mcp tool not supported",
			body:        `{"model":"test-model","input":"hi","tools":[{"type":"mcp","server_label":"x","server_url":"https://mcp.example.com"}]}`,
			wantMessage: "Currently not support mcp.",
		},
		{
			name:        "nonexistent tool type without name",
			body:        `{"model":"test-model","input":"你好","tools":[{"type":"unknown_tool"}]}`,
			wantMessage: "Invalid value: 'unknown_tool' for 'tools.type'.",
		},
		{
			name:        "nonexistent tool type with name",
			body:        `{"model":"test-model","input":"hi","tools":[{"type":"not_a_tool","name":"f"}]}`,
			wantMessage: "Invalid value: 'not_a_tool' for 'tools.type'.",
		},
		{
			name:        "nonexistent tool type after valid function",
			body:        `{"model":"test-model","input":"hi","tools":[{"type":"function","name":"f"},{"type":"Function","name":"g"}]}`,
			wantMessage: "Invalid value: 'Function' for 'tools.type'.",
		},
		{
			name:        "nonexistent namespace child tool type",
			body:        `{"model":"test-model","input":"hi","tools":[{"type":"namespace","name":"ns","tools":[{"type":"bogus","name":"f"}]}]}`,
			wantMessage: "Invalid value: 'bogus' for 'tools.type'.",
		},
		{
			name:        "nonexistent discovered tool type",
			body:        `{"model":"test-model","tools":[{"type":"tool_search","execution":"client"}],"input":[{"type":"tool_search_output","call_id":"c","execution":"client","tools":[{"type":"unknown_tool"}]}]}`,
			wantMessage: "Invalid value: 'unknown_tool' for 'tools.type'.",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &handler{models: []string{"test-model"}}
			req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader([]byte(tc.body)))
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var env openAIErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
			assert.Equal(t, "invalid_request_error", env.Error.Type)
			assert.Equal(t, "invalid_parameter_error", env.Error.Code)
			assert.Equal(t, tc.wantMessage, env.Error.Message)
		})
	}
}

func TestResponsesEndpointAcceptsBoundaryParams(t *testing.T) {
	for _, body := range []string{
		`{"model":"test-model","input":"hi","top_p":1,"temperature":0}`,
		`{"model":"test-model","input":"hi","top_p":0.5,"temperature":1.99}`,
		`{"model":"test-model","input":"hi","reasoning":{"effort":"high"}}`,
		`{"model":"test-model","input":"hi","reasoning":{"effort":"xhigh"}}`,
		`{"model":"test-model","instructions":"be brief","input":"hi"}`,
		`{"model":"test-model","input":[{"type":"message","role":"user","content":"hello"}]}`,
		`{"model":"test-model","input":"hi","top_logprobs":0}`,
		`{"model":"test-model","input":"hi","top_logprobs":5}`,
		`{"model":"test-model","input":"hi","logprobs":true,"top_logprobs":3}`,
		`{"model":"test-model","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_image","image_url":"http://example.com/a.png"}]}]}`,
		`{"model":"test-model","input":[{"type":"message","role":"developer","content":[{"type":"input_text","text":"hi"}]}]}`,
		`{"model":"test-model","input":[{"type":"message","role":"system","content":"hi"}]}`,
		`{"model":"test-model","input":[{"role":"assistant","content":[{"type":"output_text","text":"prev answer"}]}]}`,
		`{"model":"test-model","input":"hi","store":false}`,
		`{"model":"test-model","input":"hi","background":false}`,
		`{"model":"test-model","input":"hi","conversation":null}`,
		// web_search is accepted and omitted during conversion.
		`{"model":"test-model","input":"hi","tools":[{"type":"web_search"}]}`,
		`{"model":"test-model","input":"hi","tools":[{"type":"web_search"},{"type":"function","name":"f","parameters":null}]}`,
	} {
		var respReq responseapi.ResponsesRequest
		require.NoError(t, json.Unmarshal([]byte(body), &respReq))
		assert.Nil(t, validateResponsesRequestSemantics(&respReq, []byte(body)), body)
	}
}

func TestResponsesStreamPreservesUpstreamParameterError(t *testing.T) {
	h := &handler{}
	chunks := make(chan sdk.ChatCompletionChunk)
	close(chunks)
	completion := &sdk.ChatCompletion{
		Chunks: chunks,
		Error: &sdk.APIError{
			StatusCode: http.StatusBadRequest,
			Code:       "InvalidParameter",
			Message:    "top_p: Validation error: top_p must be in (0, 1], but got -1",
		},
	}
	rr := httptest.NewRecorder()
	req := &responseapi.ResponsesRequest{Model: "test-model"}
	h.writeResponsesStream(rr, completion, req, "resp-1", "test-model")

	body := rr.Body.String()
	assert.Contains(t, body, "event: response.failed")
	assert.Contains(t, body, `"type":"invalid_request_error"`)
	assert.Contains(t, body, `"code":"InvalidParameter"`)
	assert.Contains(t, body, "top_p: Validation error: top_p must be in (0, 1], but got -1")
	assert.NotContains(t, body, "Upstream stream failed")
}

func TestResponsesStreamPreservesUpstreamServerError(t *testing.T) {
	h := &handler{}
	chunks := make(chan sdk.ChatCompletionChunk)
	close(chunks)
	completion := &sdk.ChatCompletion{
		Chunks: chunks,
		Error:  &sdk.APIError{StatusCode: http.StatusInternalServerError, Message: "Receive batching backend response failed!"},
	}
	rr := httptest.NewRecorder()
	req := &responseapi.ResponsesRequest{Model: "test-model"}
	h.writeResponsesStream(rr, completion, req, "resp-1", "test-model")

	body := rr.Body.String()
	assert.Contains(t, body, `"type":"api_error"`)
	assert.Contains(t, body, "Receive batching backend response failed!")
}

func TestResponsesEndpointStreamProducesSSEEvents(t *testing.T) {
	backend := newFakeBackend(t, "streamed")
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"hi","stream":true}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	ctx, cancel := context.WithTimeout(req.Context(), 5*time.Second)
	defer cancel()
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	bodyText := rr.Body.String()
	assert.Contains(t, bodyText, "event: response.completed")
	assert.Contains(t, bodyText, `"id":"resp_req-fake"`)
	assert.Contains(t, bodyText, `"delta":"streamed"`)
}

func TestResponsesStreamPreservesRouteProxyFailure(t *testing.T) {
	h := &handler{}
	chunks := make(chan sdk.ChatCompletionChunk)
	close(chunks)
	completion := &sdk.ChatCompletion{
		Chunks: chunks,
		Error: &sdk.APIError{
			StatusCode: http.StatusBadGateway,
			Code:       "route_proxy_failed",
			Message:    "route process connection failed",
		},
	}
	rr := httptest.NewRecorder()
	req := &responseapi.ResponsesRequest{Model: "test-model"}
	h.writeResponsesStream(rr, completion, req, "resp-1", "test-model")

	body := rr.Body.String()
	assert.Contains(t, body, "event: response.failed")
	assert.Contains(t, body, `"type":"api_error"`)
	assert.Contains(t, body, `"code":"route_proxy_failed"`)
	assert.Contains(t, body, "route process connection failed")
}

func TestResponsesEndpointDoesNotReplayTransientRouteProxyFailure(t *testing.T) {
	backend := newFakeBackend(t, "Hello after retry")
	atomic.StoreInt32(&backend.failInferenceTimes, 1)
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"say hi"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)
	defer cancel()
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusBadGateway, rr.Code, rr.Body.String())
	assert.Equal(t, int32(1), atomic.LoadInt32(&backend.inferenceCalls))
}

func TestResponsesEndpointPreservesRouteProxyFailure(t *testing.T) {
	backend := newFakeBackend(t, "unused")
	atomic.StoreInt32(&backend.failInferenceTimes, 100)
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"say hi"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)
	defer cancel()
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusBadGateway, rr.Code, rr.Body.String())
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "api_error", env.Error.Type)
	assert.Equal(t, "route_proxy_failed", env.Error.Code)
	assert.Equal(t, "route process connection failed", env.Error.Message)
	assert.NotEmpty(t, env.RequestID, "request_id must never be null on the responses error envelope")
}

func TestResponsesStreamCustomToolUsesCustomToolCallInputEvents(t *testing.T) {
	h := &handler{}
	chunks := make(chan sdk.ChatCompletionChunk, 3)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_c1", Type: "function", Name: "apply_patch"}}}
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: `{"input": "Hello `}}}
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, Arguments: `world"}`}}}
	close(chunks)
	completion := &sdk.ChatCompletion{Chunks: chunks, FinishReason: "tool_calls"}

	req := &responseapi.ResponsesRequest{Model: "test-model"}
	req.Tools = []responseapi.ResponsesTool{{Type: "custom", Name: "apply_patch"}}

	rr := httptest.NewRecorder()
	h.writeResponsesStream(rr, completion, req, "resp-1", "test-model")

	body := rr.Body.String()
	assert.Contains(t, body, "event: response.output_item.added")
	assert.Contains(t, body, `"type":"custom_tool_call"`)
	assert.Contains(t, body, `"id":"ctc_call_c1"`)
	assert.Contains(t, body, "event: response.custom_tool_call_input.delta")
	assert.Contains(t, body, `"delta":"Hello "`)
	assert.Contains(t, body, `"delta":"world"`)
	assert.Contains(t, body, "event: response.custom_tool_call_input.done")
	assert.Contains(t, body, `"input":"Hello world"`)
	assert.Contains(t, body, "event: response.output_item.done")
	assert.Contains(t, body, "event: response.completed")
	assert.NotContains(t, body, "response.function_call_arguments")
}

func TestResponsesStreamCompletedUsageSurfacesCachedTokens(t *testing.T) {
	h := &handler{}
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{Content: "hi"}
	close(chunks)
	completion := &sdk.ChatCompletion{
		Chunks:       chunks,
		FinishReason: "stop",
		Usage: sdk.TokenUsage{
			PromptTokens:        10,
			CompletionTokens:    5,
			TotalTokens:         15,
			PromptTokensDetails: map[string]interface{}{"cached_tokens": float64(7)},
		},
	}
	req := &responseapi.ResponsesRequest{Model: "test-model"}

	rr := httptest.NewRecorder()
	h.writeResponsesStream(rr, completion, req, "resp-1", "test-model")

	body := rr.Body.String()
	assert.Contains(t, body, "event: response.completed")
	assert.Contains(t, body, `"cached_tokens":7`)
	assert.Contains(t, body, `"input_tokens":10`)
}

func TestResponsesStreamEchoesMaxOutputTokens(t *testing.T) {
	h := &handler{}
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{Content: "hi"}
	close(chunks)
	completion := &sdk.ChatCompletion{Chunks: chunks, FinishReason: "stop"}

	maxOut := 500
	req := &responseapi.ResponsesRequest{Model: "test-model", MaxOutputTokens: &maxOut}

	rr := httptest.NewRecorder()
	h.writeResponsesStream(rr, completion, req, "resp-1", "test-model")

	body := rr.Body.String()
	assert.Contains(t, body, "event: response.created")
	assert.Contains(t, body, "event: response.completed")
	// Echoed on every response object in the stream, matching the OpenAI
	// Responses API wire format.
	assert.Contains(t, body, `"max_output_tokens":500`)
}

// TestResponsesEndpointAcceptsArrayFunctionCallOutput checks content-part structure.
// Exact part values are covered by the request conversion tests.
func TestResponsesEndpointAcceptsArrayFunctionCallOutput(t *testing.T) {
	backend := newFakeBackend(t, "ok")
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"查天气"}]},` +
		`{"type":"function_call","call_id":"c1","name":"get_weather","arguments":"{}"},` +
		`{"type":"function_call_output","call_id":"c1","output":[{"type":"input_text","text":"北京的天气是28度。"}]}]}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	msgs, ok := backend.lastInput["messages"].([]interface{})
	require.True(t, ok, "messages missing from inference input: %#v", backend.lastInput)
	var toolMsg map[string]interface{}
	for _, m := range msgs {
		mm := m.(map[string]interface{})
		if mm["role"] == "tool" {
			toolMsg = mm
		}
	}
	require.NotNil(t, toolMsg, "tool message must reach the backend")
	parts, ok := toolMsg["content"].([]interface{})
	require.True(t, ok, "array output must convert to content parts, got %v", toolMsg["content"])
	require.Len(t, parts, 1)
	assert.Equal(t, "text", parts[0].(map[string]interface{})["type"])
}

func TestResponsesEndpointParallelToolHistoryRoundTrip(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run("stream="+strconv.FormatBool(stream), func(t *testing.T) {
			backend := newFakeBackend(t, "Reading both files.")
			backend.replyReasoning = "Check both files first."
			backend.finishReason = "tool_calls"
			backend.replyToolCalls = []sdk.ToolCall{
				{ID: "c1", Type: "function", Function: sdk.FunctionCall{Name: "read", Arguments: `{ "id": 9007199254740993 }`}},
				{ID: "c2", Type: "function", Function: sdk.FunctionCall{Name: "list", Arguments: `{"path":"private-path"}`}},
			}
			h, cleanup := newSessionManagerHandler(t, backend)
			defer cleanup()
			call := func(input interface{}) responseapi.ResponsesResponse {
				t.Helper()
				body, err := json.Marshal(map[string]interface{}{"model": "test-model", "input": input, "stream": stream})
				require.NoError(t, err)
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body)))
				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				if !stream {
					var result responseapi.ResponsesResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &result))
					return result
				}
				for _, line := range strings.Split(rr.Body.String(), "\n") {
					if !strings.HasPrefix(line, "data: ") {
						continue
					}
					var event responseapi.ResponsesSSEEvent
					require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event))
					if event.Type == "response.completed" {
						require.NotNil(t, event.Response)
						return *event.Response
					}
				}
				t.Fatal("missing response.completed event")
				return responseapi.ResponsesResponse{}
			}
			first := call("Read both files")
			raw, err := json.Marshal(first.Output)
			require.NoError(t, err)
			var replay responseapi.ResponsesInput
			require.NoError(t, json.Unmarshal(raw, &replay))
			replay.Items = append([]responseapi.ResponsesInputItem{{Role: "user", Content: responseapi.ResponsesContentList{{Type: "input_text", Text: "Read both files"}}}}, replay.Items...)
			listOutput := "private-list-result"
			replay.Items = append(replay.Items,
				responseapi.ResponsesInputItem{Type: "function_call_output", CallID: "c2", Output: responseapi.ResponsesToolOutput{StringVal: &listOutput}},
				responseapi.ResponsesInputItem{Type: "function_call_output", CallID: "c1", Output: responseapi.ResponsesToolOutput{Parts: []responseapi.ResponsesContentPart{{Type: "input_text", Text: "private-read-result"}}}},
				responseapi.ResponsesInputItem{Role: "user", Content: responseapi.ResponsesContentList{{Type: "input_text", Text: "Summarize both"}}},
			)
			backend.replyContent = "Done"
			backend.replyReasoning = ""
			backend.replyToolCalls = nil
			backend.finishReason = "stop"
			second := call(replay)
			assert.Equal(t, "Done", second.OutputText)
			assert.Equal(t, int32(2), atomic.LoadInt32(&backend.inferenceCalls))

			// Check the actual encrypted SDK request, not just the converter.
			require.Len(t, backend.sessionKeys, 1)
			var key []byte
			for _, value := range backend.sessionKeys {
				key = value
			}
			decrypt := func(value interface{}) string {
				t.Helper()
				encoded, ok := value.(string)
				require.True(t, ok)
				ct, err := base64.StdEncoding.DecodeString(encoded)
				require.NoError(t, err)
				plain, err := utils.DecryptWithAESGCM(ct, key)
				require.NoError(t, err)
				return string(plain)
			}
			messages := backend.lastInput["messages"].([]interface{})
			require.Len(t, messages, 5)
			assert.Equal(t, "user", messages[0].(map[string]interface{})["role"])
			assistant := messages[1].(map[string]interface{})
			assert.Equal(t, "assistant", assistant["role"])
			assert.Equal(t, "Reading both files.", decrypt(assistant["content"]))
			assert.Equal(t, "Check both files first.", decrypt(assistant["reasoning_content"]))
			calls := assistant["tool_calls"].([]interface{})
			require.Len(t, calls, 2)
			for i, expected := range []sdk.ToolCall{
				{ID: "c1", Function: sdk.FunctionCall{Name: "read", Arguments: `{ "id": 9007199254740993 }`}},
				{ID: "c2", Function: sdk.FunctionCall{Name: "list", Arguments: `{"path":"private-path"}`}},
			} {
				toolCall := calls[i].(map[string]interface{})
				assert.Equal(t, expected.ID, toolCall["id"])
				function := toolCall["function"].(map[string]interface{})
				assert.Equal(t, expected.Function.Name, decrypt(function["name"]))
				assert.Equal(t, expected.Function.Arguments, decrypt(function["arguments"]))
			}
			listResult := messages[2].(map[string]interface{})
			assert.Equal(t, "tool", listResult["role"])
			assert.Equal(t, "c2", listResult["tool_call_id"])
			assert.Equal(t, "private-list-result", decrypt(listResult["content"]))
			readResult := messages[3].(map[string]interface{})
			assert.Equal(t, "tool", readResult["role"])
			assert.Equal(t, "c1", readResult["tool_call_id"])
			parts := readResult["content"].([]interface{})
			require.Len(t, parts, 1)
			assert.Equal(t, "private-read-result", decrypt(parts[0].(map[string]interface{})["text"]))
			assert.Equal(t, "user", messages[4].(map[string]interface{})["role"])
			assert.Equal(t, "Summarize both", decrypt(messages[4].(map[string]interface{})["content"]))
		})
	}
}

func TestResponsesEndpointRejectsInvalidToolHistoryBeforeUpstream(t *testing.T) {
	call1 := `{"type":"function_call","call_id":"c1","name":"read","arguments":"private-arguments"}`
	call2 := `{"type":"function_call","call_id":"c2","name":"list","arguments":"{}"}`
	output1 := `{"type":"function_call_output","call_id":"c1","output":"private-result"}`
	user := `{"role":"user","content":"private-user-content"}`
	for _, tc := range []struct{ name, items, want string }{
		{"cancelled or truncated call", call1, "Missing outputs for: 'c1'"},
		{"parallel partial results", call1 + "," + call2 + "," + output1, "Missing outputs for: 'c2'"},
		{"parallel all results missing", call1 + "," + call2, "Missing outputs for: 'c1', 'c2'"},
		{"result written as user", call1 + "," + user, "Missing outputs for: 'c1'"},
		{"user interrupts results", call1 + "," + call2 + "," + output1 + "," + user, "Missing outputs for: 'c2'"},
		{"mismatched result id", call1 + `,{"type":"function_call_output","call_id":"wrong","output":"private-result"}`, "call_id 'wrong' has no matching pending tool call"},
		{"orphan result", output1, "call_id 'c1' has no matching pending tool call"},
		{"result before call", output1 + "," + call1, "call_id 'c1' has no matching pending tool call"},
		{"duplicate calls", call1 + "," + call1 + "," + output1, "duplicate tool call call_id 'c1'"},
		{"duplicate results", call1 + "," + output1 + "," + output1, "call_id 'c1' has no matching pending tool call"},
		{"missing call id", `{"type":"function_call","name":"read","arguments":"{}"}`, "tool call must have a non-empty call_id"},
		{"blank call id", `{"type":"function_call","call_id":"  ","name":"read","arguments":"{}"}`, "tool call must have a non-empty call_id"},
		{"missing result id", call1 + `,{"type":"function_call_output","output":"private-result"}`, "tool output must have a non-empty call_id"},
		{"blank result id", call1 + `,{"type":"function_call_output","call_id":"  ","output":"private-result"}`, "tool output must have a non-empty call_id"},
		{"custom missing result", `{"type":"custom_tool_call","call_id":"c1","name":"shell","input":"private-input"}`, "Missing outputs for: 'c1'"},
		{"search missing result", `{"type":"tool_search_call","execution":"client","call_id":"c1","arguments":{}}`, "Missing outputs for: 'c1'"},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(tc.name+"/stream="+strconv.FormatBool(stream), func(t *testing.T) {
				backend := newFakeBackend(t, "ok")
				h, cleanup := newSessionManagerHandler(t, backend)
				defer cleanup()
				body := `{"model":"test-model","stream":` + strconv.FormatBool(stream) + `,"input":[` + tc.items + `]}`
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body)))
				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
				var envelope openAIErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope))
				assert.Contains(t, envelope.Error.Message, tc.want)
				assert.NotContains(t, rr.Body.String(), "private-")
				assert.Zero(t, atomic.LoadInt32(&backend.inferenceCalls))
				assert.Empty(t, backend.sessionKeys, "validation must run before key negotiation")
			})
		}
	}
}

// TestResponsesEndpointTypeErrorsUseChatErrorCode checks the shared error code.
func TestResponsesEndpointTypeErrorsUseChatErrorCode(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		wantMessage string
	}{
		{"top_p string", `{"model":"test-model","input":"hi","top_p":"a"}`, "Type of top_p should be float"},
		{"temperature string", `{"model":"test-model","input":"hi","temperature":"a"}`, "'temperature' must be Float"},
		{"reasoning.effort number", `{"model":"test-model","input":"hi","reasoning":{"effort":123}}`, "Type of reasoning.effort should be string"},
		{"max_output_tokens string", `{"model":"test-model","input":"hi","max_output_tokens":"123"}`, "Type of max_output_tokens should be integer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, cleanup := newSessionManagerHandler(t, newFakeBackend(t, "ok"))
			defer cleanup()
			req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader([]byte(tc.body)))
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var env openAIErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
			assert.Equal(t, "invalid_parameter_error", env.Error.Code)
			assert.Equal(t, tc.wantMessage, env.Error.Message)
			assert.Equal(t, "invalid_request_error", env.Error.Type)
		})
	}

	t.Run("malformed JSON keeps default code", func(t *testing.T) {
		h, cleanup := newSessionManagerHandler(t, newFakeBackend(t, "ok"))
		defer cleanup()
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader([]byte(`{"model":`)))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var env openAIErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
		assert.Equal(t, "invalid_parameter_error", env.Error.Code)
	})
}

// TestResponsesEndpointMessagesInsteadOfInput rejects chat-completions-shaped
// bodies with a message that names the expected field.
func TestResponsesEndpointMessagesInsteadOfInput(t *testing.T) {
	h, cleanup := newSessionManagerHandler(t, newFakeBackend(t, "ok"))
	defer cleanup()

	body := []byte(`{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "invalid_parameter_error", env.Error.Code)
	assert.Equal(t, "Expects 'input' instead of 'messages'", env.Error.Message)
}

// TestResponsesEndpointBackgroundRejected rejects true and accepts false.
func TestResponsesEndpointBackgroundRejected(t *testing.T) {
	h, cleanup := newSessionManagerHandler(t, newFakeBackend(t, "ok"))
	defer cleanup()

	rejectBodies := []string{
		`{"model":"test-model","input":"hi","background":true}`,
		`{"model":"test-model","input":"hi","background":true,"stream":true}`,
		`{"model":"test-model","input":"hi","background":true,"stream":true,"reasoning":{"effort":"high"}}`,
	}
	for _, body := range rejectBodies {
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader([]byte(body)))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var env openAIErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
		assert.Equal(t, "invalid_parameter_error", env.Error.Code)
		assert.Equal(t, "Currently not support background.", env.Error.Message)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader([]byte(`{"model":"test-model","input":"hi","background":false}`)))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
}

// TestResponsesEndpointRequiresInputImageURL reports missing image URLs using the original input path.
func TestResponsesEndpointRequiresInputImageURL(t *testing.T) {
	tests := []struct {
		name  string
		input string
		field string
	}{
		{"missing", `[{"role":"user","content":[{"type":"input_image"}]}]`, "input[0].content[0].image_url"},
		{"null", `[{"role":"user","content":[{"type":"input_image","image_url":null}]}]`, "input[0].content[0].image_url"},
		{"empty", `[{"role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_image","image_url":""}]}]`, "input[0].content[1].image_url"},
		{"tool output", `[{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_image"}]}]`, "input[0].output[0].image_url"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"model":"test-model","instructions":"be brief","input":%s,"stream":true}`, tt.input)
			req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
			rr := httptest.NewRecorder()
			(&handler{}).ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var env openAIErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
			assert.Equal(t, "invalid_parameter_error", env.Error.Code)
			assert.Equal(t, "Missing required parameter: '"+tt.field+"'", env.Error.Message)
		})
	}
}

// TestResponsesEndpointInputTextMissingText checks every raw text block before conversion,
// including invalid blocks alongside valid text or an explicit empty string.
func TestResponsesEndpointInputTextMissingText(t *testing.T) {
	tests := []struct {
		name  string
		input string
		field string
	}{
		{"missing", `[{"role":"user","content":[{"type":"input_text"}]}]`, "input[0].content[0].text"},
		{"null", `[{"role":"user","content":[{"type":"input_text","text":null}]}]`, "input[0].content[0].text"},
		{"misspelled", `[{"role":"user","content":[{"type":"input_text","text11":"hello"}]}]`, "input[0].content[0].text"},
		{"missing before valid", `[{"role":"user","content":[{"type":"input_text"},{"type":"input_text","text":"hello"}]}]`, "input[0].content[0].text"},
		{"null before valid", `[{"role":"user","content":[{"type":"input_text","text":null},{"type":"input_text","text":"hello"}]}]`, "input[0].content[0].text"},
		{"missing after valid", `[{"type":"message","role":"user","content":[{"type":"input_text","text":"hello"},{"type":"input_text"}]}]`, "input[0].content[1].text"},
		{"null after empty", `[{"role":"user","content":[{"type":"input_text","text":""},{"type":"input_text","text":null}]}]`, "input[0].content[1].text"},
		{"second message", `[{"role":"user","content":"hello"},{"role":"user","content":[{"type":"input_text"}]}]`, "input[1].content[0].text"},
	}
	for _, tt := range tests {
		for _, stream := range []bool{false, true} {
			t.Run(tt.name+"/stream="+strconv.FormatBool(stream), func(t *testing.T) {
				backend := newFakeBackend(t, "ok")
				h, cleanup := newSessionManagerHandler(t, backend)
				defer cleanup()
				body := fmt.Sprintf(`{"model":"test-model","input":%s,"stream":%t}`, tt.input, stream)
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body)))

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var env openAIErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
				assert.Equal(t, "invalid_request_error", env.Error.Type)
				assert.Equal(t, "invalid_parameter_error", env.Error.Code)
				assert.Equal(t, "Missing required parameter: '"+tt.field+"'", env.Error.Message)
				assert.Zero(t, atomic.LoadInt32(&backend.inferenceCalls))
			})
		}
	}
}

// TestResponsesEndpointInputTextAllowsEmpty checks that explicit empty text reaches
// inference and that combining valid text blocks preserves their contents.
func TestResponsesEndpointInputTextAllowsEmpty(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{"empty", `[{"type":"input_text","text":""}]`, ""},
		{"two empty blocks", `[{"type":"input_text","text":""},{"type":"input_text","text":""}]`, ""},
		{"empty then text", `[{"type":"input_text","text":""},{"type":"input_text","text":"hello"}]`, "hello"},
		{"text then empty", `[{"type":"input_text","text":"hello"},{"type":"input_text","text":""}]`, "hello"},
		{"two text blocks", `[{"type":"input_text","text":"hello "},{"type":"input_text","text":"world"}]`, "hello world"},
		{"string content", `"hello"`, "hello"},
	}
	for _, tt := range tests {
		for _, stream := range []bool{false, true} {
			t.Run(tt.name+"/stream="+strconv.FormatBool(stream), func(t *testing.T) {
				backend := newFakeBackend(t, "ok")
				h, cleanup := newSessionManagerHandler(t, backend)
				defer cleanup()
				body := fmt.Sprintf(`{"model":"test-model","input":[{"type":"message","role":"user","content":%s}],"stream":%t}`, tt.content, stream)
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body)))

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, int32(1), atomic.LoadInt32(&backend.inferenceCalls))
				messages := backend.lastInput["messages"].([]interface{})
				require.Len(t, messages, 1)
				message := messages[0].(map[string]interface{})
				require.Contains(t, message, "content")
				if tt.want == "" {
					assert.Equal(t, "", message["content"])
				} else {
					ciphertext, err := base64.StdEncoding.DecodeString(message["content"].(string))
					require.NoError(t, err)
					require.Len(t, backend.sessionKeys, 1)
					for _, key := range backend.sessionKeys {
						plain, err := utils.DecryptWithAESGCM(ciphertext, key)
						require.NoError(t, err)
						assert.Equal(t, tt.want, string(plain))
					}
				}
				if stream {
					assert.Contains(t, rr.Body.String(), "event: response.completed")
				} else {
					var response responseapi.ResponsesResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
					assert.Equal(t, "completed", response.Status)
				}
			})
		}
	}
}

// TestResponsesEndpointFunctionToolNullParameters checks that null parameters
// do not prevent the request from reaching the test server.
func TestResponsesEndpointFunctionToolNullParameters(t *testing.T) {
	backend := newFakeBackend(t, "ok")
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()

	body := []byte(`{"model":"test-model","input":"hi","tools":[{"type":"function","name":"web_search","parameters":null,"strict":false}]}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NotNil(t, backend.lastParameters, "request should reach the upstream")
	assert.Contains(t, backend.lastParameters, "tools")
}

func TestResponsesEndpointRejectsInvalidParamsOnStreamRequests(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		wantMessage string
	}{
		{
			name:        "empty text does not bypass image validation",
			body:        `{"model":"test-model","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":""},{"type":"input_image"}]}]}`,
			wantMessage: "Missing required parameter: 'input[0].content[1].image_url'",
		},
		{
			name:        "image error retains priority over missing text",
			body:        `{"model":"test-model","stream":true,"input":[{"role":"user","content":[{"type":"input_text"},{"type":"input_image"}]}]}`,
			wantMessage: "Missing required parameter: 'input[0].content[1].image_url'",
		},
		{
			name:        "empty text does not bypass content type validation",
			body:        `{"model":"test-model","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":""},{"type":"input_file","file_url":"https://example.com/a.pdf"}]}]}`,
			wantMessage: "Currently not support input_file.",
		},
		{
			name:        "empty text does not bypass later parameter validation",
			body:        `{"model":"test-model","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":""}]}],"max_output_tokens":15}`,
			wantMessage: "Invalid 'max_output_tokens': 15. Expected a value >= 16, but got 15 instead.",
		},
		{
			name:        "empty string content remains invalid",
			body:        `{"model":"test-model","stream":true,"input":[{"role":"user","content":""}]}`,
			wantMessage: "Invalid 'input': input is required and must not be empty.",
		},
		{
			name:        "whitespace text retains existing behavior",
			body:        `{"model":"test-model","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":"  "}]}]}`,
			wantMessage: "Invalid 'input': input is required and must not be empty.",
		},
		{
			name:        "assistant invalid content type",
			body:        `{"model":"test-model","stream":true,"input":[{"type":"message","role":"assistant","content":[{"type":"input_text","text":"春天确实美"},{"type":"output_text11","text":"那你写首诗"}]}]}`,
			wantMessage: "Invalid content type: output_text11. Supported types for assistant role are: 'input_text', 'output_text'.",
		},
		{
			name:        "tool missing type",
			body:        `{"model":"test-model","stream":true,"input":"calculate 100 factorial","tools":[{"server_protocol":"streamableHttp","server_label":"calculator","server_url":"https://mcp.example.com"}]}`,
			wantMessage: "each tool must have a non-empty type",
		},
		{
			name:        "max_output_tokens below minimum",
			body:        `{"model":"test-model","input":"hi","stream":true,"max_output_tokens":15}`,
			wantMessage: "Invalid 'max_output_tokens': 15. Expected a value >= 16, but got 15 instead.",
		},
		{
			name:        "top_logprobs out of range",
			body:        `{"model":"test-model","input":"hi","stream":true,"top_logprobs":9}`,
			wantMessage: "Invalid 'top_logprobs': 9. Expected an integer in range [0, 5].",
		},
		{
			name:        "user invalid content type",
			body:        `{"model":"test-model","stream":true,"input":[{"type":"message","role":"user","content":[{"type":"input_test","text":"hi"}]}]}`,
			wantMessage: "Invalid content type: input_test. Supported types for user role are: 'input_text', 'input_image'.",
		},
		{
			name:        "user input_file not supported",
			body:        `{"model":"test-model","stream":true,"input":[{"type":"message","role":"user","content":[{"type":"input_file","file_url":"https://example.com/a.pdf"}]}]}`,
			wantMessage: "Currently not support input_file.",
		},
		{
			name:        "developer invalid content type",
			body:        `{"model":"test-model","stream":true,"input":[{"type":"message","role":"developer","content":[{"type":"input_text11","text":"hi"}]}]}`,
			wantMessage: "Invalid content type: input_text11. Supported types for developer role are: 'input_text'.",
		},
		{
			name:        "system invalid content type",
			body:        `{"model":"test-model","stream":true,"input":[{"type":"message","role":"system","content":[{"type":"input_text11","text":"hi"}]}]}`,
			wantMessage: "Invalid content type: input_text11. Supported types for system role are: 'input_text'.",
		},
		{
			name:        "previous_response_id not supported",
			body:        `{"model":"test-model","stream":true,"input":"hi","previous_response_id":"resp_abc"}`,
			wantMessage: "Currently not support previous_response_id.",
		},
		{
			name:        "store true not supported",
			body:        `{"model":"test-model","stream":true,"input":"hi","store":true}`,
			wantMessage: "Currently not support store.",
		},
		{
			name:        "conversation not supported",
			body:        `{"model":"test-model","stream":true,"input":"hi","conversation":"conv_abc"}`,
			wantMessage: "Currently not support conversation.",
		},
		{
			name:        "code_interpreter tool not supported",
			body:        `{"model":"test-model","stream":true,"input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto"}}]}`,
			wantMessage: "Currently not support code_interpreter.",
		},
		{
			name:        "mcp tool not supported",
			body:        `{"model":"test-model","stream":true,"input":"hi","tools":[{"type":"mcp","server_label":"x","server_url":"https://mcp.example.com"}]}`,
			wantMessage: "Currently not support mcp.",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &handler{models: []string{"test-model"}}
			req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader([]byte(tc.body)))
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.NotContains(t, rr.Body.String(), "event:", "validation must fail before the SSE stream starts")
			var env openAIErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
			assert.Equal(t, "invalid_request_error", env.Error.Type)
			assert.Equal(t, "invalid_parameter_error", env.Error.Code)
			assert.Equal(t, tc.wantMessage, env.Error.Message)
		})
	}
}

func TestResponsesStreamSequenceAndID(t *testing.T) {
	// Success, truncation and failure all share a per-response sequence and ID.
	for _, terminal := range []string{"stop", "length", "error"} {
		t.Run(terminal, func(t *testing.T) {
			chunks := make(chan sdk.ChatCompletionChunk, 1)
			chunks <- sdk.ChatCompletionChunk{Content: "ok"}
			close(chunks)
			completion := &sdk.ChatCompletion{Chunks: chunks, FinishReason: terminal}
			if terminal == "error" {
				completion.Error = io.ErrUnexpectedEOF
			}
			rr := httptest.NewRecorder()
			(&handler{}).writeResponsesStream(rr, completion, &responseapi.ResponsesRequest{}, "resp_given", "m")
			sequence := 0
			last := ""
			for _, line := range strings.Split(rr.Body.String(), "\n") {
				if !strings.HasPrefix(line, "data: ") {
					continue
				}
				var event map[string]interface{}
				require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event))
				assert.Equal(t, float64(sequence), event["sequence_number"])
				sequence++
				last = event["type"].(string)
				if response, ok := event["response"].(map[string]interface{}); ok {
					assert.Equal(t, "resp_given", response["id"])
				}
			}
			require.Positive(t, sequence)
			want := map[string]string{"stop": "response.completed", "length": "response.incomplete", "error": "response.failed"}
			assert.Equal(t, want[terminal], last)
		})
	}
}

func TestResponsesSupportedOptionValidation(t *testing.T) {
	// Reuse Chat format and tool-choice validation; ignore unknown optional fields.
	cases := []struct {
		name, body string
		valid      bool
	}{
		{"json schema", `{"model":"m","input":"hi","text":{"format":{"type":"json_schema","name":"a","schema":{"type":"object"}}}}`, true},
		{"json object", `{"model":"m","input":"Return JSON","text":{"format":{"type":"json_object"}}}`, true},
		{"json multimodal", `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"Return JSON"},{"type":"input_image","image_url":"data:image/png;base64,iVBORw0KGgo="}]}],"text":{"format":{"type":"json_object"}}}`, true},
		{"json without instruction", `{"model":"m","input":"hi","text":{"format":{"type":"json_object"}}}`, false},
		{"missing function choice name", `{"model":"m","input":"hi","tools":[{"type":"function","name":"read"}],"tool_choice":{"type":"function"}}`, false},
		{"tool output file", `{"model":"m","input":[{"type":"function_call_output","call_id":"c1","output":[{"type":"input_file","file_data":"ignored"}]}]}`, false},
		{"empty tool type", `{"model":"m","input":"hi","tools":[{"type":""}]}`, false},
		{"null tool type", `{"model":"m","input":"hi","tools":[{"type":null}]}`, false},
		{"namespace child missing type", `{"model":"m","input":"hi","tools":[{"type":"namespace","name":"files","tools":[{"name":"read"}]}]}`, false},
		{"discovered tool missing type", `{"model":"m","input":[{"type":"tool_search_output","execution":"client","call_id":"c1","tools":[{"name":"read"}]}]}`, false},
		{"assistant mixed text types", `{"model":"m","input":[{"role":"assistant","content":[{"type":"input_text","text":"spring"},{"type":"output_text","text":"poem"}]}]}`, true},
		{"missing tool name", `{"model":"m","input":"hi","tools":[{"type":"function"}]}`, false},
		{"unknown tool choice", `{"model":"m","input":"hi","tool_choice":{"type":"unsupported","name":"ignored"}}`, true},
		{"format invalid", `{"model":"m","input":"hi","text":{"format":"json"}}`, false},
		{"allowed missing", `{"model":"m","input":"hi","tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"missing"}]}}`, false},
		{"allowed invalid mode", `{"model":"m","input":"hi","tool_choice":{"type":"allowed_tools","mode":"none","tools":[{"type":"function","name":"read"}]}}`, false},
		{"unknown options", `{"model":"m","input":"hi","service_tier":"auto","truncation":"disabled","reasoning":{"summary":"auto"},"include":["reasoning.encrypted_content"],"text":{"verbosity":"low"},"tools":[{"type":"web_search"}]}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var req responseapi.ResponsesRequest
			require.NoError(t, json.Unmarshal([]byte(tc.body), &req))
			err := validateResponsesRequestSemantics(&req, []byte(tc.body))
			if err == nil {
				err = prepareResponsesChatRequest(&req, responseapi.RequestToSDK(&req))
			}
			if tc.valid {
				assert.Nil(t, err)
			} else {
				require.NotNil(t, err)
				assert.Empty(t, err.Code)
			}
		})
	}
}

func TestResponsesToolChoiceAvailability(t *testing.T) {
	// Check forced choices against tools remaining after conversion.
	cases := []struct {
		name, options, wantError string
		wantTools                int
	}{
		{"forced web search", `"tools":[{"type":"web_search"}],"tool_choice":{"type":"web_search"}`, "server-side web search is not supported", 0},
		{"forced web search without declaration", `"tool_choice":{"type":"web_search"}`, "server-side web search is not supported", 0},
		{"forced web search with function", `"tools":[{"type":"web_search"},{"type":"function","name":"read"}],"tool_choice":{"type":"web_search"}`, "server-side web search is not supported", 1},
		{"required no tools", `"tool_choice":"required"`, "requires at least one supported client tool", 0},
		{"auto no tools", `"tool_choice":"auto"`, "", 0},
		{"auto empty tools", `"tools":[],"tool_choice":"auto"`, "", 0},
		{"forced missing function", `"tool_choice":{"type":"function","name":"missing"}`, "not present in tools", 0},
		{"required filtered search", `"tools":[{"type":"web_search"}],"tool_choice":"required"`, "requires at least one supported client tool", 0},
		{"required unknown tool", `"tools":[{"type":"unknown"}],"tool_choice":"required"`, "Invalid value: 'unknown'", 0},
		{"required empty namespace", `"tools":[{"type":"namespace","name":"files","tools":[]}],"tool_choice":"required"`, "requires at least one supported client tool", 0},
		{"required server tool search", `"tools":[{"type":"tool_search","execution":"server"}],"tool_choice":"required"`, "requires at least one supported client tool", 0},
		{"optional server tool search", `"tools":[{"type":"tool_search","execution":"server"}],"tool_choice":"auto"`, "", 0},
		{"required tool search without execution", `"tools":[{"type":"tool_search"}],"tool_choice":"required"`, "requires at least one supported client tool", 0},
		{"unknown tool with client search", `"tools":[{"type":"tool_search","execution":"client"},{"type":"unknown_tool"}]`, "Invalid value: 'unknown_tool' for 'tools.type'.", 1},
		{"optional unknown tool", `"tools":[{"type":"unknown"}]`, "Invalid value: 'unknown'", 0},
		{"reported unknown tool", `"tools":[{"type":"unknown_tool"}]`, "Invalid value: 'unknown_tool' for 'tools.type'.", 0},
		{"unknown tool with function", `"tools":[{"type":"function","name":"read"},{"type":"unknown_tool"}]`, "Invalid value: 'unknown_tool' for 'tools.type'.", 1},
		{"optional search default", `"tools":[{"type":"web_search"}]`, "", 0},
		{"optional search auto", `"tools":[{"type":"web_search","external_web_access":false}],"tool_choice":"auto"`, "", 0},
		{"optional search none", `"tools":[{"type":"web_search"}],"tool_choice":"none"`, "", 0},
		{"optional search with function", `"tools":[{"type":"web_search","external_web_access":false},{"type":"function","name":"read","parameters":{"type":"object"}}],"tool_choice":"auto"`, "", 1},
		{"required remaining function", `"tools":[{"type":"web_search"},{"type":"function","name":"read"}],"tool_choice":"required"`, "", 1},
		{"required namespace function", `"tools":[{"type":"namespace","name":"files","tools":[{"type":"function","name":"read"}]}],"tool_choice":"required"`, "", 1},
		{"required custom tool", `"tools":[{"type":"custom","name":"apply_patch"}],"tool_choice":"required"`, "", 1},
		{"required client tool search", `"tools":[{"type":"tool_search","execution":"client"}],"tool_choice":"required"`, "", 1},
		{"required allowed function", `"tools":[{"type":"web_search"},{"type":"function","name":"read"}],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"read"}]}`, "", 1},
		{"function named web search", `"tools":[{"type":"function","name":"web_search"}],"tool_choice":{"type":"function","name":"web_search"}`, "", 1},
	}
	for _, tc := range cases {
		for _, stream := range []bool{false, true} {
			t.Run(tc.name+"/stream="+strconv.FormatBool(stream), func(t *testing.T) {
				body := `{"model":"test-model","input":"hi","stream":` + strconv.FormatBool(stream) + `,` + tc.options + `}`
				var req responseapi.ResponsesRequest
				require.NoError(t, json.Unmarshal([]byte(body), &req))
				converted := responseapi.RequestToSDK(&req)
				require.Len(t, converted.Tools, tc.wantTools)
				backend := newFakeBackend(t, "ok")
				h, cleanup := newSessionManagerHandler(t, backend)
				defer cleanup()
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body)))
				if tc.wantError != "" {
					require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
					var env openAIErrorResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
					assert.Equal(t, "invalid_request_error", env.Error.Type)
					assert.Equal(t, "invalid_parameter_error", env.Error.Code)
					assert.Contains(t, env.Error.Message, tc.wantError)
					assert.Zero(t, atomic.LoadInt32(&backend.inferenceCalls))
					return
				}
				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, int32(1), atomic.LoadInt32(&backend.inferenceCalls))
				if stream {
					assert.Contains(t, rr.Body.String(), "event: response.completed")
				} else {
					var response responseapi.ResponsesResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
					assert.Equal(t, "completed", response.Status)
				}
			})
		}
	}
}

func TestResponsesHistoryWithoutUser(t *testing.T) {
	// Preserve valid input histories without appending an empty user message.
	for _, role := range []string{"system", "developer", "assistant"} {
		for _, stream := range []bool{false, true} {
			for _, arrayContent := range []bool{false, true} {
				t.Run(role+"/stream="+strconv.FormatBool(stream)+"/array="+strconv.FormatBool(arrayContent), func(t *testing.T) {
					backend := newFakeBackend(t, "ok")
					h, cleanup := newSessionManagerHandler(t, backend)
					defer cleanup()
					content := `"write a poem"`
					if arrayContent {
						kind := "input_text"
						if role == "assistant" {
							kind = "output_text"
						}
						content = `[{"type":"` + kind + `","text":"write a poem"}]`
					}
					body := `{"model":"test-model","input":[{"role":"` + role + `","content":` + content + `}],"stream":` + strconv.FormatBool(stream) + `}`
					rr := httptest.NewRecorder()
					h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body)))
					require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
					messages := backend.lastInput["messages"].([]interface{})
					require.Len(t, messages, 1)
					message := messages[0].(map[string]interface{})
					wantRole := role
					if role == "developer" {
						wantRole = "system"
					}
					assert.Equal(t, wantRole, message["role"])
					ciphertext, err := base64.StdEncoding.DecodeString(message["content"].(string))
					require.NoError(t, err)
					require.Len(t, backend.sessionKeys, 1)
					for _, key := range backend.sessionKeys {
						plain, err := utils.DecryptWithAESGCM(ciphertext, key)
						require.NoError(t, err)
						assert.Equal(t, "write a poem", string(plain))
					}
					if stream {
						assert.Contains(t, rr.Body.String(), "event: response.completed")
					}
				})
			}
		}
	}
}

func TestChatHistoryWithoutUserKeepsEmptyUserTurn(t *testing.T) {
	// Keep the existing Chat wire behavior when a history has no user message.
	for _, stream := range []bool{false, true} {
		t.Run(strconv.FormatBool(stream), func(t *testing.T) {
			backend := newFakeBackend(t, "ok")
			h, cleanup := newSessionManagerHandler(t, backend)
			defer cleanup()
			rr := httptest.NewRecorder()
			body := `{"model":"test-model","messages":[{"role":"system","content":"write a poem"}],"stream":` + strconv.FormatBool(stream) + `}`
			h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body)))
			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			messages := backend.lastInput["messages"].([]interface{})
			require.Len(t, messages, 2)
			assert.Equal(t, "system", messages[0].(map[string]interface{})["role"])
			assert.Equal(t, "user", messages[1].(map[string]interface{})["role"])
			assert.Empty(t, messages[1].(map[string]interface{})["content"])
		})
	}
}

func TestResponsesLogprobsMatchesChatParameters(t *testing.T) {
	// Compare logprobs parameters received by the encrypted backend from both endpoints.
	for _, tc := range []struct {
		name, chat, responses string
		want                  map[string]interface{}
	}{
		{"enabled", `"logprobs":true,"top_logprobs":3`, `"logprobs":true,"top_logprobs":3`, map[string]interface{}{"logprobs": true, "top_logprobs": float64(3)}},
		{"include", `"logprobs":true,"top_logprobs":3`, `"include":["message.output_text.logprobs"],"top_logprobs":3`, map[string]interface{}{"logprobs": true, "top_logprobs": float64(3)}},
		{"zero candidates", `"logprobs":true,"top_logprobs":0`, `"logprobs":true,"top_logprobs":0`, map[string]interface{}{"logprobs": true, "top_logprobs": float64(0)}},
		{"disabled", `"logprobs":false,"top_logprobs":3`, `"logprobs":false,"top_logprobs":3`, map[string]interface{}{"logprobs": false}},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(tc.name+"/stream="+strconv.FormatBool(stream), func(t *testing.T) {
				var parameters []map[string]interface{}
				for _, endpoint := range []struct{ path, input, options string }{
					{"/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`, tc.chat},
					{"/v1/responses", `"input":"hi"`, tc.responses},
				} {
					backend := newFakeBackend(t, "ok")
					h, cleanup := newSessionManagerHandler(t, backend)
					defer cleanup()
					body := `{"model":"test-model",` + endpoint.input + `,` + endpoint.options + `,"enable_thinking":false,"stream":` + strconv.FormatBool(stream) + `}`
					rr := httptest.NewRecorder()
					h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, endpoint.path, strings.NewReader(body)))
					require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
					parameters = append(parameters, backend.lastParameters)
					for _, field := range []string{"logprobs", "top_logprobs"} {
						if want, ok := tc.want[field]; ok {
							assert.Equal(t, want, backend.lastParameters[field], endpoint.path+" "+field)
						} else {
							assert.NotContains(t, backend.lastParameters, field, endpoint.path)
						}
					}
				}
				assert.Equal(t, parameters[0], parameters[1])
			})
		}
	}
}

func TestResponsesToolSearchHistoryUsesEncryptedChatPath(t *testing.T) {
	// Check tool discovery, arguments and results after decryption at the test server.
	backend := newFakeBackend(t, "ok")
	h, cleanup := newSessionManagerHandler(t, backend)
	defer cleanup()
	body := `{"model":"test-model","tools":[{"type":"tool_search","execution":"client","parameters":{"type":"object"}}],"input":[{"type":"tool_search_call","execution":"client","call_id":"s","arguments":{"query":"files"}},{"type":"tool_search_output","execution":"client","call_id":"s","tools":[{"type":"namespace","name":"files","tools":[{"type":"function","name":"read","description":"private file tool","parameters":{"type":"object"}}]}]},{"type":"function_call","namespace":"files","name":"read","call_id":"r","arguments":"{}"},{"type":"function_call_output","call_id":"r","output":"private file contents"}]}`
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body)))
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.Len(t, backend.sessionKeys, 1)
	var key []byte
	for _, value := range backend.sessionKeys {
		key = value
	}
	decrypt := func(value interface{}) string {
		t.Helper()
		encoded, ok := value.(string)
		require.True(t, ok)
		ct, err := base64.StdEncoding.DecodeString(encoded)
		require.NoError(t, err)
		plain, err := utils.DecryptWithAESGCM(ct, key)
		require.NoError(t, err)
		return string(plain)
	}
	assert.NotContains(t, backend.lastParameters["tools"], "private file tool")
	tools := decrypt(backend.lastParameters["tools"])
	assert.Contains(t, tools, `"name":"files__read"`)
	assert.Contains(t, tools, "private file tool")
	messages := backend.lastInput["messages"].([]interface{})
	require.Len(t, messages, 4)
	call := messages[0].(map[string]interface{})["tool_calls"].([]interface{})[0].(map[string]interface{})["function"].(map[string]interface{})
	assert.Equal(t, "tool_search", decrypt(call["name"]))
	assert.JSONEq(t, `{"query":"files"}`, decrypt(call["arguments"]))
	result := messages[1].(map[string]interface{})
	assert.Equal(t, "s", result["tool_call_id"])
	assert.Contains(t, decrypt(result["content"]), "private file tool")
	call = messages[2].(map[string]interface{})["tool_calls"].([]interface{})[0].(map[string]interface{})["function"].(map[string]interface{})
	assert.Equal(t, "files__read", decrypt(call["name"]))
	result = messages[3].(map[string]interface{})
	assert.Equal(t, "r", result["tool_call_id"])
	assert.Equal(t, "private file contents", decrypt(result["content"]))
}

func TestResponsesWritersReuseChatLogprobs(t *testing.T) {
	// Both writers must preserve logprobs, candidate limits and terminal-frame logprobs.
	raw := json.RawMessage(`{"content":[{"token":"Hi","logprob":-0.1,"top_logprobs":[{"token":"No","logprob":-1},{"token":"Hi","logprob":-0.1}]}]}`)
	for _, limit := range []int{0, 1, 2} {
		completion := &sdk.ChatCompletion{Content: "Hi", Logprobs: raw, FinishReason: "stop"}
		chat := httptest.NewRecorder()
		(&handler{}).writeResponse(chat, completion, "c", 0, "m", false, false, false, &limit)
		var chatResponse openAIResponse
		require.NoError(t, json.Unmarshal(chat.Body.Bytes(), &chatResponse))
		want := chatResponse.Choices[0].Logprobs.(map[string]interface{})["content"].([]interface{})
		require.Len(t, want[0].(map[string]interface{})["top_logprobs"], limit)
		req := &responseapi.ResponsesRequest{TopLogprobs: &limit}
		nonstream := httptest.NewRecorder()
		(&handler{}).writeResponsesResult(nonstream, completion, req, "r", "m")
		var response responseapi.ResponsesResponse
		require.NoError(t, json.Unmarshal(nonstream.Body.Bytes(), &response))
		assert.Equal(t, want, response.Output[0].Content[0].Logprobs)
		for _, terminalOnly := range []bool{false, true} {
			chunks := make(chan sdk.ChatCompletionChunk, 1)
			chunk := sdk.ChatCompletionChunk{Content: "Hi"}
			streamCompletion := &sdk.ChatCompletion{Chunks: chunks, FinishReason: "stop"}
			if terminalOnly {
				streamCompletion.FinishLogprobs = raw
			} else {
				chunk.Logprobs = raw
			}
			chunks <- chunk
			close(chunks)
			stream := httptest.NewRecorder()
			(&handler{}).writeResponsesStream(stream, streamCompletion, req, "r", "m")
			completed := false
			for _, line := range strings.Split(stream.Body.String(), "\n") {
				if !strings.HasPrefix(line, "data: ") {
					continue
				}
				var event responseapi.ResponsesSSEEvent
				require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event))
				if event.Type == "response.completed" {
					completed = true
					assert.Equal(t, want, event.Response.Output[0].Content[0].Logprobs)
				}
			}
			require.True(t, completed)
		}
	}
}

func TestResponsesUpstreamErrorsMatchChat(t *testing.T) {
	// Preserve Chat error fields in HTTP responses and terminal SSE events.
	cases := []struct {
		name, code, message string
		status              int
	}{
		{"parameter default", "", "top_p must be in (0, 1], but got -1", 400},
		{"parameter explicit", "InvalidParameter", "temperature: 2.5 is out of range", 400},
		{"authentication", "", "invalid credentials", 401},
		{"permission", "AccessDenied", "access denied", 403},
		{"route", "invalid_route", "request body is not valid JSON", 404},
		{"body size", "", "request too large", 413},
		{"validation", "", "invalid parameter", 422},
		{"rate limit", "Throttling", "too many requests", 429},
		{"server default", "", "upstream failure", 500},
		{"server explicit", "InternalError", "upstream failure", 500},
		{"connection", "route_proxy_failed", "route process connection failed", 502},
		{"unavailable", "", "service unavailable", 503},
		{"timeout", "", "upstream timeout", 504},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{
					"code": tc.code, "message": tc.message, "request_id": "upstream-request",
				}))
			}))
			defer server.Close()
			manager, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{Options: sdk.Options{
				Endpoint: server.URL + "/api/v1/services", APIKey: "test-key", DisableTransparencyReport: true,
			}})
			require.NoError(t, err)
			defer manager.Close()
			h := &handler{manager: manager}
			var expected openAIErrorResponse
			for _, stream := range []bool{false, true} {
				for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
					body := map[string]interface{}{"model": "test-model", "stream": stream}
					if path == "/v1/responses" {
						body["input"] = "hi"
					} else {
						body["messages"] = []map[string]string{{"role": "user", "content": "hi"}}
					}
					data, err := json.Marshal(body)
					require.NoError(t, err)
					rr := httptest.NewRecorder()
					h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(data)))
					require.Equal(t, tc.status, rr.Code)
					assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
					var envelope openAIErrorResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope))
					if path == "/v1/chat/completions" {
						expected = envelope
					} else {
						assert.Equal(t, expected, envelope)
					}
					assert.Equal(t, tc.message, envelope.Error.Message)
					if tc.code != "" {
						assert.Equal(t, tc.code, envelope.Error.Code)
					}
				}
			}
			for _, partial := range []bool{false, true} {
				chunks := make(chan sdk.ChatCompletionChunk, 1)
				if partial {
					chunks <- sdk.ChatCompletionChunk{Content: "partial output"}
				}
				close(chunks)
				rr := httptest.NewRecorder()
				h.writeResponsesStream(rr, &sdk.ChatCompletion{Chunks: chunks, Error: &sdk.APIError{
					StatusCode: tc.status, Code: tc.code, Message: tc.message, RequestID: "upstream-request",
				}}, &responseapi.ResponsesRequest{}, "resp-fixed", "test-model")
				var events []string
				for _, line := range strings.Split(rr.Body.String(), "\n") {
					if strings.HasPrefix(line, "data: ") {
						events = append(events, strings.TrimPrefix(line, "data: "))
					}
				}
				require.NotEmpty(t, events)
				var terminal responseapi.ResponsesSSEEvent
				require.NoError(t, json.Unmarshal([]byte(events[len(events)-1]), &terminal))
				require.Equal(t, "response.failed", terminal.Type)
				require.NotNil(t, terminal.Response)
				require.NotNil(t, terminal.Response.Error)
				assert.Equal(t, "failed", terminal.Response.Status)
				assert.Equal(t, expected.Error.Type, terminal.Response.Error.Type)
				assert.Equal(t, expected.Error.Code, terminal.Response.Error.Code)
				assert.Equal(t, expected.Error.Message, terminal.Response.Error.Message)
				assert.NotContains(t, rr.Body.String(), "event: response.completed")
			}
		})
	}
}

func TestResponsesMessagesUseChatNormalization(t *testing.T) {
	// Compare shared message normalization for equivalent histories.
	cases := []struct{ name, responses, chat string }{
		{"instructions and developer", `{"model":"m","instructions":"first","input":[{"role":"user","content":"hi"},{"role":"developer","content":"second"}]}`, `{"model":"m","messages":[{"role":"system","content":"first"},{"role":"user","content":"hi"},{"role":"system","content":"second"}]}`},
		{"system only", `{"model":"m","input":[{"role":"developer","content":"rules"}]}`, `{"model":"m","messages":[{"role":"system","content":"rules"}]}`},
		{"tool history", `{"model":"m","input":[{"type":"function_call","call_id":"c1","name":"read","arguments":"{ \"id\": 9007199254740993 }"},{"type":"function_call_output","call_id":"c1","output":"ok"}]}`, `{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"read","arguments":"{ \"id\": 9007199254740993 }"}}]},{"role":"tool","tool_call_id":"c1","content":"ok"}]}`},
		{"empty text and image", `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":""},{"type":"input_image","image_url":"data:image/png;base64,iVBORw0KGgo="}]}]}`, `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":""},{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var req responseapi.ResponsesRequest
			require.NoError(t, json.Unmarshal([]byte(tc.responses), &req))
			require.Nil(t, validateResponsesRequestSemantics(&req, []byte(tc.responses)))
			got := responseapi.RequestToSDK(&req)
			require.Nil(t, prepareResponsesChatRequest(&req, got))
			var chat openAIChatRequest
			require.NoError(t, json.Unmarshal([]byte(tc.chat), &chat))
			require.NoError(t, validateChatRequestSemantics(&chat))
			messages, err := normalizeSystemMessages(chat.Messages)
			require.NoError(t, err)
			assert.Equal(t, convertOpenAIMessagesToSDK(messages), got.Messages)
		})
	}
}

func TestResponsesSharedValidation(t *testing.T) {
	// Reject values the shared Chat/runtime contract cannot carry before inference.
	for _, body := range []string{
		`{"model":"m","input":"hi","thinking_budget":0}`,
		`{"model":"m","input":[{"role":"invalid","content":"hi"}]}`,
		`{"model":"m","input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.com/a.png"}]}]}`,
		`{"model":"m","input":[{"type":"function_call","call_id":"c1","arguments":"{}"}]}`,
	} {
		var req responseapi.ResponsesRequest
		require.NoError(t, json.Unmarshal([]byte(body), &req))
		err := prepareResponsesChatRequest(&req, responseapi.RequestToSDK(&req))
		require.NotNil(t, err, body)
	}
	var req responseapi.ResponsesRequest
	body := `{"model":"m","input":"hi","tools":[{"type":"function","name":"read"},{"type":"custom","name":"read"}],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"custom","name":"read"}]}}`
	require.NoError(t, json.Unmarshal([]byte(body), &req))
	require.Nil(t, validateResponsesRequestSemantics(&req, []byte(body)))
	converted := responseapi.RequestToSDK(&req)
	require.Nil(t, prepareResponsesChatRequest(&req, converted))
	require.Len(t, converted.Tools, 1)
	assert.Equal(t, "read_2", converted.Tools[0].Function.Name)
}

func TestResponsesToolChoiceNoneMatchesChat(t *testing.T) {
	// Suppress unexpected upstream calls in both modes while preserving text.
	completion := &sdk.ChatCompletion{Content: "answer", ToolCalls: []sdk.ToolCall{{ID: "c1", Function: sdk.FunctionCall{Name: "read", Arguments: "{}"}}}, FinishReason: "tool_calls"}
	req := &responseapi.ResponsesRequest{ToolChoice: responseapi.ResponsesToolChoice{Str: "none"}}
	chat := httptest.NewRecorder()
	h := &handler{}
	h.writeResponse(chat, completion, "c", 0, "m", true, false, false, nil)
	assert.NotContains(t, chat.Body.String(), `"tool_calls"`)
	result := httptest.NewRecorder()
	h.writeResponsesResult(result, completion, req, "r", "m")
	assert.NotContains(t, result.Body.String(), `"function_call"`)
	assert.Contains(t, result.Body.String(), `"answer"`)
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{Content: "answer", ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "c1", Name: "read", Arguments: "{}"}}}
	close(chunks)
	completion.Chunks = chunks
	stream := httptest.NewRecorder()
	h.writeResponsesStream(stream, completion, req, "r", "m")
	assert.NotContains(t, stream.Body.String(), "function_call")
	assert.Contains(t, stream.Body.String(), "response.completed")
	assert.Contains(t, stream.Body.String(), `"answer"`)
}

func TestResponsesToolChoiceIdentity(t *testing.T) {
	// Typed choices must reference enabled tools, including tools loaded by client search.
	for _, tc := range []struct {
		name, tools, choice, input string
		valid                      bool
	}{
		{"function", `[{"type":"function","name":"read"}]`, `{"type":"function","name":"read"}`, `"hi"`, true},
		{"custom", `[{"type":"custom","name":"read"}]`, `{"type":"custom","name":"read"}`, `"hi"`, true},
		{"namespace", `[{"type":"namespace","name":"files","tools":[{"type":"function","name":"read"}]}]`, `{"type":"function","name":"read","namespace":"files"}`, `"hi"`, true},
		{"search", `[{"type":"tool_search","execution":"client"}]`, `{"type":"tool_search"}`, `"hi"`, true},
		{"server search", `[{"type":"tool_search","execution":"server"}]`, `{"type":"tool_search"}`, `"hi"`, false},
		{"search without execution", `[{"type":"tool_search"}]`, `{"type":"tool_search"}`, `"hi"`, false},
		{"custom selects function", `[{"type":"function","name":"read"}]`, `{"type":"custom","name":"read"}`, `"hi"`, false},
		{"function selects custom", `[{"type":"custom","name":"read"}]`, `{"type":"function","name":"read"}`, `"hi"`, false},
		{"namespace selects flat", `[{"type":"function","name":"files__read"}]`, `{"type":"function","name":"read","namespace":"files"}`, `"hi"`, false},
		{"search selects flat", `[{"type":"function","name":"tool_search"}]`, `{"type":"tool_search"}`, `"hi"`, false},
		{"custom wrong namespace", `[{"type":"custom","name":"read"}]`, `{"type":"custom","name":"read","namespace":"files"}`, `"hi"`, false},
		{"disabled historical function", `[{"type":"custom","name":"read"}]`, `{"type":"function","name":"read"}`, `[{"type":"function_call","name":"read","call_id":"c","arguments":"{}"}]`, false},
		{"loaded function", `[]`, `{"type":"function","name":"read"}`, `[{"type":"tool_search_call","call_id":"c","execution":"client","arguments":{}},{"type":"tool_search_output","call_id":"c","execution":"client","tools":[{"type":"function","name":"read"}]}]`, true},
		{"loaded namespace", `[]`, `{"type":"function","name":"read","namespace":"files"}`, `[{"type":"tool_search_call","call_id":"c","execution":"client","arguments":{}},{"type":"tool_search_output","call_id":"c","execution":"client","tools":[{"type":"namespace","name":"files","tools":[{"type":"function","name":"read"}]}]}]`, true},
	} {
		for _, mode := range []string{"forced", "auto", "required"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				choice := tc.choice
				if mode != "forced" {
					choice = `{"type":"allowed_tools","mode":"` + mode + `","tools":[` + choice + `]}`
				}
				body := `{"model":"test-model","input":` + tc.input + `,"tools":` + tc.tools + `,"tool_choice":` + choice + `}`
				var req responseapi.ResponsesRequest
				require.NoError(t, json.Unmarshal([]byte(body), &req))
				err := validateResponsesRequestSemantics(&req, []byte(body))
				if err == nil {
					err = prepareResponsesChatRequest(&req, responseapi.RequestToSDK(&req))
				}
				if tc.valid {
					assert.Nil(t, err)
				} else {
					require.NotNil(t, err)
					assert.Equal(t, "tool_choice", err.Field)
					assert.Contains(t, err.Message, "not present in tools")
				}
			})
		}
	}
}

type failingResponsesWriter struct {
	*httptest.ResponseRecorder
	failEvent string
	failures  int
}

func (w *failingResponsesWriter) Write(p []byte) (int, error) {
	if w.failures > 0 || bytes.HasPrefix(p, []byte("event: "+w.failEvent+"\n")) {
		w.failures++
		return 0, io.ErrClosedPipe
	}
	return w.ResponseRecorder.Write(p)
}

type stalledResponsesBackendWriter struct {
	http.ResponseWriter
	ctx    context.Context
	writes int
}

func (w *stalledResponsesBackendWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > 1 {
		// Hold the finish frame until the proxy cancels its upstream request.
		<-w.ctx.Done()
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}

func (w *stalledResponsesBackendWriter) Flush() { w.ResponseWriter.(http.Flusher).Flush() }

func TestResponsesEndpointWriteFailureCancelsStream(t *testing.T) {
	// Real SDK cancellation must finish before the handler reads completion metadata.
	for _, event := range []string{"response.created", "response.output_text.delta"} {
		t.Run(event, func(t *testing.T) {
			backend := newFakeBackend(t, "hello")
			backendDone := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-DashScope-SSE") == "enable" {
					defer close(backendDone)
					backend.handle(&stalledResponsesBackendWriter{ResponseWriter: w, ctx: r.Context()}, r)
					return
				}
				backend.handle(w, r)
			}))
			defer srv.Close()
			mgr, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
				Options:            sdk.Options{Endpoint: srv.URL + "/api/v1/services", APIKey: "test", DisableTransparencyReport: true, AllowAttestationFallback: true},
				ShortSessionShards: 1,
			})
			require.NoError(t, err)
			defer mgr.Close()
			h := &handler{manager: mgr, models: []string{"test-model"}}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			w := &failingResponsesWriter{ResponseRecorder: httptest.NewRecorder(), failEvent: event}
			h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"test-model","input":"hi","stream":true}`)).WithContext(ctx))
			assert.NoError(t, ctx.Err(), "must cancel the upstream without waiting for the caller's deadline")
			select {
			case <-backendDone:
			case <-ctx.Done():
				require.FailNow(t, "upstream request was not cancelled")
			}
			assert.Equal(t, 1, w.failures, "must stop writing after the first failure")
			assert.NotContains(t, w.Body.String(), "response.completed")
		})
	}
}

func TestWriteResponsesStreamWriteErrors(t *testing.T) {
	// Propagate write failures at startup, during output and at the terminal event.
	for _, event := range []string{"response.created", "response.output_text.delta", "response.completed"} {
		t.Run(event, func(t *testing.T) {
			chunks := make(chan sdk.ChatCompletionChunk, 1)
			chunks <- sdk.ChatCompletionChunk{Content: "hello"}
			close(chunks)
			completion := &sdk.ChatCompletion{Chunks: chunks, FinishReason: "stop"}
			w := &failingResponsesWriter{ResponseRecorder: httptest.NewRecorder(), failEvent: event}
			_, err := (&handler{}).writeResponsesStream(w, completion, &responseapi.ResponsesRequest{}, "r", "m")
			assert.ErrorIs(t, err, io.ErrClosedPipe)
			assert.Equal(t, 1, w.failures, "must stop writing after the first failure")
		})
	}
}

// TestResponsesStreamGatewayID verifies that the first event identifies the attempt
// that produced output, including failures and empty streams before any delta.
func TestResponsesStreamGatewayID(t *testing.T) {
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
			_, err := (&handler{}).writeResponsesStream(rr, completion, &responseapi.ResponsesRequest{}, "resp_local", "model")
			require.NoError(t, err)
			frames := strings.Split(rr.Body.String(), "\n\n")
			require.Contains(t, frames[0], `"id":"resp_`+tc.want+`"`)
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
