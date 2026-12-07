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

package proxy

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
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// TestRouterModes preserves legacy routes while exposing only the selected combined APIs.
func TestRouterModes(t *testing.T) {
	for _, mode := range []Mode{OpenAI, Anthropic, Combined} {
		t.Run(mode.command(), func(t *testing.T) {
			h := newRouter(mode, nil, config{})
			for _, path := range []string{"/v1/chat/completions", "/chat/completions", "/v1/responses", "/responses", "/v1/messages", "/messages", "/v1/completions", "/completions", "/v1/models", "/models", "/unknown", "/v1/messages/"} {
				t.Run(path, func(t *testing.T) {
					models := path == "/v1/models" || path == "/models"
					messages := path == "/v1/messages" || path == "/messages"
					chat := path == "/v1/chat/completions" || path == "/chat/completions" || path == "/v1/responses" || path == "/responses"
					completions := path == "/v1/completions" || path == "/completions"
					enabled := (mode == OpenAI && (models || chat || completions)) || (mode == Anthropic && (models || messages)) || (mode == Combined && (chat || messages))
					for _, method := range []string{http.MethodGet, http.MethodPost} {
						rr := httptest.NewRecorder()
						h.ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(`{}`)))
						want := http.StatusNotFound
						if enabled {
							want = http.StatusMethodNotAllowed
							if models && method == http.MethodGet {
								want = http.StatusOK
							}
							if !models && method == http.MethodPost {
								want = http.StatusBadRequest
							}
						}
						assert.Equal(t, want, rr.Code, "%s %s: %s", method, path, rr.Body.String())
						if enabled && !models && messages {
							assert.Contains(t, rr.Body.String(), `"type":"error"`)
						}
					}
				})
			}
		})
	}
}

// TestRouterDebugLogging checks request logging and a single response log at the shared boundary.
func TestRouterDebugLogging(t *testing.T) {
	previous := log.Writer()
	t.Cleanup(func() { log.SetOutput(previous) })
	for _, enabled := range []bool{false, true} {
		for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
			var logs bytes.Buffer
			log.SetOutput(&logs)
			h := newRouter(Combined, nil, config{debug: enabled})
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"debug_marker":`)))
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			if enabled {
				assert.Contains(t, logs.String(), "debug_marker")
				assert.Equal(t, 1, strings.Count(logs.String(), "proxy HTTP response"))
			} else {
				assert.NotContains(t, logs.String(), "debug_marker")
				assert.NotContains(t, logs.String(), "proxy HTTP response")
			}
		}
	}
}

// gatewayFixture exercises the real SDK negotiation/encryption path with local test keys.
// Attestation fallback is enabled only for this synthetic backend.
type gatewayFixture struct {
	t             *testing.T
	signingKey    *ecdsa.PrivateKey
	publicKey     string
	mu            sync.Mutex
	keys          map[string][]byte
	negotiations  atomic.Int32
	calls         atomic.Int32
	failNext      atomic.Bool
	retryNext     atomic.Bool
	streamStarted chan struct{}
	streamRelease chan struct{}

	serviceTier        string
	tierOnFinishOnly   bool
	innerOverflow      string
	failNegotiationAt  int32
	malformedInference bool
}

func newGatewayFixture(t *testing.T) *gatewayFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pem, err := utils.ConvertECDSAPubKeyToPEM(&key.PublicKey)
	require.NoError(t, err)
	return &gatewayFixture{t: t, signingKey: key, publicKey: pem, keys: make(map[string][]byte), streamStarted: make(chan struct{}, 1), streamRelease: make(chan struct{})}
}

func (g *gatewayFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input struct {
			Action          string `json:"action"`
			ClientPublicKey string `json:"client_public_key"`
		} `json:"input"`
		Parameters struct {
			Stream bool `json:"stream"`
		} `json:"parameters"`
	}
	if !assert.NoError(g.t, json.NewDecoder(r.Body).Decode(&req)) {
		return
	}
	identity := r.Header.Get("Authorization") + ":" + r.Header.Get("X-DashScope-SessionId")
	if req.Input.Action == "key_negotiation" {
		if g.negotiations.Add(1) == g.failNegotiationAt {
			w.Header().Set("x-dashscope-inner-ptu-overflow", "true")
			http.Error(w, "key negotiation failed", http.StatusBadRequest)
			return
		}
		client, err := utils.ParseECDSAPubKeyFromPEM(req.Input.ClientPublicKey)
		if !assert.NoError(g.t, err) {
			return
		}
		clientRaw, err := utils.MarshalECDHPublicKey(client)
		if !assert.NoError(g.t, err) {
			return
		}
		eph, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if !assert.NoError(g.t, err) {
			return
		}
		ephRaw, err := utils.MarshalECDHPublicKey(&eph.PublicKey)
		if !assert.NoError(g.t, err) {
			return
		}
		ephPEM, err := utils.ConvertECDSAPubKeyToPEM(&eph.PublicKey)
		if !assert.NoError(g.t, err) {
			return
		}
		signature, err := utils.SignECDSAPublicKey(&eph.PublicKey, g.signingKey)
		if !assert.NoError(g.t, err) {
			return
		}
		secret, err := utils.ComputeECDHSharedSecret(eph, clientRaw)
		if !assert.NoError(g.t, err) {
			return
		}
		key, err := utils.DeriveSessionKey(secret, clientRaw, ephRaw)
		if !assert.NoError(g.t, err) {
			return
		}
		g.mu.Lock()
		g.keys[identity] = key
		g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		assert.NoError(g.t, json.NewEncoder(w).Encode(map[string]any{"output": sdk.KeyNegotiationOutput{
			ProtocolVersion: 1, SessionKeyID: "fixture-key",
			AttestationBundle: attestation.AttestationBundle{ServerPublicKey: g.publicKey, EphemeralKeyShare: ephPEM, Signature: base64.StdEncoding.EncodeToString(signature)},
		}}))
		return
	}
	if !assert.Equal(g.t, "inference", req.Input.Action) {
		return
	}
	g.calls.Add(1)
	if g.retryNext.Swap(false) {
		w.Header().Set("x-dashscope-inner-ptu-overflow", "true")
		w.Header().Set("X-Request-Id", "first-attempt")
		if !req.Parameters.Stream {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			fmt.Fprint(w, `{"code":"UnprocessableEntity","message":"Failed to decrypt request payload."}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "event:error\n:HTTP_STATUS/422\ndata:{\"code\":\"UnprocessableEntity\",\"message\":\"Failed to decrypt request payload.\"}\n\n")
		return
	}
	if g.innerOverflow != "" {
		w.Header().Set("x-dashscope-inner-ptu-overflow", g.innerOverflow)
	}
	if g.malformedInference {
		if req.Parameters.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\n\n")
		} else {
			fmt.Fprint(w, "{")
		}
		return
	}
	if g.failNext.Swap(false) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":"InvalidParameter","message":"fixture rejection","request_id":"fixture-error"}`))
		return
	}
	g.mu.Lock()
	key := g.keys[identity]
	g.mu.Unlock()
	if !assert.NotEmpty(g.t, key, "inference must use its credential's negotiated key") {
		return
	}
	encrypted, err := utils.EncryptWithAESGCM([]byte("fixture answer"), key)
	if !assert.NoError(g.t, err) {
		return
	}
	message := &sdk.ResponseMessage{Role: "assistant", Content: base64.StdEncoding.EncodeToString(encrypted)}
	frame := func(choice sdk.InferenceChoice) map[string]any {
		usage := map[string]any{"input_tokens": 3, "output_tokens": 2, "total_tokens": 5}
		frame := map[string]any{"request_id": "fixture-request", "output": sdk.InferenceOutput{ProtocolVersion: 1, Choices: []sdk.InferenceChoice{choice}}, "usage": usage}
		if g.serviceTier != "" {
			if !g.tierOnFinishOnly || choice.FinishReason != "" {
				frame["x_service_tier"] = g.serviceTier
			}
		}
		if g.serviceTier != "" && g.innerOverflow != "true" {
			usage["prompt_tokens_details"] = map[string]int{"cached_tokens": 1, "provisioned_tokens": 4}
			usage["output_tokens_details"] = map[string]int{"reasoning_tokens": 1, "provisioned_tokens": 0}
		}
		return frame
	}
	w.Header().Set("X-Request-Id", "fixture-request")
	if !req.Parameters.Stream {
		w.Header().Set("Content-Type", "application/json")
		assert.NoError(g.t, json.NewEncoder(w).Encode(frame(sdk.InferenceChoice{Index: 0, Message: message, FinishReason: "stop"})))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	delta, err := json.Marshal(frame(sdk.InferenceChoice{Index: 0, Delta: message}))
	if !assert.NoError(g.t, err) {
		return
	}
	_, _ = fmt.Fprintf(w, "data: %s\n\n", delta)
	w.(http.Flusher).Flush()
	g.streamStarted <- struct{}{}
	select {
	case <-r.Context().Done():
		return
	case <-g.streamRelease:
	}
	finish, err := json.Marshal(frame(sdk.InferenceChoice{Index: 0, FinishReason: "stop"}))
	if !assert.NoError(g.t, err) {
		return
	}
	_, _ = fmt.Fprintf(w, "data: %s\n\n", finish)
	w.(http.Flusher).Flush()
}

func fixtureRouter(t *testing.T, g *gatewayFixture, debug bool) http.Handler {
	t.Helper()
	t.Setenv("CMAAS_GATEWAY_EXTRA_HEADERS", "")
	server := httptest.NewServer(g)
	t.Cleanup(server.Close)
	manager, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
		Options:           sdk.Options{Endpoint: server.URL + "/api/v1/services", DisableTransparencyReport: true, AllowAttestationFallback: true},
		APIKeyPassthrough: true, ShortSessionShards: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, manager.Close()) })
	return newRouter(Combined, manager, config{maxConcurrency: 1, debug: debug, manager: sdk.SessionManagerOptions{APIKeyPassthrough: true}})
}

func fixtureRequest(path, key, model string, stream bool) *http.Request {
	body := map[string]any{"model": model, "stream": stream}
	if path == "/v1/responses" {
		body["input"] = "hello"
	} else {
		body["messages"] = []map[string]string{{"role": "user", "content": "hello"}}
		body["max_tokens"] = 32
	}
	data, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(data))
	req.Header.Set("X-Request-Id", "caller-provided-id")
	req.Header.Set("X-DashScope-CMaaS-Proxy-Affinity", "fixture-affinity")
	if path == "/v1/messages" {
		req.Header.Set("x-api-key", key)
	} else {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	return req
}

// TestCombinedManagerReuse verifies cross-protocol session reuse and credential/model isolation using real encryption.
func TestCombinedManagerReuse(t *testing.T) {
	g := newGatewayFixture(t)
	h := fixtureRouter(t, g, false)
	for _, key := range []string{"key-one", "key-two"} {
		for _, model := range []string{"test-model", "another-model"} {
			for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, fixtureRequest(path, key, model, false))
				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, []string{"fixture-request"}, rr.Result().Header["x-request-id"])
				assert.Contains(t, rr.Body.String(), "fixture answer")
				assert.Contains(t, rr.Body.String(), model)
			}
		}
	}
	assert.EqualValues(t, 4, g.negotiations.Load())
	assert.EqualValues(t, 12, g.calls.Load())
}

// TestCombinedConcurrencyStreamLifetime verifies shared slots stay occupied through the stream and release on completion/cancellation.
func TestCombinedConcurrencyStreamLifetime(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
		for _, cancelStream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cancel=%t", path, cancelStream), func(t *testing.T) {
				g := newGatewayFixture(t)
				h := fixtureRouter(t, g, true)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				rr := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					h.ServeHTTP(rr, fixtureRequest(path, "key-one", "test-model", true).WithContext(ctx))
				}()
				select {
				case <-g.streamStarted:
				case <-time.After(5 * time.Second):
					require.FailNow(t, "stream did not start")
				}
				for _, other := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
					rejected := httptest.NewRecorder()
					h.ServeHTTP(rejected, fixtureRequest(other, "key-two", "another-model", false))
					require.Equal(t, http.StatusTooManyRequests, rejected.Code, rejected.Body.String())
					assert.NotContains(t, rejected.Result().Header, "x-request-id")
					if other == "/v1/messages" {
						assert.Contains(t, rejected.Body.String(), "overloaded_error")
					} else {
						assert.Contains(t, rejected.Body.String(), "rate_limit_exceeded")
					}
				}
				assert.EqualValues(t, 1, g.calls.Load())
				assert.EqualValues(t, 1, g.negotiations.Load())
				if cancelStream {
					cancel()
				} else {
					close(g.streamRelease)
				}
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					require.FailNow(t, "stream did not finish")
				}
				if !cancelStream {
					assert.Equal(t, http.StatusOK, rr.Code)
					assert.Equal(t, []string{"fixture-request"}, rr.Result().Header["x-request-id"])
					assert.Contains(t, rr.Body.String(), "fixture answer")
					terminal := "[DONE]"
					if path == "/v1/responses" {
						terminal = "response.completed"
					}
					if path == "/v1/messages" {
						terminal = "message_stop"
					}
					assert.Contains(t, rr.Body.String(), terminal)
					assert.True(t, rr.Flushed, "debug logging must preserve HTTP flushing")
				}
				after := httptest.NewRecorder()
				h.ServeHTTP(after, fixtureRequest("/v1/messages", "key-one", "test-model", false))
				require.Equal(t, http.StatusOK, after.Code, after.Body.String())
			})
		}
	}
}

// TestGatewayResponseHeaderWireCase reads HTTP/1.1 directly since http.Client normalizes header names.
func TestGatewayResponseHeaderWireCase(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", path, stream), func(t *testing.T) {
				g := newGatewayFixture(t)
				g.innerOverflow = "true"
				close(g.streamRelease)
				server := httptest.NewServer(fixtureRouter(t, g, false))
				defer server.Close()
				conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 5*time.Second)
				require.NoError(t, err)
				defer conn.Close()
				require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
				req := fixtureRequest(path, "key-one", "test-model", stream)
				req.Close = true
				require.NoError(t, req.Write(conn))
				raw, err := io.ReadAll(conn)
				require.NoError(t, err)
				headers, _, ok := strings.Cut(string(raw), "\r\n\r\n")
				require.True(t, ok)
				lines := strings.Split(headers, "\r\n")
				assert.Contains(t, lines, "x-request-id: fixture-request")
				assert.Contains(t, lines, "x-dashscope-ptu-overflow: true")
				assert.Equal(t, 1, strings.Count(strings.ToLower(headers), "\r\nx-request-id:"))
				assert.Equal(t, 1, strings.Count(strings.ToLower(headers), "\r\nx-dashscope-ptu-overflow:"))
			})
		}
	}
}

// TestCombinedStreamRetryRequestID checks the client-visible header after the SDK reopens a stream.
func TestCombinedStreamRetryRequestID(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
		t.Run(path, func(t *testing.T) {
			g := newGatewayFixture(t)
			g.retryNext.Store(true)
			close(g.streamRelease)
			h := fixtureRouter(t, g, false)
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, fixtureRequest(path, "key-one", "test-model", true))
			require.EqualValues(t, 2, g.calls.Load())
			assert.Empty(t, rr.Result().Header["x-dashscope-ptu-overflow"])
			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Contains(t, rr.Body.String(), "fixture answer")
			assert.Equal(t, []string{"fixture-request"}, rr.Result().Header["x-request-id"])
		})
	}
}

// TestCombinedConcurrencyFailureRelease verifies a gateway error does not leak capacity to another protocol.
func TestCombinedConcurrencyFailureRelease(t *testing.T) {
	g := newGatewayFixture(t)
	g.innerOverflow = "true"
	h := fixtureRouter(t, g, false)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
		g.failNext.Store(true)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, fixtureRequest(path, "key-one", "test-model", false))
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		assert.Contains(t, rr.Body.String(), "fixture-error")
		assert.Equal(t, []string{"fixture-error"}, rr.Result().Header["x-request-id"])
		assert.Equal(t, []string{"true"}, rr.Result().Header["x-dashscope-ptu-overflow"])
		after := httptest.NewRecorder()
		h.ServeHTTP(after, fixtureRequest("/v1/chat/completions", "key-one", "test-model", false))
		require.Equal(t, http.StatusOK, after.Code, after.Body.String())
	}
}

// TestLocalAPIPTUOverflow checks the header and body from the same encrypted inference.
func TestLocalAPIPTUOverflow(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
		for _, stream := range []bool{false, true} {
			for _, value := range []string{"true", "false", ""} {
				t.Run(fmt.Sprintf("%s/stream=%t/inner=%q", path, stream, value), func(t *testing.T) {
					g := newGatewayFixture(t)
					g.innerOverflow = value
					g.serviceTier = "ptu_default" // Deliberately present even on overflow.
					close(g.streamRelease)
					rr := httptest.NewRecorder()
					fixtureRouter(t, g, false).ServeHTTP(rr, fixtureRequest(path, "key", "test-model", stream))
					require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
					require.Contains(t, rr.Body.String(), "fixture answer")
					headers := rr.Result().Header // Snapshot at the first HTTP write.
					assert.Empty(t, headers.Values("x-dashscope-inner-ptu-overflow"))
					assert.NotContains(t, rr.Body.String(), "ptu-overflow")
					assert.NotContains(t, rr.Body.String(), `"service_tier"`)
					if value == "true" {
						assert.Equal(t, []string{"true"}, headers["x-dashscope-ptu-overflow"])
						assert.NotContains(t, rr.Body.String(), `"x_service_tier"`)
						assert.NotContains(t, rr.Body.String(), "provisioned_tokens")
					} else {
						assert.Empty(t, headers["x-dashscope-ptu-overflow"])
						assert.Contains(t, rr.Body.String(), `"x_service_tier":"ptu_default"`)
					}
				})
			}
		}
	}
}

// TestLocalAPIOverflowOnFailure distinguishes negotiation headers from the final inference response.
func TestLocalAPIOverflowOnFailure(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
		for _, stream := range []bool{false, true} {
			for _, failure := range []string{"negotiation", "renegotiation", "upstream400", "malformed"} {
				t.Run(fmt.Sprintf("%s/stream=%t/%s", path, stream, failure), func(t *testing.T) {
					g := newGatewayFixture(t)
					g.innerOverflow = "true"
					switch failure {
					case "negotiation":
						g.failNegotiationAt = 1
					case "renegotiation":
						g.retryNext.Store(true)
						g.failNegotiationAt = 2
					}
					g.failNext.Store(failure == "upstream400")
					g.malformedInference = failure == "malformed"
					rr := httptest.NewRecorder()
					fixtureRouter(t, g, false).ServeHTTP(rr, fixtureRequest(path, "key", "test-model", stream))
					headers := rr.Result().Header
					assert.Empty(t, headers.Values("x-dashscope-inner-ptu-overflow"))
					if g.failNegotiationAt != 0 {
						assert.Equal(t, g.failNegotiationAt, g.negotiations.Load())
						assert.Equal(t, g.failNegotiationAt-1, g.calls.Load())
						assert.Empty(t, headers["x-dashscope-ptu-overflow"])
					} else {
						assert.EqualValues(t, 1, g.calls.Load())
						assert.Equal(t, []string{"true"}, headers["x-dashscope-ptu-overflow"])
					}
					if failure == "renegotiation" && stream && path != "/v1/chat/completions" {
						assert.Equal(t, http.StatusOK, rr.Code)
						assert.Contains(t, rr.Body.String(), "key negotiation failed")
					} else if !g.malformedInference {
						assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
					} else if stream && path != "/v1/chat/completions" {
						assert.Equal(t, http.StatusOK, rr.Code)
						assert.Contains(t, rr.Body.String(), "failed to parse HTTP stream event")
					} else {
						assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
					}
				})
			}
		}
	}
}

// TestMessagesAndResponsesReservedUsage checks customer-visible paths through the shared SDK.
func TestMessagesAndResponsesReservedUsage(t *testing.T) {
	for _, path := range []string{"/v1/messages", "/v1/responses"} {
		for _, tc := range []struct {
			name, tier   string
			stream, late bool
		}{
			{"JSONReserved", "ptu_default", false, false}, {"JSONPublic", "", false, false},
			{"StreamReserved", "ptu_fast", true, false}, {"StreamLateTier", "ptu_fast", true, true}, {"StreamPublic", "", true, false},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				g := newGatewayFixture(t)
				g.serviceTier, g.tierOnFinishOnly = tc.tier, tc.late
				close(g.streamRelease)
				rr := httptest.NewRecorder()
				fixtureRouter(t, g, false).ServeHTTP(rr, fixtureRequest(path, "key", "test-model", tc.stream))
				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				require.Contains(t, rr.Body.String(), "fixture answer")
				var result map[string]json.RawMessage
				if !tc.stream {
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &result))
				} else {
					for _, line := range strings.Split(rr.Body.String(), "\n") {
						data, ok := strings.CutPrefix(line, "data: ")
						if !ok {
							continue
						}
						var event struct {
							Type     string                     `json:"type"`
							Message  map[string]json.RawMessage `json:"message"`
							Response map[string]json.RawMessage `json:"response"`
							Usage    json.RawMessage            `json:"usage"`
						}
						require.NoError(t, json.Unmarshal([]byte(data), &event))
						switch event.Type {
						case "response.created", "response.in_progress", "message_start":
							obj := event.Response
							if event.Type == "message_start" {
								require.NoError(t, json.Unmarshal(event.Message["usage"], &obj))
							}
							if tc.tier != "" && !tc.late {
								assert.JSONEq(t, fmt.Sprintf("%q", tc.tier), string(obj["x_service_tier"]))
							} else {
								assert.NotContains(t, obj, "x_service_tier")
							}
							assert.NotContains(t, data, "provisioned_tokens")
						case "response.completed":
							result = event.Response
						case "message_delta":
							result = map[string]json.RawMessage{"usage": event.Usage}
						default:
							assert.NotContains(t, data, "service_tier")
							assert.NotContains(t, data, "provisioned_tokens")
						}
					}
				}
				require.NotNil(t, result)
				var usage map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(result["usage"], &usage))
				tierObject, inputKey := result, "input_tokens_details"
				if path == "/v1/messages" {
					tierObject, inputKey = usage, "prompt_tokens_details"
					assert.NotContains(t, result, "service_tier")
					assert.NotContains(t, result, "x_service_tier")
				} else {
					assert.NotContains(t, usage, "service_tier")
					assert.NotContains(t, usage, "x_service_tier")
				}
				if tc.tier == "" {
					assert.NotContains(t, tierObject, "x_service_tier")
					assert.NotContains(t, rr.Body.String(), "provisioned_tokens")
					return
				}
				assert.JSONEq(t, fmt.Sprintf("%q", tc.tier), string(tierObject["x_service_tier"]))
				if path == "/v1/messages" {
					assert.JSONEq(t, `{"provisioned_tokens":4}`, string(usage[inputKey]))
					assert.JSONEq(t, `{"provisioned_tokens":0}`, string(usage["output_tokens_details"]))
					assert.Equal(t, "2", string(usage["input_tokens"]))
					assert.Equal(t, "1", string(usage["cache_read_input_tokens"]))
				} else {
					assert.JSONEq(t, `{"cached_tokens":1,"provisioned_tokens":4}`, string(usage[inputKey]))
					assert.JSONEq(t, `{"reasoning_tokens":1,"provisioned_tokens":0}`, string(usage["output_tokens_details"]))
					assert.Equal(t, "3", string(usage["input_tokens"]))
				}
				assert.Equal(t, "2", string(usage["output_tokens"]))
			})
		}
	}
}
