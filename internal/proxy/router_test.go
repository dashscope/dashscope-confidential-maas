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
	"log"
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
	streamStarted chan struct{}
	streamRelease chan struct{}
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
		g.negotiations.Add(1)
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
		return map[string]any{"request_id": "fixture-request", "output": sdk.InferenceOutput{ProtocolVersion: 1, Choices: []sdk.InferenceChoice{choice}}, "usage": map[string]int{"input_tokens": 3, "output_tokens": 2, "total_tokens": 5}}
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

// TestCombinedConcurrencyFailureRelease verifies a gateway error does not leak capacity to another protocol.
func TestCombinedConcurrencyFailureRelease(t *testing.T) {
	g := newGatewayFixture(t)
	h := fixtureRouter(t, g, false)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
		g.failNext.Store(true)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, fixtureRequest(path, "key-one", "test-model", false))
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		assert.Contains(t, rr.Body.String(), "fixture-error")
		after := httptest.NewRecorder()
		h.ServeHTTP(after, fixtureRequest("/v1/chat/completions", "key-one", "test-model", false))
		require.Equal(t, http.StatusOK, after.Code, after.Body.String())
	}
}
