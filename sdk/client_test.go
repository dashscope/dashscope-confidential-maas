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

package sdk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/tdx"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"

	"github.com/gorilla/websocket"
	"github.com/patrickmn/go-cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChatRejectsNilRequest(t *testing.T) {
	client := &Client{}

	_, err := client.Chat(context.Background(), nil)

	require.Error(t, err)
	assert.IsType(t, &ValidationError{}, err)
	assert.Equal(t, "request is required", err.Error())
}

// TestNewClientOwnsTEEVerifier verifies stateful TEE verifiers are isolated per client.
func TestNewClientOwnsTEEVerifier(t *testing.T) {
	options := &Options{
		Endpoint:                  "https://example.com/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		DisableTransparencyReport: true,
	}

	firstClient, err := NewClient(options)
	require.NoError(t, err)
	defer firstClient.Close()
	secondClient, err := NewClient(options)
	require.NoError(t, err)
	defer secondClient.Close()

	firstVerifier, ok := firstClient.teeVerifiers["TDX"].(*tdxVerifier)
	require.True(t, ok)
	secondVerifier, ok := secondClient.teeVerifiers["TDX"].(*tdxVerifier)
	require.True(t, ok)
	require.NotNil(t, firstVerifier.quoteVerifier)
	require.NotNil(t, secondVerifier.quoteVerifier)
	assert.NotSame(t, firstVerifier, secondVerifier)
	assert.NotSame(t, firstVerifier.quoteVerifier, secondVerifier.quoteVerifier)
}

// TestNewClientMergesGatewayExtraHeaders verifies options override environment headers by name.
func TestNewClientMergesGatewayExtraHeaders(t *testing.T) {
	t.Setenv(gatewayExtraHeadersEnv, "Authorization=Bearer environment-token,X-Environment=enabled,X-Shared=environment")
	optionHeaders := http.Header{
		"Authorization": {"Bearer option-token"},
		"X-Option":      {"enabled"},
		"X-Shared":      {"option"},
	}
	client, err := NewClient(&Options{
		Endpoint:                  "https://example.com/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		GatewayExtraHeaders:       optionHeaders,
		DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	defer client.Close()

	assert.Equal(t, "Bearer option-token", client.gatewayExtraHeaders.Get("Authorization"))
	assert.Equal(t, "enabled", client.gatewayExtraHeaders.Get("X-Environment"))
	assert.Equal(t, "enabled", client.gatewayExtraHeaders.Get("X-Option"))
	assert.Equal(t, "option", client.gatewayExtraHeaders.Get("X-Shared"))

	optionHeaders.Set("Authorization", "Bearer mutated-token")
	assert.Equal(t, "Bearer option-token", client.gatewayExtraHeaders.Get("Authorization"))
	t.Setenv(gatewayExtraHeadersEnv, "Authorization=Bearer changed-environment-token")
	assert.Equal(t, "Bearer option-token", client.gatewayExtraHeaders.Get("Authorization"))
}

// TestNewClientRejectsInvalidGatewayExtraHeaders verifies malformed environment and option headers fail early.
func TestNewClientRejectsInvalidGatewayExtraHeaders(t *testing.T) {
	t.Setenv(gatewayExtraHeadersEnv, "Authorization=top-secret%zz")
	_, err := NewClient(&Options{Endpoint: "https://example.com/api/v1/services", APIKey: "key", Model: "model"})
	require.Error(t, err)
	assert.ErrorContains(t, err, gatewayExtraHeadersEnv)
	assert.NotContains(t, err.Error(), "top-secret")

	t.Setenv(gatewayExtraHeadersEnv, "")
	_, err = NewClient(&Options{
		Endpoint:            "https://example.com/api/v1/services",
		APIKey:              "key",
		Model:               "model",
		GatewayExtraHeaders: http.Header{"Bad Header": {"value"}},
	})
	assert.ErrorContains(t, err, "GatewayExtraHeaders")

	_, err = NewClient(&Options{
		Endpoint: "https://example.com/api/v1/services",
		APIKey:   "key",
		Model:    "model",
		GatewayExtraHeaders: http.Header{
			"Authorization": {"Bearer first"},
			"authorization": {"Bearer second"},
		},
	})
	assert.ErrorContains(t, err, "duplicate HTTP header name")
}

// TestPubKeyCacheExpiry verifies cached public keys expire after their configured TTL.
func TestPubKeyCacheExpiry(t *testing.T) {
	client := &Client{
		pubKeyCache: cache.New(100*time.Millisecond, 50*time.Millisecond),
	}

	pubKey := "test-pubkey"
	result := &AttestationResult{
		VerifiedAt: time.Now(),
	}

	// Add to cache
	client.addPubKeyCache(pubKey, result)

	// Should find it immediately
	cached := client.findPubKeyCache(pubKey)
	require.NotNil(t, cached)

	// Wait for expiry + cleanup interval
	time.Sleep(200 * time.Millisecond)

	// Should not find it after expiry
	cached = client.findPubKeyCache(pubKey)
	assert.Nil(t, cached)

	// Cache should be empty after cleanup
	assert.Equal(t, 0, client.pubKeyCache.ItemCount())
}

// TestPubKeyCacheNoDuplicate verifies adding the same public key updates one cache entry.
func TestPubKeyCacheNoDuplicate(t *testing.T) {
	client := &Client{
		pubKeyCache: cache.New(1*time.Hour, 2*time.Hour),
	}

	pubKey := "test-pubkey"
	result := &AttestationResult{
		VerifiedAt: time.Now(),
	}

	// Add same key twice
	client.addPubKeyCache(pubKey, result)
	client.addPubKeyCache(pubKey, result)

	// Should only have one entry (go-cache overwrites on duplicate Set)
	assert.Equal(t, 1, client.pubKeyCache.ItemCount())
}

// TestPubKeyCacheMultipleKeys verifies distinct server public keys are cached independently.
func TestPubKeyCacheMultipleKeys(t *testing.T) {
	client := &Client{
		pubKeyCache: cache.New(1*time.Hour, 2*time.Hour),
	}

	// Add multiple keys (simulating load balancer with multiple backends)
	for i := 0; i < 5; i++ {
		pubKey := string(rune('A' + i)) // "A", "B", "C", "D", "E"
		result := &AttestationResult{
			VerifiedAt: time.Now(),
		}
		client.addPubKeyCache(pubKey, result)
	}

	// Should have 5 entries
	assert.Equal(t, 5, client.pubKeyCache.ItemCount())

	// Should find each key
	for i := 0; i < 5; i++ {
		pubKey := string(rune('A' + i))
		cached := client.findPubKeyCache(pubKey)
		assert.NotNil(t, cached)
	}
}

// TestEstablishHTTPSessionGeneratesSessionID verifies HTTP session ids are independent from request ids.
func TestEstablishHTTPSessionGeneratesSessionID(t *testing.T) {
	serverSigningKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serverPubKeyPEM, err := utils.ConvertECDSAPubKeyToPEM(&serverSigningKey.PublicKey)
	require.NoError(t, err)

	var gotSessionID string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSessionID = r.Header.Get(dashScopeSessionIDHeader)

		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		clientPubKeyPEM, _ := req.Input["client_public_key"].(string)
		require.NotEmpty(t, clientPubKeyPEM)

		ephemeralKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		ephemeralPEM, err := utils.ConvertECDSAPubKeyToPEM(&ephemeralKey.PublicKey)
		require.NoError(t, err)
		signature, err := utils.SignECDSAPublicKey(&ephemeralKey.PublicKey, serverSigningKey)
		require.NoError(t, err)

		output, err := json.Marshal(KeyNegotiationOutput{
			ProtocolVersion: 1,
			SessionKeyID:    "key-001",
			AttestationBundle: attestation.AttestationBundle{
				ServerPublicKey:   serverPubKeyPEM,
				EphemeralKeyShare: ephemeralPEM,
				Signature:         base64.StdEncoding.EncodeToString(signature),
			},
		})
		require.NoError(t, err)

		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(dashScopeGatewayHTTPResponse{
			Output: output,
			Usage:  json.RawMessage(`{}`),
		}))
	}))
	defer server.Close()

	client, err := NewClient(&Options{
		Endpoint: server.URL + "/api/v1/services",
		APIKey:   "test-api-key",
		Model:    "test-model",
	})
	require.NoError(t, err)
	client.addPubKeyCache(serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})
	transport, ok := client.transport.(*httpTransport)
	require.True(t, ok)

	session, err := transport.sessionForRequest(context.Background(), nil, false, nil)
	require.NoError(t, err)
	defer session.Close()
	defer client.Close()

	require.NotEmpty(t, gotSessionID)
	assert.Equal(t, gotSessionID, transport.current.sessionID)
	assert.Equal(t, "key-001", transport.current.sessionKeyID)
}

type httpRecoveryTestServer struct {
	t                *testing.T
	serverSigningKey *ecdsa.PrivateKey
	serverPubKeyPEM  string

	mu              sync.Mutex
	sessionKeys     map[httpRecoverySessionKey][]byte
	keyNegotiations int
	inferences      int
	sessionIDs      []string
	plaintexts      []string
	ciphertexts     []string
}

type httpRecoverySessionKey struct {
	sessionID string
	keyID     string
}

func newHTTPRecoveryTestServer(t *testing.T) *httpRecoveryTestServer {
	t.Helper()

	serverSigningKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serverPubKeyPEM, err := utils.ConvertECDSAPubKeyToPEM(&serverSigningKey.PublicKey)
	require.NoError(t, err)

	return &httpRecoveryTestServer{
		t:                t,
		serverSigningKey: serverSigningKey,
		serverPubKeyPEM:  serverPubKeyPEM,
		sessionKeys:      make(map[httpRecoverySessionKey][]byte),
	}
}

func (s *httpRecoveryTestServer) handleKeyNegotiation(w http.ResponseWriter, r *http.Request, req dashScopeGatewayHTTPRequest) {
	s.t.Helper()

	sessionID := r.Header.Get(dashScopeSessionIDHeader)
	require.NotEmpty(s.t, sessionID)

	clientPubKeyPEM, _ := req.Input["client_public_key"].(string)
	require.NotEmpty(s.t, clientPubKeyPEM)
	clientPubKey, err := utils.ParseECDSAPubKeyFromPEM(clientPubKeyPEM)
	require.NoError(s.t, err)
	clientPubKeyRaw, err := utils.MarshalECDHPublicKey(clientPubKey)
	require.NoError(s.t, err)

	ephemeralKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(s.t, err)
	ephemeralPubKeyRaw, err := utils.MarshalECDHPublicKey(&ephemeralKey.PublicKey)
	require.NoError(s.t, err)
	sharedSecret, err := utils.ComputeECDHSharedSecret(ephemeralKey, clientPubKeyRaw)
	require.NoError(s.t, err)
	sessionKey, err := utils.DeriveSessionKey(sharedSecret, clientPubKeyRaw, ephemeralPubKeyRaw)
	clear(sharedSecret)
	require.NoError(s.t, err)

	ephemeralPEM, err := utils.ConvertECDSAPubKeyToPEM(&ephemeralKey.PublicKey)
	require.NoError(s.t, err)
	signature, err := utils.SignECDSAPublicKey(&ephemeralKey.PublicKey, s.serverSigningKey)
	require.NoError(s.t, err)

	s.mu.Lock()
	s.keyNegotiations++
	sessionKeyID := "key-" + strconv.Itoa(s.keyNegotiations)
	s.sessionIDs = append(s.sessionIDs, sessionID)
	s.sessionKeys[httpRecoverySessionKey{sessionID: sessionID, keyID: sessionKeyID}] = sessionKey
	s.mu.Unlock()

	output, err := json.Marshal(KeyNegotiationOutput{
		ProtocolVersion: 1,
		SessionKeyID:    sessionKeyID,
		AttestationBundle: attestation.AttestationBundle{
			ServerPublicKey:   s.serverPubKeyPEM,
			EphemeralKeyShare: ephemeralPEM,
			Signature:         base64.StdEncoding.EncodeToString(signature),
		},
	})
	require.NoError(s.t, err)

	w.Header().Set("Content-Type", "application/json")
	require.NoError(s.t, json.NewEncoder(w).Encode(dashScopeGatewayHTTPResponse{
		Output: output,
		Usage:  json.RawMessage(`{}`),
	}))
}

func (s *httpRecoveryTestServer) recordInferenceRequest(r *http.Request, req dashScopeGatewayHTTPRequest) []byte {
	s.t.Helper()

	sessionID := r.Header.Get(dashScopeSessionIDHeader)
	sessionKeyID, _ := req.Input["session_key_id"].(string)
	require.NotEmpty(s.t, sessionKeyID)
	s.mu.Lock()
	sessionKey := append([]byte(nil), s.sessionKeys[httpRecoverySessionKey{sessionID: sessionID, keyID: sessionKeyID}]...)
	s.mu.Unlock()
	require.NotEmpty(s.t, sessionKey)

	rawMessages, err := json.Marshal(req.Input["messages"])
	require.NoError(s.t, err)
	var messages []Message
	require.NoError(s.t, json.Unmarshal(rawMessages, &messages))
	require.NotEmpty(s.t, messages)

	plaintext, err := decryptContent(messages[0].Content, sessionKey)
	require.NoError(s.t, err)

	s.mu.Lock()
	s.inferences++
	s.plaintexts = append(s.plaintexts, plaintext)
	s.ciphertexts = append(s.ciphertexts, messages[0].Content)
	s.mu.Unlock()

	return sessionKey
}

// tryRecordInferenceRequest is the lenient recordInferenceRequest: instead
// of failing the test it reports whether the payload decrypted with the
// session key the server currently holds, so handlers can mimic the gateway
// answering 422 to stale keys (e.g. rekeyed concurrently).
func (s *httpRecoveryTestServer) tryRecordInferenceRequest(r *http.Request, req dashScopeGatewayHTTPRequest) ([]byte, bool) {
	sessionID := r.Header.Get(dashScopeSessionIDHeader)
	sessionKeyID, _ := req.Input["session_key_id"].(string)
	s.mu.Lock()
	sessionKey := append([]byte(nil), s.sessionKeys[httpRecoverySessionKey{sessionID: sessionID, keyID: sessionKeyID}]...)
	s.mu.Unlock()
	if len(sessionKey) == 0 {
		return nil, false
	}
	rawMessages, err := json.Marshal(req.Input["messages"])
	if err != nil {
		return nil, false
	}
	var messages []Message
	if err := json.Unmarshal(rawMessages, &messages); err != nil || len(messages) == 0 {
		return nil, false
	}
	plaintext, err := decryptContent(messages[0].Content, sessionKey)
	if err != nil {
		return nil, false
	}
	s.mu.Lock()
	s.inferences++
	s.plaintexts = append(s.plaintexts, plaintext)
	s.ciphertexts = append(s.ciphertexts, messages[0].Content)
	s.mu.Unlock()
	return sessionKey, true
}

func (s *httpRecoveryTestServer) writeNonStreamInference(w http.ResponseWriter, sessionKey []byte, content string) {
	s.t.Helper()

	encryptedContent, err := encryptContent(content, sessionKey)
	require.NoError(s.t, err)
	output, err := json.Marshal(InferenceOutput{
		ProtocolVersion: 1,
		Choices: []InferenceChoice{{
			Index:        0,
			FinishReason: "stop",
			Message: &ResponseMessage{
				Role:    "assistant",
				Content: encryptedContent,
			},
		}},
	})
	require.NoError(s.t, err)

	w.Header().Set("Content-Type", "application/json")
	require.NoError(s.t, json.NewEncoder(w).Encode(dashScopeGatewayHTTPResponse{
		Output: output,
		Usage:  json.RawMessage(`{"input_tokens":1,"output_tokens":2,"total_tokens":3}`),
	}))
}

func (s *httpRecoveryTestServer) writeStreamInference(w http.ResponseWriter, sessionKey []byte, content string) {
	s.t.Helper()

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	encryptedContent, err := encryptContent(content, sessionKey)
	require.NoError(s.t, err)
	deltaOutput, err := json.Marshal(InferenceOutput{
		ProtocolVersion: 1,
		Choices: []InferenceChoice{{
			Index: 0,
			Delta: &ResponseMessage{Content: encryptedContent},
		}},
	})
	require.NoError(s.t, err)
	finishOutput, err := json.Marshal(InferenceOutput{
		ProtocolVersion: 1,
		Choices: []InferenceChoice{{
			Index:        0,
			FinishReason: "stop",
		}},
	})
	require.NoError(s.t, err)

	_, err = fmt.Fprintf(w, "data: %s\n\n", mustMarshalString(s.t, dashScopeGatewayHTTPResponse{Output: deltaOutput}))
	require.NoError(s.t, err)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	_, err = fmt.Fprintf(w, "data: %s\n\n", mustMarshalString(s.t, dashScopeGatewayHTTPResponse{
		Output: finishOutput,
		Usage:  json.RawMessage(`{"input_tokens":1,"output_tokens":2,"total_tokens":3}`),
	}))
	require.NoError(s.t, err)
}

func writeSessionUnavailable(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnprocessableEntity)
	_ = json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
		Code:    sessionKeyUnavailableCode,
		Message: "Session key unavailable. Please retry key negotiation.",
	})
}

func mustMarshalString(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return string(data)
}

func readSingleTransparencyReport(t *testing.T, dir string) TransparencyAuditRecord {
	t.Helper()
	path := filepath.Join(dir, fmt.Sprintf("reports-%s-%d.jsonl", time.Now().Format("2006-01-02"), os.Getpid()))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.Len(t, lines, 1)
	var record TransparencyAuditRecord
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &record))
	return record
}

// TestHTTPNonStreamFailureWritesTransparencyReport verifies gateway failures retain request and attestation metadata.
func TestHTTPNonStreamFailureWritesTransparencyReport(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			state.recordInferenceRequest(r, req)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-Id", "http-sync-failed")
			w.WriteHeader(http.StatusBadRequest)
			require.NoError(t, json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
				Code:      "InvalidParameter",
				Message:   "invalid max_tokens",
				RequestID: "http-sync-failed",
			}))
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	reportDir := t.TempDir()
	client, err := NewClient(&Options{
		Endpoint:              server.URL + "/api/v1/services",
		APIKey:                "test-api-key",
		Model:                 "test-model",
		TransparencyReportDir: reportDir,
	})
	require.NoError(t, err)
	client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})

	completion, err := client.Chat(context.Background(), &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "sync failure prompt"}},
	})
	require.Error(t, err)
	assert.Nil(t, completion)
	require.NoError(t, client.Close())

	record := readSingleTransparencyReport(t, reportDir)
	assert.Equal(t, "http-sync-failed", record.RequestID)
	assert.Equal(t, "failed", record.Status)
	assert.Contains(t, record.Error, "invalid max_tokens")
	require.Len(t, record.Prompt, 1)
	assert.Equal(t, "sync failure prompt", record.Prompt[0].Content)
	assert.NotEmpty(t, record.AttestationMaterialID)
}

// TestHTTPStreamFailureWritesTransparencyReport verifies final SSE errors are persisted after the stream ends.
func TestHTTPStreamFailureWritesTransparencyReport(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			state.recordInferenceRequest(r, req)
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.Header().Set("X-Request-Id", "http-stream-failed")
			w.WriteHeader(http.StatusBadRequest)
			data := mustMarshalString(t, dashScopeGatewayHTTPErrorResponse{
				Code:      "InvalidParameter",
				Message:   "stream failed",
				RequestID: "http-stream-failed",
			})
			_, err := fmt.Fprintf(w, "event:error\n:HTTP_STATUS/400\ndata:%s\n\n", data)
			require.NoError(t, err)
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	reportDir := t.TempDir()
	client, err := NewClient(&Options{
		Endpoint:              server.URL + "/api/v1/services",
		APIKey:                "test-api-key",
		Model:                 "test-model",
		TransparencyReportDir: reportDir,
	})
	require.NoError(t, err)
	client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})

	completion, err := client.Chat(context.Background(), &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "stream failure prompt"}},
		Stream:   true,
	})
	require.NoError(t, err)
	for range completion.Chunks {
	}
	<-completion.streamDone
	require.Error(t, completion.Error)
	require.NoError(t, client.Close())

	record := readSingleTransparencyReport(t, reportDir)
	assert.Equal(t, "http-stream-failed", record.RequestID)
	assert.Equal(t, "failed", record.Status)
	assert.Contains(t, record.Error, "stream failed")
	require.Len(t, record.Prompt, 1)
	assert.Equal(t, "stream failure prompt", record.Prompt[0].Content)
	assert.NotEmpty(t, record.AttestationMaterialID)
}

// TestHTTPClientCloseUnblocksUnreadStream verifies Client.Close returns even when the caller never consumes streaming chunks.
func TestHTTPClientCloseUnblocksUnreadStream(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	streamStarted := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			encryptedContent, err := encryptContent("chunk", sessionKey)
			require.NoError(t, err)
			output, err := json.Marshal(InferenceOutput{Choices: []InferenceChoice{{
				Delta: &ResponseMessage{Content: encryptedContent},
			}}})
			require.NoError(t, err)
			event := mustMarshalString(t, dashScopeGatewayHTTPResponse{Output: output})
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			require.NoError(t, http.NewResponseController(w).Flush())
			close(streamStarted)
			for range 20 {
				_, err := fmt.Fprintf(w, "data: %s\n\n", event)
				require.NoError(t, err)
				require.NoError(t, http.NewResponseController(w).Flush())
			}
			<-r.Context().Done()
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	client, err := NewClient(&Options{
		Endpoint:                  server.URL + "/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})

	completion, err := client.Chat(context.Background(), &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "long response"}},
		Stream:   true,
	})
	require.NoError(t, err)
	select {
	case <-streamStarted:
	case <-time.After(time.Second):
		require.FailNow(t, "HTTP stream did not start")
	}
	require.Eventually(t, func() bool {
		return len(completion.Chunks) == cap(completion.Chunks)
	}, time.Second, time.Millisecond, "HTTP stream did not block on its unread channel")

	closed := make(chan error, 1)
	go func() { closed <- client.Close() }()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Second):
		require.FailNow(t, "Client.Close blocked on an unread HTTP stream")
	}

	for range completion.Chunks {
	}
	assert.ErrorIs(t, completion.Error, context.Canceled)
}

// TestHTTPChatRecoversSessionUnavailable verifies non-streaming HTTP inference renegotiates and re-encrypts before replay.
func TestHTTPChatRecoversSessionUnavailable(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		action, _ := req.Input["action"].(string)
		switch action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.mu.Lock()
			inferenceCount := state.inferences
			state.mu.Unlock()
			if inferenceCount == 1 {
				writeSessionUnavailable(w)
				return
			}
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	client, err := NewClient(&Options{
		Endpoint:                  server.URL + "/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})

	completion, err := client.Chat(context.Background(), &ChatCompletionRequest{
		RequestID: "caller-request-id",
		Messages:  []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)
	require.NotNil(t, completion)
	assert.Equal(t, "answer", completion.Content)
	assert.Equal(t, 3, completion.Usage.TotalTokens)
	assert.Empty(t, completion.TaskID)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 2, state.keyNegotiations)
	assert.Equal(t, 2, state.inferences)
	require.Len(t, state.sessionIDs, 2)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1])
	assert.Equal(t, []string{"hello", "hello"}, state.plaintexts)
	require.Len(t, state.ciphertexts, 2)
	assert.NotEqual(t, state.ciphertexts[0], state.ciphertexts[1])
}

// TestHTTPChatStreamRecoversBeforeFirstChunk verifies HTTP streaming recovery happens only before output delivery.
func TestHTTPChatStreamRecoversBeforeFirstChunk(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		action, _ := req.Input["action"].(string)
		switch action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.mu.Lock()
			inferenceCount := state.inferences
			state.mu.Unlock()
			if inferenceCount == 1 {
				writeSessionUnavailable(w)
				return
			}
			state.writeStreamInference(w, sessionKey, "stream-answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	client, err := NewClient(&Options{
		Endpoint:                  server.URL + "/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})

	completion, err := client.Chat(context.Background(), &ChatCompletionRequest{
		RequestID: "caller-stream-request-id",
		Messages:  []Message{{Role: "user", Content: "hello"}},
		Stream:    true,
	})
	require.NoError(t, err)
	require.NotNil(t, completion)
	assert.Empty(t, completion.TaskID)

	var chunks []string
	for chunk := range completion.Chunks {
		chunks = append(chunks, chunk.Content)
	}

	require.NoError(t, completion.Error)
	assert.Equal(t, []string{"stream-answer"}, chunks)
	assert.Equal(t, 3, completion.Usage.TotalTokens)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 2, state.keyNegotiations)
	assert.Equal(t, 2, state.inferences)
	require.Len(t, state.sessionIDs, 2)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1])
	assert.Equal(t, []string{"hello", "hello"}, state.plaintexts)
}

// TestHTTPStreamRecoveryUsesRequestSnapshotAndFinalReportMetadata verifies asynchronous recovery is independent from caller mutation and reports the successful attempt.
func TestHTTPStreamRecoveryUsesRequestSnapshotAndFinalReportMetadata(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	firstStreamStarted := make(chan struct{})
	releaseFirstStream := make(chan struct{})
	var releaseOnce sync.Once
	releaseFirst := func() { releaseOnce.Do(func() { close(releaseFirstStream) }) }
	defer releaseFirst()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.mu.Lock()
			inferenceCount := state.inferences
			state.mu.Unlock()
			if inferenceCount == 1 {
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				w.Header().Set("X-Request-Id", "request-before-recovery")
				w.WriteHeader(http.StatusOK)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				close(firstStreamStarted)
				<-releaseFirstStream
				errorData := mustMarshalString(t, dashScopeGatewayHTTPErrorResponse{
					Code:      sessionKeyUnavailableCode,
					Message:   "Session key unavailable. Please retry key negotiation.",
					RequestID: "request-before-recovery",
				})
				_, err := fmt.Fprintf(w, "event:error\n:HTTP_STATUS/422\ndata:%s\n\n", errorData)
				require.NoError(t, err)
				return
			}
			w.Header().Set("X-Request-Id", "request-after-recovery")
			state.writeStreamInference(w, sessionKey, "stream-answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	reportDir := t.TempDir()
	client, err := NewClient(&Options{
		Endpoint:              server.URL + "/api/v1/services",
		APIKey:                "test-api-key",
		Model:                 "test-model",
		TransparencyReportDir: reportDir,
	})
	require.NoError(t, err)
	defer client.Close()
	client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})

	req := &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "original prompt"}},
		Stream:   true,
	}
	completion, err := client.Chat(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, "request-before-recovery", completion.InitialRequestID)
	select {
	case <-firstStreamStarted:
	case <-time.After(time.Second):
		require.FailNow(t, "first HTTP stream did not start")
	}

	req.Messages[0].Content = "mutated after Chat returned"
	releaseFirst()

	var chunks []string
	for chunk := range completion.Chunks {
		chunks = append(chunks, chunk.Content)
	}
	require.NoError(t, completion.Error)
	assert.Equal(t, []string{"stream-answer"}, chunks)
	assert.Equal(t, "request-after-recovery", completion.RequestID)
	require.NoError(t, client.Close())

	reportPath := filepath.Join(reportDir, fmt.Sprintf("reports-%s-%d.jsonl", time.Now().Format("2006-01-02"), os.Getpid()))
	reportData, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	var report TransparencyAuditRecord
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(reportData))), &report))
	assert.Equal(t, "request-after-recovery", report.RequestID)
	assert.Equal(t, "success", report.Status)
	assert.Empty(t, report.Error)
	require.Len(t, report.Prompt, 1)
	assert.Equal(t, "original prompt", report.Prompt[0].Content)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, []string{"original prompt", "original prompt"}, state.plaintexts)
}

// TestHTTPClientRunsConcurrentChatsWithOneNegotiation verifies one HTTP Client shares a session without serializing inference.
func TestHTTPClientRunsConcurrentChatsWithOneNegotiation(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	bothStarted := make(chan struct{})
	release := make(chan struct{})
	var startedOnce sync.Once
	var releaseOnce sync.Once
	releaseRequests := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseRequests()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.mu.Lock()
			inferenceCount := state.inferences
			state.mu.Unlock()
			if inferenceCount == 2 {
				startedOnce.Do(func() { close(bothStarted) })
			}
			<-release
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	client, err := NewClient(&Options{
		Endpoint:                  server.URL + "/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	defer client.Close()
	client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})

	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, chatErr := client.Chat(context.Background(), &ChatCompletionRequest{
				Messages: []Message{{Role: "user", Content: "hello"}},
			})
			errs <- chatErr
		}()
	}

	select {
	case <-bothStarted:
	case <-time.After(time.Second):
		require.FailNow(t, "HTTP Chat calls did not reach inference concurrently")
	}
	releaseRequests()
	for i := 0; i < 2; i++ {
		require.NoError(t, <-errs)
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 1, state.keyNegotiations)
	assert.Equal(t, 2, state.inferences)
}

// TestHTTPClientCoordinatesConcurrentRecovery verifies concurrent failures trigger only one replacement negotiation.
func TestHTTPClientCoordinatesConcurrentRecovery(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	firstAttemptsReady := make(chan struct{})
	var readyOnce sync.Once

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.mu.Lock()
			inferenceCount := state.inferences
			state.mu.Unlock()
			if inferenceCount <= 2 {
				if inferenceCount == 2 {
					readyOnce.Do(func() { close(firstAttemptsReady) })
				}
				<-firstAttemptsReady
				writeSessionUnavailable(w)
				return
			}
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	client, err := NewClient(&Options{
		Endpoint:                  server.URL + "/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	defer client.Close()
	client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})

	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, chatErr := client.Chat(context.Background(), &ChatCompletionRequest{
				Messages: []Message{{Role: "user", Content: "hello"}},
			})
			errs <- chatErr
		}()
	}
	for i := 0; i < 2; i++ {
		require.NoError(t, <-errs)
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 2, state.keyNegotiations)
	assert.Equal(t, 4, state.inferences)
	require.Len(t, state.sessionIDs, 2)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1])
}

// TestHTTPClientRecoveryDoesNotInvalidateInFlightRequest verifies replacing the current key leaves requests using the previous key intact.
func TestHTTPClientRecoveryDoesNotInvalidateInFlightRequest(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	firstInferenceStarted := make(chan struct{})
	releaseFirstInference := make(chan struct{})
	var releaseOnce sync.Once
	releaseFirst := func() { releaseOnce.Do(func() { close(releaseFirstInference) }) }
	defer releaseFirst()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.mu.Lock()
			inferenceCount := state.inferences
			state.mu.Unlock()
			switch inferenceCount {
			case 1:
				close(firstInferenceStarted)
				<-releaseFirstInference
				state.writeNonStreamInference(w, sessionKey, "answer-from-key-1")
			case 2:
				writeSessionUnavailable(w)
			default:
				state.writeNonStreamInference(w, sessionKey, "answer-from-key-2")
			}
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	client, err := NewClient(&Options{
		Endpoint:                  server.URL + "/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	defer client.Close()
	client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})

	type chatResult struct {
		completion *ChatCompletion
		err        error
	}
	firstResult := make(chan chatResult, 1)
	go func() {
		completion, chatErr := client.Chat(context.Background(), &ChatCompletionRequest{
			Messages: []Message{{Role: "user", Content: "request-using-key-1"}},
		})
		firstResult <- chatResult{completion: completion, err: chatErr}
	}()

	select {
	case <-firstInferenceStarted:
	case <-time.After(time.Second):
		releaseFirst()
		require.FailNow(t, "first inference did not start")
	}

	secondCompletion, err := client.Chat(context.Background(), &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "request-recovered-to-key-2"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "answer-from-key-2", secondCompletion.Content)

	transport, ok := client.transport.(*httpTransport)
	require.True(t, ok)
	transport.mu.Lock()
	currentKeyID := transport.current.sessionKeyID
	transport.mu.Unlock()
	assert.Equal(t, "key-2", currentKeyID)

	releaseFirst()
	result := <-firstResult
	require.NoError(t, result.err)
	require.NotNil(t, result.completion)
	assert.Equal(t, "answer-from-key-1", result.completion.Content)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 2, state.keyNegotiations)
	assert.Equal(t, 3, state.inferences)
	assert.Equal(t, []string{
		"request-using-key-1",
		"request-recovered-to-key-2",
		"request-recovered-to-key-2",
	}, state.plaintexts)
	require.Len(t, state.sessionIDs, 2)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1])
}

// TestHTTPClientRotatesSessionIDOnSecondRecovery verifies repeated sticky-path failures escape to a new path.
func TestHTTPClientRotatesSessionIDOnSecondRecovery(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.mu.Lock()
			inferenceCount := state.inferences
			state.mu.Unlock()
			if inferenceCount <= 2 {
				writeSessionUnavailable(w)
				return
			}
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	client, err := NewClient(&Options{
		Endpoint:                  server.URL + "/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	defer client.Close()
	client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})

	_, err = client.Chat(context.Background(), &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 3, state.keyNegotiations)
	assert.Equal(t, 3, state.inferences)
	require.Len(t, state.sessionIDs, 3)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1])
	assert.NotEqual(t, state.sessionIDs[1], state.sessionIDs[2])
}

func TestBuildParametersOmitsRequestID(t *testing.T) {
	params, err := buildParameters(&ChatCompletionRequest{
		RequestID: "req-123",
		Stream:    true,
		MaxTokens: Int(8),
	}, []byte("01234567890123456789012345678901"))
	require.NoError(t, err)

	if _, ok := params["request_id"]; ok {
		require.FailNow(t, "request_id must not be sent as a model parameter")
	}
	if _, ok := params["RequestID"]; ok {
		require.FailNow(t, "RequestID must not be sent as a model parameter")
	}
	assert.Equal(t, float64(8), params["max_tokens"])
}

func TestExtractResponseContentIncludesReasoningContent(t *testing.T) {
	sessionKey := []byte("01234567890123456789012345678901")
	encryptedContent, err := encryptContent("answer", sessionKey)
	require.NoError(t, err)
	encryptedReasoning, err := encryptContent("thinking", sessionKey)
	require.NoError(t, err)
	encryptedSecondContent, err := encryptContent("second answer", sessionKey)
	require.NoError(t, err)

	output, err := json.Marshal(InferenceOutput{
		Choices: []InferenceChoice{{
			Index:        0,
			FinishReason: "length",
			Message: &ResponseMessage{
				Role:             "assistant",
				Content:          encryptedContent,
				ReasoningContent: encryptedReasoning,
			},
		}, {
			Index:        1,
			FinishReason: "stop",
			Message: &ResponseMessage{
				Role:    "assistant",
				Content: encryptedSecondContent,
			},
		}},
	})
	require.NoError(t, err)
	usage, err := json.Marshal(TokenUsage{PromptTokens: 1, CompletionTokens: 2, TotalTokens: 3})
	require.NoError(t, err)

	parsedOutput, parsedUsage, err := parseInferenceResponse(&DashScopeMessage{
		Payload: DashScopePayload{
			Output: output,
			Usage:  usage,
		},
	})
	require.NoError(t, err)
	completion, err := completionFromInferenceResponse(parsedOutput, parsedUsage, sessionKey, nil)
	require.NoError(t, err)

	require.Len(t, completion.Choices, 2)
	assert.Equal(t, "answer", completion.Choices[0].Content)
	assert.Equal(t, "thinking", completion.Choices[0].ReasoningContent)
	assert.Empty(t, completion.Choices[0].Reasoning)
	assert.Equal(t, "length", completion.Choices[0].FinishReason)
	assert.Equal(t, 0, completion.Choices[0].Index)
	assert.Equal(t, 1, completion.Choices[1].Index)
	assert.Equal(t, "second answer", completion.Choices[1].Content)
	assert.Equal(t, "stop", completion.Choices[1].FinishReason)
	assert.Equal(t, TokenUsage{PromptTokens: 1, CompletionTokens: 2, TotalTokens: 3}, completion.Usage)
}

func TestExtractResponseContentWithReasoningField(t *testing.T) {
	sessionKey := []byte("01234567890123456789012345678901")
	encryptedContent, err := encryptContent("answer", sessionKey)
	require.NoError(t, err)
	encryptedReasoning, err := encryptContent("thinking", sessionKey)
	require.NoError(t, err)

	output := []byte(`{"choices":[{"message":{"role":"assistant","content":` +
		strconv.Quote(encryptedContent) + `,"reasoning":` + strconv.Quote(encryptedReasoning) + `}}]}`)

	parsedOutput, parsedUsage, err := parseInferenceResponse(&DashScopeMessage{
		Payload: DashScopePayload{Output: output},
	})
	require.NoError(t, err)
	completion, err := completionFromInferenceResponse(parsedOutput, parsedUsage, sessionKey, nil)
	require.NoError(t, err)

	require.Len(t, completion.Choices, 1)
	assert.Equal(t, "answer", completion.Choices[0].Content)
	assert.Empty(t, completion.Choices[0].ReasoningContent)
	assert.Equal(t, "thinking", completion.Choices[0].Reasoning)
}

func TestExtractResponseContentWithBothReasoningFields(t *testing.T) {
	sessionKey := []byte("01234567890123456789012345678901")
	encryptedContent, err := encryptContent("answer", sessionKey)
	require.NoError(t, err)
	encryptedReasoningContent, err := encryptContent("thinking-content", sessionKey)
	require.NoError(t, err)
	encryptedReasoning, err := encryptContent("thinking", sessionKey)
	require.NoError(t, err)

	output, err := json.Marshal(InferenceOutput{
		Choices: []InferenceChoice{{
			Message: &ResponseMessage{
				Role:             "assistant",
				Content:          encryptedContent,
				ReasoningContent: encryptedReasoningContent,
				Reasoning:        encryptedReasoning,
			},
		}},
	})
	require.NoError(t, err)

	parsedOutput, parsedUsage, err := parseInferenceResponse(&DashScopeMessage{
		Payload: DashScopePayload{Output: output},
	})
	require.NoError(t, err)
	completion, err := completionFromInferenceResponse(parsedOutput, parsedUsage, sessionKey, nil)
	require.NoError(t, err)

	require.Len(t, completion.Choices, 1)
	assert.Equal(t, "answer", completion.Choices[0].Content)
	assert.Equal(t, "thinking-content", completion.Choices[0].ReasoningContent)
	assert.Equal(t, "thinking", completion.Choices[0].Reasoning)
}

// TestWebSocketChatMutexSerializesCalls verifies that one WebSocket client allows only one active Chat lifecycle.
func TestWebSocketChatMutexSerializesCalls(t *testing.T) {
	transport := newWebSocketTransport(&Client{}, nil)

	transport.chatMu.Lock()
	acquiredSecond := make(chan struct{})

	go func() {
		transport.chatMu.Lock()
		defer transport.chatMu.Unlock()
		close(acquiredSecond)
	}()

	select {
	case <-acquiredSecond:
		require.FailNow(t, "second chat acquired lock before first released it")
	case <-time.After(25 * time.Millisecond):
	}

	transport.chatMu.Unlock()

	select {
	case <-acquiredSecond:
	case <-time.After(time.Second):
		require.FailNow(t, "second chat did not acquire lock after first released it")
	}
}

// TestWebSocketCloseWaitsForActiveChat verifies Close does not close a WebSocket session while Chat is active.
func TestWebSocketCloseWaitsForActiveChat(t *testing.T) {
	client := &Client{}
	transport := newWebSocketTransport(client, nil)
	client.transport = transport
	transport.chatMu.Lock()
	closed := make(chan error)

	go func() {
		closed <- client.Close()
	}()

	select {
	case err := <-closed:
		require.NoError(t, err)
		require.FailNow(t, "Close returned before active Chat lock was released")
	case <-time.After(25 * time.Millisecond):
	}

	transport.chatMu.Unlock()

	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Second):
		require.FailNow(t, "Close did not return after active Chat lock was released")
	}
}

// TestWebSocketClientCloseUnblocksUnreadStream verifies shutdown closes the socket and releases an unread streaming response.
func TestWebSocketClientCloseUnblocksUnreadStream(t *testing.T) {
	for _, reuseSession := range []bool{false, true} {
		t.Run(fmt.Sprintf("reuseSession=%t", reuseSession), func(t *testing.T) {
			clientConn, serverConn, cleanup := newTestWSPair(t)
			defer cleanup()

			requestReceived := make(chan struct{})
			connectionClosed := make(chan struct{})
			go func() {
				_, _, err := serverConn.ReadMessage()
				if err == nil {
					close(requestReceived)
					_, _, _ = serverConn.ReadMessage()
				}
				close(connectionClosed)
			}()

			streamShutdown, cancelStreams := context.WithCancel(context.Background())
			client := &Client{
				model:          "test-model",
				reuseSession:   reuseSession,
				streamShutdown: streamShutdown,
				cancelStreams:  cancelStreams,
			}
			transport := newWebSocketTransport(client, nil)
			client.transport = transport
			session := newWebSocketSession(clientConn, []byte("01234567890123456789012345678901"), nil, "task-unread-stream")
			transport.current = session

			req := &ChatCompletionRequest{
				Messages: []Message{{Role: "user", Content: "long response"}},
				Stream:   true,
			}
			var completion *ChatCompletion
			var err error
			if reuseSession {
				completion, err = client.Chat(context.Background(), req)
			} else {
				transport.chatMu.Lock()
				completion, err = transport.performInferenceStream(context.Background(), session, req, func() {
					transport.finishStreamChat(session, transport.chatMu.Unlock)
				})
			}
			require.NoError(t, err)
			select {
			case <-requestReceived:
			case <-time.After(time.Second):
				require.FailNow(t, "WebSocket stream request was not sent")
			}

			closed := make(chan error, 1)
			go func() { closed <- client.Close() }()
			select {
			case err := <-closed:
				require.NoError(t, err)
			case <-time.After(time.Second):
				require.FailNow(t, "Client.Close blocked on an unread WebSocket stream")
			}

			select {
			case _, ok := <-completion.Chunks:
				assert.False(t, ok)
			default:
				require.FailNow(t, "stream channel remained open after Client.Close")
			}
			assert.ErrorIs(t, completion.Error, context.Canceled)
			assert.Nil(t, transport.current)
			select {
			case <-connectionClosed:
			case <-time.After(time.Second):
				require.FailNow(t, "WebSocket connection remained open after Client.Close")
			}
		})
	}
}

func TestCloseSendsStopForReuseSession(t *testing.T) {
	sessionKey := []byte("01234567890123456789012345678901")
	received := make(chan DashScopeMessage, 1)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		require.NoError(t, err)
		defer conn.Close()

		var msg DashScopeMessage
		require.NoError(t, conn.ReadJSON(&msg))
		received <- msg

		require.NoError(t, conn.WriteJSON(DashScopeMessage{
			Header: DashScopeHeader{
				TaskID:     msg.Header.TaskID,
				Event:      "task-finished",
				StatusCode: 200,
				StatusName: "Success",
			},
			Payload: DashScopePayload{},
		}))
	}))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, _, err := websocket.DefaultDialer.DialContext(context.Background(), wsURL, nil)
	require.NoError(t, err)

	client := &Client{reuseSession: true}
	transport := newWebSocketTransport(client, nil)
	client.transport = transport
	transport.current = newWebSocketSession(conn, sessionKey, nil, "task-close")

	require.NoError(t, client.Close())
	assert.Nil(t, transport.current)

	select {
	case msg := <-received:
		assert.Equal(t, "task-close", msg.Header.TaskID)
		assert.Equal(t, "finish-task", msg.Header.Action)
		assert.Equal(t, "duplex", msg.Header.Streaming)
		assert.Equal(t, "stop", msg.Payload.Input["action"])
	case <-time.After(time.Second):
		require.FailNow(t, "server did not receive finish-task stop")
	}
}

// TestWebSocketNonStreamFailureWritesTransparencyReport verifies failed WS requests retain their task and attestation metadata.
func TestWebSocketNonStreamFailureWritesTransparencyReport(t *testing.T) {
	clientConn, serverConn, cleanup := newTestWSPair(t)
	defer cleanup()

	serverErr := make(chan error, 1)
	go func() {
		if _, _, err := serverConn.ReadMessage(); err != nil {
			serverErr <- err
			return
		}
		serverErr <- serverConn.WriteJSON(DashScopeMessage{Header: DashScopeHeader{
			TaskID:       "ws-sync-failed",
			Event:        "task-failed",
			ErrorName:    "InvalidParameter",
			ErrorMessage: "ws sync failed",
		}})
	}()

	reportDir := t.TempDir()
	client := &Client{
		model:        "test-model",
		reportWriter: newReportWriter(reportDir),
		reuseSession: true,
	}
	transport := newWebSocketTransport(client, nil)
	client.transport = transport
	transport.current = newWebSocketSession(clientConn, []byte("01234567890123456789012345678901"), &AttestationResult{
		VerifiedAt: time.Now(),
		Bundle:     attestation.AttestationBundle{TEEType: "TDX", Evidence: json.RawMessage(`{}`)},
	}, "ws-sync-failed")

	completion, err := client.Chat(context.Background(), &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "ws sync failure prompt"}},
	})
	require.Error(t, err)
	assert.Nil(t, completion)
	require.NoError(t, <-serverErr)
	client.reuseSession = false
	require.NoError(t, client.Close())

	record := readSingleTransparencyReport(t, reportDir)
	assert.Equal(t, "ws-sync-failed", record.RequestID)
	assert.Equal(t, "failed", record.Status)
	assert.Contains(t, record.Error, "ws sync failed")
	assert.NotEmpty(t, record.AttestationMaterialID)
}

// TestWebSocketStreamFailureWritesTransparencyReport verifies WS stream failures are recorded only after the final event.
func TestWebSocketStreamFailureWritesTransparencyReport(t *testing.T) {
	clientConn, serverConn, cleanup := newTestWSPair(t)
	defer cleanup()
	requestReceived := make(chan struct{})
	releaseError := make(chan struct{})
	serverErr := make(chan error, 1)
	go func() {
		if _, _, err := serverConn.ReadMessage(); err != nil {
			serverErr <- err
			return
		}
		close(requestReceived)
		<-releaseError
		serverErr <- serverConn.WriteJSON(DashScopeMessage{Header: DashScopeHeader{
			TaskID:       "ws-stream-failed",
			Event:        "task-failed",
			ErrorName:    "InvalidParameter",
			ErrorMessage: "ws stream failed",
		}})
	}()

	reportDir := t.TempDir()
	client := &Client{
		model:        "test-model",
		reportWriter: newReportWriter(reportDir),
		reuseSession: true,
	}
	transport := newWebSocketTransport(client, nil)
	client.transport = transport
	transport.current = newWebSocketSession(clientConn, []byte("01234567890123456789012345678901"), &AttestationResult{
		VerifiedAt: time.Now(),
		Bundle:     attestation.AttestationBundle{TEEType: "TDX", Evidence: json.RawMessage(`{}`)},
	}, "ws-stream-failed")

	req := &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "original ws stream prompt"}},
		Stream:   true,
	}
	completion, err := client.Chat(context.Background(), req)
	require.NoError(t, err)
	<-requestReceived
	req.Messages[0].Content = "mutated after Chat returned"
	close(releaseError)
	for range completion.Chunks {
	}
	<-completion.streamDone
	require.Error(t, completion.Error)
	require.NoError(t, <-serverErr)
	client.reuseSession = false
	require.NoError(t, client.Close())

	record := readSingleTransparencyReport(t, reportDir)
	assert.Equal(t, "ws-stream-failed", record.RequestID)
	assert.Equal(t, "failed", record.Status)
	assert.Contains(t, record.Error, "ws stream failed")
	require.Len(t, record.Prompt, 1)
	assert.Equal(t, "original ws stream prompt", record.Prompt[0].Content)
	assert.NotEmpty(t, record.AttestationMaterialID)
}

// TestChatStreamHoldsLockUntilChunksClose verifies streaming Chat holds the client lock until the stream ends.
func TestChatStreamHoldsLockUntilChunksClose(t *testing.T) {
	sessionKey := []byte("01234567890123456789012345678901")
	finishStream := make(chan struct{})
	serverErrors := make(chan error, 8)
	reportServerError := func(err error) bool {
		if err == nil {
			return false
		}
		serverErrors <- err
		return true
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if reportServerError(err) {
			return
		}
		defer conn.Close()

		_, _, err = conn.ReadMessage()
		if reportServerError(err) {
			return
		}

		encryptedChunk, err := encryptContent("hello", sessionKey)
		if reportServerError(err) {
			return
		}
		output, err := json.Marshal(InferenceOutput{
			Choices: []InferenceChoice{{Delta: &ResponseMessage{Content: encryptedChunk}}},
		})
		if reportServerError(err) {
			return
		}
		err = conn.WriteJSON(DashScopeMessage{
			Header:  DashScopeHeader{Event: "result-generated"},
			Payload: DashScopePayload{Output: output},
		})
		if reportServerError(err) {
			return
		}

		<-finishStream

		output, err = json.Marshal(InferenceOutput{
			Choices: []InferenceChoice{{FinishReason: "stop"}},
		})
		if reportServerError(err) {
			return
		}
		err = conn.WriteJSON(DashScopeMessage{
			Header:  DashScopeHeader{Event: "result-generated"},
			Payload: DashScopePayload{Output: output},
		})
		_ = reportServerError(err)
	}))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, _, err := websocket.DefaultDialer.DialContext(context.Background(), wsURL, nil)
	require.NoError(t, err)
	defer conn.Close()

	client := &Client{
		model:        "test-model",
		reuseSession: true,
	}
	transport := newWebSocketTransport(client, nil)
	client.transport = transport
	transport.current = newWebSocketSession(conn, sessionKey, nil, "task-1")

	req := &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hi"}},
		Stream:   true,
	}
	completion, err := client.Chat(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, completion)
	assert.Nil(t, req.StreamOptions)

	select {
	case chunk := <-completion.Chunks:
		assert.Equal(t, "hello", chunk.Content)
	case <-time.After(time.Second):
		require.FailNow(t, "stream did not return the first chunk")
	}

	acquiredSecond := make(chan struct{})
	go func() {
		transport.chatMu.Lock()
		defer transport.chatMu.Unlock()
		close(acquiredSecond)
	}()

	select {
	case <-acquiredSecond:
		require.FailNow(t, "chat lock was released before stream completed")
	case <-time.After(25 * time.Millisecond):
	}

	close(finishStream)
	for range completion.Chunks {
	}

	select {
	case <-acquiredSecond:
	case <-time.After(time.Second):
		require.FailNow(t, "chat lock was not released after stream completed")
	}
	select {
	case err := <-serverErrors:
		require.NoError(t, err)
	default:
	}
}

func TestChatStreamProcessesToolCallDeltaBeforeFinish(t *testing.T) {
	sessionKey := []byte("01234567890123456789012345678901")
	serverErrors := make(chan error, 8)
	reportServerError := func(err error) bool {
		if err == nil {
			return false
		}
		serverErrors <- err
		return true
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if reportServerError(err) {
			return
		}
		defer conn.Close()

		_, _, err = conn.ReadMessage()
		if reportServerError(err) {
			return
		}

		name, err := encryptContent("get_current_weather", sessionKey)
		if reportServerError(err) {
			return
		}
		argsHead, err := encryptContent(`{"location": "Boston, MA"`, sessionKey)
		if reportServerError(err) {
			return
		}
		argsTail, err := encryptContent(`}`, sessionKey)
		if reportServerError(err) {
			return
		}

		toolCallIndex := 0
		output, err := json.Marshal(InferenceOutput{
			Choices: []InferenceChoice{{
				Index: 0,
				Delta: &ResponseMessage{ToolCalls: []ToolCall{{
					Index: &toolCallIndex,
					ID:    "call_1",
					Type:  "function",
					Function: FunctionCall{
						Name:      name,
						Arguments: argsHead,
					},
				}}},
			}},
		})
		if reportServerError(err) {
			return
		}
		err = conn.WriteJSON(DashScopeMessage{
			Header:  DashScopeHeader{Event: "result-generated"},
			Payload: DashScopePayload{Output: output},
		})
		if reportServerError(err) {
			return
		}

		output, err = json.Marshal(InferenceOutput{
			Choices: []InferenceChoice{{
				Index:        0,
				FinishReason: "tool_calls",
				Delta: &ResponseMessage{ToolCalls: []ToolCall{{
					Index: &toolCallIndex,
					Function: FunctionCall{
						Arguments: argsTail,
					},
				}}},
			}},
		})
		if reportServerError(err) {
			return
		}
		err = conn.WriteJSON(DashScopeMessage{
			Header: DashScopeHeader{Event: "result-generated"},
			Payload: DashScopePayload{
				Output: output,
				Usage:  json.RawMessage(`{"input_tokens":1,"output_tokens":2,"total_tokens":3}`),
			},
		})
		_ = reportServerError(err)
	}))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, _, err := websocket.DefaultDialer.DialContext(context.Background(), wsURL, nil)
	require.NoError(t, err)
	defer conn.Close()

	client := &Client{
		model:        "test-model",
		reuseSession: true,
	}
	transport := newWebSocketTransport(client, nil)
	client.transport = transport
	transport.current = newWebSocketSession(conn, sessionKey, nil, "task-1")

	completion, err := client.Chat(context.Background(), &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hi"}},
		Stream:   true,
	})
	require.NoError(t, err)
	require.NotNil(t, completion)

	var gotName string
	var gotArgs string
	for chunk := range completion.Chunks {
		for _, toolCall := range chunk.ToolCalls {
			if toolCall.Name != "" {
				gotName = toolCall.Name
			}
			gotArgs += toolCall.Arguments
		}
	}

	require.NoError(t, completion.Error)
	assert.Equal(t, "get_current_weather", gotName)
	assert.Equal(t, `{"location": "Boston, MA"}`, gotArgs)
	assert.Equal(t, "tool_calls", completion.FinishReason)
	assert.Equal(t, 3, completion.Usage.TotalTokens)

	select {
	case err := <-serverErrors:
		require.NoError(t, err)
	default:
	}
}

func TestReasoningHistoryClientRoundTrip(t *testing.T) {
	// Exercise real key negotiation and a two-request tool loop across clients, transports and legacy runtimes.
	for _, clientKind := range []string{"HTTP", "WebSocket", "Manager"} {
		for _, stream := range []bool{false, true} {
			for _, reuse := range []bool{false, true} {
				if clientKind == "Manager" && !reuse {
					continue
				}
				for _, preserveHistory := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/Stream%t/Reuse%t/PreserveHistory%t", clientKind, stream, reuse, preserveHistory), func(t *testing.T) {
						state := newHTTPRecoveryTestServer(t)
						handler := reasoningTestGateway(t, state, clientKind == "WebSocket", func() bool { return preserveHistory })
						server := httptest.NewServer(handler)
						defer server.Close()
						var chat func(context.Context, *ChatCompletionRequest) (*ChatCompletion, error)
						if clientKind == "Manager" {
							manager := newSessionManagerForTest(t, server.URL, state, nil)
							defer manager.Close()
							chat = func(ctx context.Context, req *ChatCompletionRequest) (*ChatCompletion, error) {
								return manager.Chat(ctx, "test-model", http.Header{"X-Session-Affinity": []string{"reasoning-test"}}, req)
							}
						} else {
							endpoint := server.URL + "/api/v1/services"
							if clientKind == "WebSocket" {
								endpoint = "ws" + strings.TrimPrefix(server.URL, "http")
							}
							client, err := NewClient(&Options{Endpoint: endpoint, APIKey: "test", Model: "test-model", ReuseSession: reuse, DisableTransparencyReport: true})
							require.NoError(t, err)
							defer client.Close()
							client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})
							chat = client.Chat
						}
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						req := &ChatCompletionRequest{Stream: stream, Messages: []Message{{Role: "user", Content: "check the implementation"}}}
						first, err := chat(ctx, req)
						require.NoError(t, err)
						history := collectReasoningTestResponse(t, first, stream)
						assert.Equal(t, testReasoningHistory, history.ReasoningContent)
						require.Len(t, history.ToolCalls, 1)
						req.Messages = append(req.Messages, history, Message{Role: "tool", ToolCallID: "call_1", Content: "tool result"})
						second, err := chat(ctx, req)
						require.NoError(t, err)
						result := collectReasoningTestResponse(t, second, stream)
						assert.Equal(t, "done", result.Content)
						state.mu.Lock()
						defer state.mu.Unlock()
						assert.Equal(t, 2, state.inferences, "legacy runtimes may ignore history without failing the request")
					})
				}
			}
		}
	}
}

func TestReasoningHistoryRecoveryAllowsLegacyRuntime(t *testing.T) {
	// Recovery onto a legacy runtime succeeds even when it ignores encrypted reasoning history.
	for _, managerMode := range []bool{false, true} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("Manager%t/Stream%t", managerMode, stream), func(t *testing.T) {
				state := newHTTPRecoveryTestServer(t)
				negotiations := 0
				gateway := reasoningTestGateway(t, state, false, func() bool { return false })
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					raw := json.NewDecoder(r.Body)
					var req dashScopeGatewayHTTPRequest
					require.NoError(t, raw.Decode(&req))
					if req.Input["action"] == "key_negotiation" {
						negotiations++
					}
					if req.Input["action"] == "inference" && negotiations == 1 {
						if stream {
							w.Header().Set("Content-Type", "text/event-stream")
							fmt.Fprint(w, "event:error\n:HTTP_STATUS/422\ndata:{\"code\":\"SessionKeyUnavailable\",\"message\":\"Session key unavailable\"}\n\n")
						} else {
							writeSessionUnavailable(w)
						}
						return
					}
					body, err := json.Marshal(req)
					require.NoError(t, err)
					r.Body = io.NopCloser(strings.NewReader(string(body)))
					gateway.ServeHTTP(w, r)
				}))
				defer server.Close()
				var chat func(context.Context, *ChatCompletionRequest) (*ChatCompletion, error)
				if managerMode {
					manager := newSessionManagerForTest(t, server.URL, state, nil)
					defer manager.Close()
					chat = func(ctx context.Context, req *ChatCompletionRequest) (*ChatCompletion, error) {
						return manager.Chat(ctx, "test-model", nil, req)
					}
				} else {
					client, err := NewClient(&Options{Endpoint: server.URL + "/api/v1/services", APIKey: "test", Model: "test-model", DisableTransparencyReport: true})
					require.NoError(t, err)
					defer client.Close()
					client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})
					chat = client.Chat
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				completion, err := chat(ctx, &ChatCompletionRequest{Stream: stream, Messages: []Message{
					{Role: "user", Content: "check the implementation"},
					{Role: "assistant", ReasoningContent: testReasoningHistory},
					{Role: "tool", ToolCallID: "call_1", Content: "tool result"},
				}})
				require.NoError(t, err)
				result := collectReasoningTestResponse(t, completion, stream)
				assert.Equal(t, "done", result.Content)
				assert.Equal(t, 2, negotiations)
			})
		}
	}
}

func collectReasoningTestResponse(t *testing.T, c *ChatCompletion, stream bool) Message {
	t.Helper()
	result := Message{Role: "assistant"}
	if !stream {
		result.Content = c.Content
		result.ReasoningContent = c.ReasoningContent
		result.ToolCalls = c.ToolCalls
		return result
	}
	for chunk := range c.Chunks {
		result.Content += chunk.Content
		result.ReasoningContent += chunk.ReasoningContent
		for _, call := range chunk.ToolCalls {
			result.ToolCalls = append(result.ToolCalls, ToolCall{ID: call.ID, Type: call.Type, Function: FunctionCall{Name: call.Name, Arguments: call.Arguments}})
		}
	}
	require.NoError(t, c.Error)
	return result
}

func reasoningTestGateway(t *testing.T, state *httpRecoveryTestServer, ws bool, preserveHistory func() bool) http.Handler {
	t.Helper()
	infer := func(req dashScopeGatewayHTTPRequest, key []byte) []dashScopeGatewayHTTPResponse {
		var messages []Message
		raw, err := json.Marshal(req.Input["messages"])
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &messages))
		state.mu.Lock()
		state.inferences++
		state.mu.Unlock()
		var plaintext Message
		if len(messages) == 1 {
			plaintext = Message{Role: "assistant", ReasoningContent: testReasoningHistory, ToolCalls: []ToolCall{{ID: "call_1", Type: "function", Function: FunctionCall{Name: "lookup", Arguments: "{}"}}}}
		} else {
			require.Len(t, messages, 3)
			assert.NotContains(t, string(raw), "Then call the tool")
			require.NotEmpty(t, messages[1].ReasoningContent)
			if preserveHistory() {
				history, err := decryptContent(messages[1].ReasoningContent, key)
				require.NoError(t, err)
				assert.Equal(t, testReasoningHistory, history)
			} else {
				// Emulate a legacy runtime that clears request-side history before inference.
				messages[1].ReasoningContent = ""
				assert.Empty(t, messages[1].ReasoningContent)
			}
			tool, err := decryptContent(messages[2].Content, key)
			require.NoError(t, err)
			assert.Equal(t, "tool result", tool)
			assert.Equal(t, "call_1", messages[2].ToolCallID)
			plaintext = Message{Role: "assistant", Content: "done"}
		}
		encrypted, err := encryptOutboundMessages(context.Background(), cmaasMultimodalEncLegacy, []Message{plaintext}, key)
		require.NoError(t, err)
		message := &ResponseMessage{Role: "assistant", Content: encrypted[0].Content, ReasoningContent: encrypted[0].ReasoningContent, ToolCalls: encrypted[0].ToolCalls}
		finish := "stop"
		if len(plaintext.ToolCalls) > 0 {
			finish = "tool_calls"
		}
		choice := InferenceChoice{Message: message, FinishReason: finish}
		if req.Parameters["stream"] == true {
			choice.Message = nil
			choice.Delta = message
		}
		output, err := json.Marshal(InferenceOutput{ProtocolVersion: 1, Choices: []InferenceChoice{choice}})
		require.NoError(t, err)
		responses := []dashScopeGatewayHTTPResponse{{Output: output, Usage: json.RawMessage(`{}`)}}
		if req.Parameters["stream"] == true && plaintext.ReasoningContent != "" {
			// Encrypt independent reasoning deltas to exercise ordered stream reconstruction.
			first, err := encryptContent("先检查实现。\n", key)
			require.NoError(t, err)
			second, err := encryptContent("Then call the tool.  ", key)
			require.NoError(t, err)
			message.ReasoningContent = second
			responses[0].Output, err = json.Marshal(InferenceOutput{ProtocolVersion: 1, Choices: []InferenceChoice{choice}})
			require.NoError(t, err)
			prefix, err := json.Marshal(InferenceOutput{ProtocolVersion: 1, Choices: []InferenceChoice{{Delta: &ResponseMessage{ReasoningContent: first}}}})
			require.NoError(t, err)
			responses = append([]dashScopeGatewayHTTPResponse{{Output: prefix}}, responses...)
		}
		return responses
	}
	return inferenceTestGateway(t, state, ws, infer)
}

func inferenceTestGateway(t *testing.T, state *httpRecoveryTestServer, ws bool, infer func(dashScopeGatewayHTTPRequest, []byte) []dashScopeGatewayHTTPResponse) http.Handler {
	t.Helper()
	negotiate := func(r *http.Request, req dashScopeGatewayHTTPRequest) dashScopeGatewayHTTPResponse {
		recorder := httptest.NewRecorder()
		state.handleKeyNegotiation(recorder, r, req)
		var response dashScopeGatewayHTTPResponse
		require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
		return response
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ws {
			var req dashScopeGatewayHTTPRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			if req.Input["action"] == "key_negotiation" {
				require.NoError(t, json.NewEncoder(w).Encode(negotiate(r, req)))
				return
			}
			state.mu.Lock()
			key := state.sessionKeys[httpRecoverySessionKey{sessionID: r.Header.Get(dashScopeSessionIDHeader), keyID: req.Input["session_key_id"].(string)}]
			state.mu.Unlock()
			for _, resp := range infer(req, key) {
				if resp.PTUOverflow {
					w.Header().Set("x-dashscope-inner-ptu-overflow", "true")
				}
				if req.Parameters["stream"] == true {
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "data: %s\n\n", mustMarshalString(t, resp))
				} else {
					require.NoError(t, json.NewEncoder(w).Encode(resp))
				}
			}
			return
		}
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		require.NoError(t, err)
		defer conn.Close()
		var key []byte
		for {
			var msg DashScopeMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			action, _ := msg.Payload.Input["action"].(string)
			if action == "stop" || msg.Header.Action == "finish-task" {
				require.NoError(t, conn.WriteJSON(DashScopeMessage{Header: DashScopeHeader{Event: "task-finished", StatusCode: 200}}))
				return
			}
			req := dashScopeGatewayRequestFromMessage(&msg)
			if action == "key_negotiation" {
				r.Header.Set(dashScopeSessionIDHeader, msg.Header.TaskID)
				resp := negotiate(r, *req)
				var output KeyNegotiationOutput
				require.NoError(t, json.Unmarshal(resp.Output, &output))
				state.mu.Lock()
				key = state.sessionKeys[httpRecoverySessionKey{sessionID: msg.Header.TaskID, keyID: output.SessionKeyID}]
				state.mu.Unlock()
				require.NoError(t, conn.WriteJSON(DashScopeMessage{Header: DashScopeHeader{Event: "task-started", StatusCode: 200}}))
				require.NoError(t, conn.WriteJSON(DashScopeMessage{Header: DashScopeHeader{Event: "result-generated", StatusCode: 200}, Payload: DashScopePayload{Output: resp.Output}}))
			} else {
				for _, resp := range infer(*req, key) {
					payload := map[string]any{"output": resp.Output, "usage": resp.Usage}
					if resp.ServiceTier != "" {
						payload["x_service_tier"] = resp.ServiceTier
					}
					header := DashScopeHeader{Event: "result-generated", StatusCode: 200}
					if resp.PTUOverflow {
						header.Attributes = map[string]any{"x-dashscope-inner-ptu-overflow": "true"}
					}
					require.NoError(t, conn.WriteJSON(map[string]any{"header": header, "payload": payload}))
				}
			}
		}
	})
}

// newGatewayProxy accepts CONNECT only and forwards to a fixed local test server.
func newGatewayProxy(t *testing.T, target string, secure bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var connections atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !assert.Equal(t, http.MethodConnect, r.Method) || !assert.Equal(t, target, r.Host) {
			http.Error(w, "unexpected proxy request", http.StatusBadRequest)
			return
		}
		assert.Empty(t, r.Header.Get("Authorization"), "gateway credentials must stay inside the tunnel")
		assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("proxy-user:proxy-password")), r.Header.Get("Proxy-Authorization"))
		upstream, err := net.DialTimeout("tcp", target, time.Second)
		if !assert.NoError(t, err) {
			http.Error(w, "target unavailable", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if !assert.NoError(t, err) {
			return
		}
		defer conn.Close()
		connections.Add(1)
		_, _ = buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = buffered.Flush()
		go func() {
			_, _ = io.Copy(upstream, buffered)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(conn, upstream)
	})
	var server *httptest.Server
	if secure {
		server = httptest.NewTLSServer(handler)
	} else {
		server = httptest.NewServer(handler)
	}
	t.Cleanup(server.Close)
	return server, &connections
}

func authenticatedProxyURL(t *testing.T, address string) string {
	t.Helper()
	parsed, err := url.Parse(address)
	require.NoError(t, err)
	parsed.User = url.UserPassword("proxy-user", "proxy-password")
	return parsed.String()
}

func trustProxyTestServers(t *testing.T, servers ...*httptest.Server) {
	t.Helper()
	roots := x509.NewCertPool()
	for _, server := range servers {
		if server.TLS != nil {
			roots.AddCert(server.Certificate())
		}
	}
	original := http.DefaultTransport
	transport := original.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		http.DefaultTransport = original
	})
}

// TestSDKProxyRejectsInvalidOptions verifies both public constructors fail before sending traffic.
func TestSDKProxyRejectsInvalidOptions(t *testing.T) {
	opts := Options{Endpoint: "https://example.com/api/v1/services", APIKey: "key", Model: "model", ProxyURL: "http://user:secret@%zz", DisableTransparencyReport: true}
	_, err := NewClient(&opts)
	require.ErrorContains(t, err, "ProxyURL")
	assert.NotContains(t, err.Error(), "secret")
	_, err = NewSessionManager(&SessionManagerOptions{Options: opts})
	require.ErrorContains(t, err, "ProxyURL")
	assert.NotContains(t, err.Error(), "secret")
}

// TestSDKProxyPCCSRouting verifies both SDK APIs pass the proxy into their actual TDX verification path.
func TestSDKProxyPCCSRouting(t *testing.T) {
	quote, err := os.ReadFile("../pkg/tdx/testdata/quote/tdx_quote_4.dat")
	require.NoError(t, err)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.True(t, strings.HasPrefix(r.URL.Path, "/sgx/certification/v4/"))
		http.Error(w, "collateral unavailable", http.StatusBadRequest)
	}))
	defer origin.Close()
	t.Setenv("PCCS_URL", origin.URL)
	first, firstCount := newGatewayProxy(t, origin.Listener.Addr().String(), false)
	second, secondCount := newGatewayProxy(t, origin.Listener.Addr().String(), false)
	trustProxyTestServers(t, origin)
	opts := Options{Endpoint: "https://gateway.invalid/api/v1/services", APIKey: "key", Model: "model", ProxyURL: authenticatedProxyURL(t, first.URL), DisableTransparencyReport: true}
	client, err := NewClient(&opts)
	require.NoError(t, err)
	defer client.Close()
	opts.ProxyURL = authenticatedProxyURL(t, second.URL)
	manager, err := NewSessionManager(&SessionManagerOptions{Options: opts})
	require.NoError(t, err)
	defer manager.Close()
	_, status := client.teeVerifiers["TDX"].(*tdxVerifier).quoteVerifier.VerifyQuote(quote)
	assert.NotEqual(t, tdx.SGX_QL_SUCCESS, status)
	_, status = manager.verifier.teeVerifiers["TDX"].(*tdxVerifier).quoteVerifier.VerifyQuote(quote)
	assert.NotEqual(t, tdx.SGX_QL_SUCCESS, status)
	assert.Equal(t, int32(1), firstCount.Load())
	assert.Equal(t, int32(1), secondCount.Load())
}

// TestSDKProxyFailureDoesNotConnectDirectly verifies an unreachable explicit proxy never falls back to the origin.
func TestSDKProxyFailureDoesNotConnectDirectly(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer origin.Close()
	proxy := httptest.NewServer(http.NotFoundHandler())
	proxy.Close()
	opts := Options{Endpoint: origin.URL + "/api/v1/services", APIKey: "key", Model: "model", ProxyURL: proxy.URL, DisableTransparencyReport: true}
	client, err := NewClient(&opts)
	require.NoError(t, err)
	defer client.Close()
	manager, err := NewSessionManager(&SessionManagerOptions{Options: opts})
	require.NoError(t, err)
	defer manager.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	req := &ChatCompletionRequest{Messages: []Message{{Role: "user", Content: "hello"}}}
	_, err = client.Chat(ctx, req)
	assert.Error(t, err)
	_, err = manager.Chat(ctx, "model", nil, req)
	assert.Error(t, err)
	opts.Endpoint = "ws" + strings.TrimPrefix(origin.URL, "http")
	wsClient, err := NewClient(&opts)
	require.NoError(t, err)
	defer wsClient.Close()
	_, err = wsClient.Chat(ctx, req)
	assert.Error(t, err)
	assert.Zero(t, hits.Load())
}

// TestHTTPMultimodalEncryptionAndRecovery checks the Client and Manager wire format and re-encryption after session loss.
func TestHTTPMultimodalEncryptionAndRecovery(t *testing.T) {
	for _, useLegacy := range []bool{false, true} {
		for _, managerAPI := range []bool{false, true} {
			for _, stream := range []bool{false, true} {
				for _, failure := range []string{"none", "HTTP422", "SSE422", "InvalidParameter"} {
					if failure == "SSE422" && !stream {
						continue
					}
					t.Run(fmt.Sprintf("UseLegacy%t/Manager%t/Stream%t/%s", useLegacy, managerAPI, stream, failure), func(t *testing.T) {
						request := &ChatCompletionRequest{Stream: stream, Messages: []Message{{Role: "user", ContentParts: []ContentPart{
							{Type: "text", Text: "describe these images"},
							{Type: "image_url", ImageURL: &ImageURL{URL: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aD1sAAAAASUVORK5CYII=", Detail: "high"}},
							{Type: "image_url", ImageURL: &ImageURL{URL: "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", Detail: "low"}},
						}}}}
						original := mustMarshalString(t, request)
						state := newHTTPRecoveryTestServer(t)
						var keys [][]byte
						var images [][]string
						server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							var wire dashScopeGatewayHTTPRequest
							require.NoError(t, json.NewDecoder(r.Body).Decode(&wire))
							if wire.Input["action"] == "key_negotiation" {
								state.handleKeyNegotiation(w, r, wire)
								return
							}
							state.mu.Lock()
							key := append([]byte(nil), state.sessionKeys[httpRecoverySessionKey{sessionID: r.Header.Get(dashScopeSessionIDHeader), keyID: wire.Input["session_key_id"].(string)}]...)
							state.inferences++
							attempt := state.inferences
							state.mu.Unlock()
							require.Len(t, key, 32)
							var messages []Message
							require.NoError(t, json.Unmarshal([]byte(mustMarshalString(t, wire.Input["messages"])), &messages))
							require.Len(t, messages, 1)
							parts := messages[0].ContentParts
							require.Len(t, parts, 3)
							text, err := decryptContent(parts[0].Text, key)
							require.NoError(t, err)
							assert.Equal(t, "describe these images", text)
							var encoded []string
							for i := 1; i < len(parts); i++ {
								assert.Equal(t, "image_url", parts[i].Type)
								require.NotNil(t, parts[i].ImageURL)
								image := parts[i].ImageURL
								expected := request.Messages[0].ContentParts[i].ImageURL
								assert.Equal(t, expected.Detail, image.Detail)
								if useLegacy {
									assert.False(t, strings.HasPrefix(image.URL, "data:"))
									plaintext, err := decryptContent(image.URL, key)
									require.NoError(t, err)
									assert.Equal(t, expected.URL, plaintext)
								} else {
									require.True(t, strings.HasPrefix(image.URL, utils.CmaasDataURLPrefix))
									object, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(image.URL, utils.CmaasDataURLPrefix))
									require.NoError(t, err)
									mime, raw, err := utils.DecryptImage(object, key)
									require.NoError(t, err)
									expectedMIME, expectedRaw, err := utils.DecodeImageDataURL(expected.URL)
									require.NoError(t, err)
									assert.Equal(t, expectedMIME, mime)
									assert.Equal(t, expectedRaw, raw)
								}
								encoded = append(encoded, image.URL)
							}
							state.mu.Lock()
							keys = append(keys, key)
							images = append(images, encoded)
							state.mu.Unlock()
							if attempt == 1 {
								switch failure {
								case "HTTP422":
									writeSessionUnavailable(w)
									return
								case "SSE422":
									w.Header().Set("Content-Type", "text/event-stream")
									fmt.Fprint(w, "event:error\n:HTTP_STATUS/422\ndata:{\"code\":\"SessionKeyUnavailable\",\"message\":\"Session key unavailable\"}\n\n")
									return
								case "InvalidParameter":
									w.Header().Set("Content-Type", "application/json")
									w.WriteHeader(http.StatusBadRequest)
									require.NoError(t, json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{Code: "InvalidParameter", Message: "Multimodal input is not supported on this model"}))
									return
								}
							}
							if stream {
								state.writeStreamInference(w, key, "images received")
							} else {
								state.writeNonStreamInference(w, key, "images received")
							}
						}))
						defer server.Close()
						var chat func(context.Context, *ChatCompletionRequest) (*ChatCompletion, error)
						if managerAPI {
							manager, err := NewSessionManager(&SessionManagerOptions{Options: Options{
								Endpoint: server.URL + "/api/v1/services", APIKey: "test-api-key",
								DisableTransparencyReport: true, UseLegacyMultimodalEncryption: useLegacy,
							}})
							require.NoError(t, err)
							manager.verifier.pubKeyCache.SetDefault(state.serverPubKeyPEM, &verifiedPubKeyCacheEntry{verifiedAt: time.Now()})
							defer manager.Close()
							chat = func(ctx context.Context, req *ChatCompletionRequest) (*ChatCompletion, error) {
								return manager.Chat(ctx, "test-model", http.Header{"X-Session-Affinity": []string{"images"}}, req)
							}
						} else {
							client, err := NewClient(&Options{Endpoint: server.URL + "/api/v1/services", APIKey: "test-api-key", Model: "test-model", DisableTransparencyReport: true, UseLegacyMultimodalEncryption: useLegacy})
							require.NoError(t, err)
							defer client.Close()
							client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})
							chat = client.Chat
						}
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						completion, err := chat(ctx, request)
						if failure == "InvalidParameter" {
							var apiErr *APIError
							require.ErrorAs(t, err, &apiErr)
							assert.Equal(t, "InvalidParameter", apiErr.Code)
							assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
						} else {
							require.NoError(t, err)
							if stream {
								var content string
								for chunk := range completion.Chunks {
									content += chunk.Content
								}
								require.NoError(t, completion.Error)
								assert.Equal(t, "images received", content)
								assert.Equal(t, "stop", completion.FinishReason)
							} else {
								assert.Equal(t, "images received", completion.Content)
								assert.Equal(t, "stop", completion.FinishReason)
							}
						}
						assert.Equal(t, original, mustMarshalString(t, request))
						state.mu.Lock()
						defer state.mu.Unlock()
						attempts := 1
						if failure == "HTTP422" || failure == "SSE422" {
							attempts = 2
							require.Len(t, keys, 2)
							assert.NotEqual(t, keys[0], keys[1])
							for i := range images[0] {
								assert.NotEqual(t, images[0][i], images[1][i])
								var err error
								if useLegacy {
									_, err = decryptContent(images[1][i], keys[0])
								} else {
									object, decodeErr := base64.StdEncoding.DecodeString(strings.TrimPrefix(images[1][i], utils.CmaasDataURLPrefix))
									require.NoError(t, decodeErr)
									_, _, err = utils.DecryptImage(object, keys[0])
								}
								assert.Error(t, err, "resent image must not authenticate with the expired session key")
							}
						}
						assert.Equal(t, attempts, state.keyNegotiations)
						assert.Equal(t, attempts, state.inferences)
					})
				}
			}
		}
	}
}

// TestWebSocketMultimodalEncryption keeps complete Data URL encryption on the actual WS inference path.
func TestWebSocketMultimodalEncryption(t *testing.T) {
	for _, useLegacy := range []bool{false, true} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("UseLegacy%t/Stream%t", useLegacy, stream), func(t *testing.T) {
				key := []byte("0123456789abcdef0123456789abcdef")
				original := "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					upgrader := websocket.Upgrader{}
					conn, err := upgrader.Upgrade(w, r, nil)
					require.NoError(t, err)
					defer conn.Close()
					var wire DashScopeMessage
					require.NoError(t, conn.ReadJSON(&wire))
					assert.Equal(t, "inference", wire.Payload.Input["action"])
					var messages []Message
					require.NoError(t, json.Unmarshal([]byte(mustMarshalString(t, wire.Payload.Input["messages"])), &messages))
					require.Len(t, messages, 1)
					require.Len(t, messages[0].ContentParts, 1)
					image := messages[0].ContentParts[0].ImageURL
					require.NotNil(t, image)
					assert.False(t, strings.HasPrefix(image.URL, "data:"))
					plaintext, err := decryptContent(image.URL, key)
					require.NoError(t, err)
					assert.Equal(t, original, plaintext)
					encrypted, err := encryptContent("image received", key)
					require.NoError(t, err)
					choice := InferenceChoice{Message: &ResponseMessage{Role: "assistant", Content: encrypted}, FinishReason: "stop"}
					if stream {
						choice.Delta, choice.Message = choice.Message, nil
					}
					output, err := json.Marshal(InferenceOutput{ProtocolVersion: 1, Choices: []InferenceChoice{choice}})
					require.NoError(t, err)
					require.NoError(t, conn.WriteJSON(DashScopeMessage{Header: DashScopeHeader{Event: "result-generated", StatusCode: 200}, Payload: DashScopePayload{Output: output, Usage: json.RawMessage(`{}`)}}))
				}))
				defer server.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				conn, _, err := websocket.DefaultDialer.DialContext(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
				require.NoError(t, err)
				defer conn.Close()
				client, err := NewClient(&Options{
					Endpoint: "ws" + strings.TrimPrefix(server.URL, "http"), APIKey: "test-api-key", Model: "test-model",
					ReuseSession: true, DisableTransparencyReport: true, UseLegacyMultimodalEncryption: useLegacy,
				})
				require.NoError(t, err)
				defer client.Close()
				transport := client.transport.(*webSocketTransport)
				transport.current = newWebSocketSession(conn, key, nil, "image-task")
				request := &ChatCompletionRequest{Stream: stream, Messages: []Message{{Role: "user", ContentParts: []ContentPart{{Type: "image_url", ImageURL: &ImageURL{URL: original}}}}}}
				before := mustMarshalString(t, request)
				completion, err := client.Chat(ctx, request)
				require.NoError(t, err)
				if stream {
					var content string
					for chunk := range completion.Chunks {
						content += chunk.Content
					}
					require.NoError(t, completion.Error)
					assert.Equal(t, "image received", content)
					assert.Equal(t, "stop", completion.FinishReason)
				} else {
					assert.Equal(t, "image received", completion.Content)
					assert.Equal(t, "stop", completion.FinishReason)
				}
				assert.Equal(t, before, mustMarshalString(t, request))
			})
		}
	}
}

// TestHTTPStreamRetryRequestID checks that both HTTP clients report the final
// inference attempt after recovery, even when that attempt returns no ID.
func TestHTTPStreamRetryRequestID(t *testing.T) {
	for _, clientType := range []string{"Client", "SessionManager"} {
		for _, outcome := range []struct {
			name string
			fail bool
			id   string
		}{
			{"success with ID", false, "retry-success"},
			{"success without ID", false, ""},
			{"reopen error with ID", true, "retry-error"},
			{"reopen error without ID", true, ""},
		} {
			t.Run(clientType+"/"+outcome.name, func(t *testing.T) {
				state := newHTTPRecoveryTestServer(t)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var req dashScopeGatewayHTTPRequest
					if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&req)) {
						return
					}
					if req.Input["action"] == "key_negotiation" {
						state.handleKeyNegotiation(w, r, req)
						return
					}
					key := state.recordInferenceRequest(r, req)
					state.mu.Lock()
					n := state.inferences
					state.mu.Unlock()
					if n == 1 {
						w.Header().Set("X-Request-Id", "initial")
						w.Header().Set("Content-Type", "text/event-stream")
						_, _ = fmt.Fprint(w, "data: {\"x_service_tier\":\"ptu_fast\",\"output\":{\"choices\":[]}}\n\n")
						_, _ = fmt.Fprint(w, "event:error\n:HTTP_STATUS/422\ndata:{\"code\":\"UnprocessableEntity\",\"message\":\"Failed to decrypt request payload.\"}\n\n")
						return
					}
					if outcome.fail {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusBadRequest)
						assert.NoError(t, json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{Code: "InvalidParameter", Message: "invalid request", RequestID: outcome.id}))
						return
					}
					if outcome.id != "" {
						w.Header().Set("X-Request-Id", outcome.id)
					}
					state.writeStreamInference(w, key, "answer")
				}))
				defer server.Close()
				req := &ChatCompletionRequest{Messages: []Message{{Role: "user", Content: "hello"}}, Stream: true}
				var completion *ChatCompletion
				var err error
				if clientType == "SessionManager" {
					manager := newSessionManagerForTest(t, server.URL, state, nil)
					defer manager.Close()
					completion, err = manager.Chat(context.Background(), "test-model", nil, req)
				} else {
					client, openErr := NewClient(&Options{Endpoint: server.URL + "/api/v1/services", APIKey: "test", Model: "test-model", DisableTransparencyReport: true})
					require.NoError(t, openErr)
					defer client.Close()
					client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})
					completion, err = client.Chat(context.Background(), req)
				}
				require.NoError(t, err)
				var chunks []string
				for chunk := range completion.Chunks {
					assert.Empty(t, chunk.ServiceTier)
					chunks = append(chunks, chunk.Content)
				}
				state.mu.Lock()
				assert.Equal(t, 2, state.inferences)
				state.mu.Unlock()
				assert.Empty(t, completion.ServiceTier)
				assert.Equal(t, "initial", completion.InitialRequestID)
				assert.Equal(t, outcome.id, completion.RequestID)
				if outcome.fail {
					require.Error(t, completion.Error)
					assert.Equal(t, outcome.id, RequestIDFromError(completion.Error))
					assert.Empty(t, chunks)
				} else {
					require.NoError(t, completion.Error)
					assert.Equal(t, []string{"answer"}, chunks)
				}
			})
		}
	}
}

// TestChatReservedServiceTier exercises the same response metadata on HTTP and WS.
func TestChatReservedServiceTier(t *testing.T) {
	for _, tc := range []struct {
		transport string
		overflow  bool
		wantTier  string
	}{
		{"HTTP", false, "ptu_fast"}, {"HTTP", true, ""},
		{"WS", false, "ptu_fast"}, {"WS", true, ""},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t/overflow=%t", tc.transport, stream, tc.overflow), func(t *testing.T) {
				state := newHTTPRecoveryTestServer(t)
				gateway := inferenceTestGateway(t, state, tc.transport == "WS", func(req dashScopeGatewayHTTPRequest, key []byte) []dashScopeGatewayHTTPResponse {
					content, err := encryptContent("hello", key)
					require.NoError(t, err)
					msg := &ResponseMessage{Role: "assistant", Content: content}
					usage := json.RawMessage(`{"input_tokens":100,"output_tokens":10,"total_tokens":110,"prompt_tokens_details":{"provisioned_tokens":80},"output_tokens_details":{"provisioned_tokens":10}}`)
					if tc.overflow {
						usage = json.RawMessage(`{"input_tokens":100,"output_tokens":10,"total_tokens":110}`)
					}
					choice := InferenceChoice{Message: msg, FinishReason: "stop"}
					if !stream {
						return []dashScopeGatewayHTTPResponse{{Output: json.RawMessage(mustMarshalString(t, InferenceOutput{Choices: []InferenceChoice{choice}})), Usage: usage, ServiceTier: "ptu_fast", PTUOverflow: tc.overflow}}
					}
					delta := InferenceOutput{Choices: []InferenceChoice{{Delta: msg}}}
					return []dashScopeGatewayHTTPResponse{
						{Output: json.RawMessage(`{"choices":[]}`), ServiceTier: "ptu_fast", PTUOverflow: tc.overflow},
						{Output: json.RawMessage(mustMarshalString(t, delta))},
						{Output: json.RawMessage(`{"choices":[{"finish_reason":"stop"}]}`), Usage: usage},
					}
				})
				server := httptest.NewServer(gateway)
				defer server.Close()
				endpoint := server.URL + "/api/v1/services"
				if tc.transport == "WS" {
					endpoint = "ws" + strings.TrimPrefix(server.URL, "http")
				}
				client, err := NewClient(&Options{Endpoint: endpoint, APIKey: "test", Model: "test-model", DisableTransparencyReport: true})
				require.NoError(t, err)
				defer client.Close()
				client.addPubKeyCache(state.serverPubKeyPEM, &AttestationResult{VerifiedAt: time.Now()})
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				completion, err := client.Chat(ctx, &ChatCompletionRequest{Stream: stream, Messages: []Message{{Role: "user", Content: "hi"}}})
				require.NoError(t, err)
				if stream {
					var reply string
					for chunk := range completion.Chunks {
						assert.Equal(t, tc.wantTier, chunk.ServiceTier)
						assert.Equal(t, tc.overflow, chunk.PTUOverflow)
						reply += chunk.Content
					}
					require.NoError(t, completion.Error)
					assert.Equal(t, "hello", reply)
				} else {
					assert.Equal(t, "hello", completion.Content)
				}
				assert.Equal(t, tc.wantTier, completion.ServiceTier)
				assert.Equal(t, tc.overflow, completion.PTUOverflow)
				assert.Equal(t, 110, completion.Usage.TotalTokens)
				if tc.overflow {
					assert.NotContains(t, completion.Usage.PromptTokensDetails, "provisioned_tokens")
					assert.NotContains(t, completion.Usage.CompletionTokensDetails, "provisioned_tokens")
					return
				}
				assert.Equal(t, float64(80), completion.Usage.PromptTokensDetails["provisioned_tokens"])
				assert.Equal(t, float64(10), completion.Usage.CompletionTokensDetails["provisioned_tokens"])
			})
		}
	}
}
