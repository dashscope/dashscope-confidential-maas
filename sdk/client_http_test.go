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
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHTTPClientCloseCancelsActiveStreamBeforeWaiting verifies shutdown releases an active stream before transport cleanup waits for it.
func TestHTTPClientCloseCancelsActiveStreamBeforeWaiting(t *testing.T) {
	streamShutdown, cancelStreams := context.WithCancel(context.Background())
	client := &Client{streamShutdown: streamShutdown, cancelStreams: cancelStreams}
	transport := newHTTPTransport(client, &http.Client{Timeout: time.Hour})
	client.transport = transport
	streamCtx, cleanupStream := client.streamContext(context.Background())
	transport.activeStreams.Add(1)
	go func() {
		defer transport.activeStreams.Done()
		defer cleanupStream()
		<-streamCtx.Done()
	}()

	closed := make(chan error)
	go func() {
		closed <- client.Close()
	}()

	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Second):
		require.FailNow(t, "Close did not cancel the active HTTP stream")
	}
	assert.ErrorIs(t, streamCtx.Err(), context.Canceled)
}

// TestHTTPSessionForRequestWaitsForRecovery verifies new requests do not reuse a key while its replacement negotiation is running.
func TestHTTPSessionForRequestWaitsForRecovery(t *testing.T) {
	oldSession := &httpSession{sessionID: "session-1", sessionKeyID: "key-1", sessionKey: []byte("old")}
	newSession := &httpSession{sessionID: "session-1", sessionKeyID: "key-2", sessionKey: []byte("new")}
	negotiation := &httpSessionNegotiation{done: make(chan struct{})}
	transport := &httpTransport{current: oldSession, negotiation: negotiation}

	result := make(chan *httpSession, 1)
	errs := make(chan error, 1)
	go func() {
		session, err := transport.sessionForRequest(context.Background(), nil, false, nil)
		result <- session
		errs <- err
	}()

	select {
	case <-result:
		require.FailNow(t, "request reused the old session during recovery")
	case <-time.After(25 * time.Millisecond):
	}

	transport.mu.Lock()
	transport.current = newSession
	transport.negotiation = nil
	close(negotiation.done)
	transport.mu.Unlock()

	var session *httpSession
	select {
	case session = <-result:
	case <-time.After(time.Second):
		require.FailNow(t, "request did not resume after recovery")
	}
	require.NoError(t, <-errs)
	defer session.Close()
	assert.Equal(t, "key-2", session.sessionKeyID)
	assert.Equal(t, []byte("new"), session.sessionKey)
}

// TestHTTPKeyNegotiationHasIndependentTimeout verifies a stalled gateway request cannot block one Client indefinitely.
func TestHTTPKeyNegotiationHasIndependentTimeout(t *testing.T) {
	releaseRequest := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseRequest) }) }
	defer release()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-releaseRequest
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
	transport, ok := client.transport.(*httpTransport)
	require.True(t, ok)
	transport.negotiationTimeout = 20 * time.Millisecond

	started := time.Now()
	_, err = transport.sessionForRequest(context.Background(), nil, false, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(started), time.Second)
	release()
}

// TestHTTPKeyNegotiationWaiterRetriesAfterLeaderTimeout verifies one stalled caller does not fail the other waiting callers.
func TestHTTPKeyNegotiationWaiterRetriesAfterLeaderTimeout(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	firstNegotiationStarted := make(chan struct{})
	releaseFirstNegotiation := make(chan struct{})
	var releaseOnce sync.Once
	releaseFirst := func() { releaseOnce.Do(func() { close(releaseFirstNegotiation) }) }
	defer releaseFirst()

	var negotiationMu sync.Mutex
	negotiationCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		negotiationMu.Lock()
		negotiationCount++
		requestNumber := negotiationCount
		negotiationMu.Unlock()
		if requestNumber == 1 {
			close(firstNegotiationStarted)
			<-releaseFirstNegotiation
			return
		}
		state.handleKeyNegotiation(w, r, req)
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
	transport := client.transport.(*httpTransport)
	transport.negotiationTimeout = 2 * time.Second

	firstErr := make(chan error, 1)
	go func() {
		_, prepareErr := transport.sessionForRequest(context.Background(), nil, false, nil)
		firstErr <- prepareErr
	}()
	select {
	case <-firstNegotiationStarted:
	case <-time.After(time.Second):
		require.FailNow(t, "first key negotiation did not start")
	}

	secondResult := make(chan *httpSession, 1)
	secondErr := make(chan error, 1)
	go func() {
		session, prepareErr := transport.sessionForRequest(context.Background(), nil, false, nil)
		secondResult <- session
		secondErr <- prepareErr
	}()

	assert.ErrorIs(t, <-firstErr, context.DeadlineExceeded)
	var session *httpSession
	select {
	case session = <-secondResult:
	case <-time.After(time.Second):
		require.FailNow(t, "waiting request did not retry key negotiation")
	}
	require.NoError(t, <-secondErr)
	require.NotNil(t, session)
	session.Close()

	negotiationMu.Lock()
	assert.Equal(t, 2, negotiationCount)
	negotiationMu.Unlock()
	releaseFirst()
}

// TestSnapshotHTTPStreamRequestCopiesMutableFields verifies asynchronous retries cannot observe caller mutations.
func TestSnapshotHTTPStreamRequestCopiesMutableFields(t *testing.T) {
	temperature := 0.5
	toolCallIndex := 1
	req := &ChatCompletionRequest{
		Messages: []Message{{
			Role: "user",
			ContentParts: []ContentPart{{
				Type:     "image_url",
				ImageURL: &ImageURL{URL: "original-image"},
			}},
			ToolCalls: []ToolCall{{
				Index: &toolCallIndex,
				ID:    "original-tool-call",
			}},
		}},
		Temperature:    &temperature,
		Stop:           []string{"original-stop"},
		ResponseFormat: json.RawMessage(`{"type":"json_object"}`),
		StreamOptions:  &StreamOptions{IncludeUsage: true},
		Tools: []Tool{{
			Type: "function",
			Function: FunctionSchema{
				Name:       "original-tool",
				Parameters: map[string]interface{}{"nested": map[string]interface{}{"value": "original-tool-value"}},
			},
		}},
		ChatTemplateKwargs: map[string]interface{}{"nested": map[string]interface{}{"value": "original-kwarg"}},
	}

	snapshot, err := snapshotHTTPStreamRequest(req)
	require.NoError(t, err)

	*req.Temperature = 0.9
	req.Stop[0] = "mutated-stop"
	req.ResponseFormat[0] = '['
	req.StreamOptions.IncludeUsage = false
	req.Messages[0].ContentParts[0].ImageURL.URL = "mutated-image"
	*req.Messages[0].ToolCalls[0].Index = 2
	req.Tools[0].Function.Parameters["nested"].(map[string]interface{})["value"] = "mutated-tool-value"
	req.ChatTemplateKwargs["nested"].(map[string]interface{})["value"] = "mutated-kwarg"

	assert.Equal(t, 0.5, *snapshot.Temperature)
	assert.Equal(t, "original-stop", snapshot.Stop[0])
	assert.JSONEq(t, `{"type":"json_object"}`, string(snapshot.ResponseFormat))
	assert.True(t, snapshot.StreamOptions.IncludeUsage)
	assert.Equal(t, "original-image", snapshot.Messages[0].ContentParts[0].ImageURL.URL)
	assert.Equal(t, 1, *snapshot.Messages[0].ToolCalls[0].Index)
	assert.Equal(t, "original-tool-value", snapshot.Tools[0].Function.Parameters["nested"].(map[string]interface{})["value"])
	assert.Equal(t, "original-kwarg", snapshot.ChatTemplateKwargs["nested"].(map[string]interface{})["value"])
}

// TestPostDashScopeHTTPSendsGatewayEnvelope verifies HTTP requests use the documented gateway body shape.
func TestPostDashScopeHTTPSendsGatewayEnvelope(t *testing.T) {
	var gotBody map[string]interface{}
	var gotAuthorization string
	var gotSessionID string
	var gotUserAgent string
	var gotSDKUserAgent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthorization = r.Header.Get("Authorization")
		gotSessionID = r.Header.Get(dashScopeSessionIDHeader)
		gotUserAgent = r.Header.Get("User-Agent")
		gotSDKUserAgent = r.Header.Get(dashScopeSDKUserAgentHeader)
		require.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "req-header-success")
		_, _ = w.Write([]byte(`{"request_id":"req-body-success","output":{"protocol_version":1},"usage":{}}`))
	}))
	defer server.Close()

	resp, _, err := postDashScopeHTTP(context.Background(), server.Client(), server.URL, "test-api-key", "sess-001", nil, &dashScopeGatewayHTTPRequest{
		Task:  "text-generation",
		Model: "test-model",
		Input: map[string]interface{}{
			"action":           "key_negotiation",
			"protocol_version": float64(1),
		},
		Parameters: map[string]interface{}{"stream": false},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, "req-body-success", resp.RequestID)

	assert.Equal(t, "Bearer test-api-key", gotAuthorization)
	assert.Equal(t, "sess-001", gotSessionID)
	assert.Equal(t, sdkUserAgent(), gotUserAgent)
	assert.Equal(t, sdkUserAgent(), gotSDKUserAgent)
	assert.Equal(t, "text-generation", gotBody["task"])
	assert.Equal(t, "test-model", gotBody["model"])
	assert.Contains(t, gotBody, "input")
	assert.Contains(t, gotBody, "parameters")
	input, ok := gotBody["input"].(map[string]interface{})
	require.True(t, ok)
	assert.NotContains(t, input, "session_id")
	assert.NotContains(t, gotBody, "header")
	assert.NotContains(t, gotBody, "payload")
}

// TestPostDashScopeHTTPAppliesExtraHeaders verifies non-streaming HTTP requests add custom headers and replace Authorization.
func TestPostDashScopeHTTPAppliesExtraHeaders(t *testing.T) {
	requestHeaders := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestHeaders <- r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"request_id":"req-extra-headers","output":{"protocol_version":1},"usage":{}}`))
	}))
	defer server.Close()

	_, _, err := postDashScopeHTTP(context.Background(), server.Client(), server.URL, "test-api-key", "sess-001", http.Header{
		"Authorization": {"Bearer gateway-token"},
		"X-Custom-Auth": {"credential"},
	}, &dashScopeGatewayHTTPRequest{})
	require.NoError(t, err)

	headers := <-requestHeaders
	assert.Equal(t, "Bearer gateway-token", headers.Get("Authorization"))
	assert.Equal(t, "credential", headers.Get("X-Custom-Auth"))
}

// TestPostDashScopeHTTPStreamSendsSDKUserAgent verifies streaming HTTP requests report the same SDK metadata as WebSocket requests.
func TestPostDashScopeHTTPStreamSendsSDKUserAgent(t *testing.T) {
	var gotUserAgent string
	var gotSDKUserAgent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserAgent = r.Header.Get("User-Agent")
		gotSDKUserAgent = r.Header.Get(dashScopeSDKUserAgentHeader)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer server.Close()

	resp, _, err := postDashScopeHTTPStream(context.Background(), server.Client(), server.URL, "test-api-key", "sess-001", nil, &dashScopeGatewayHTTPRequest{
		Model:      "test-model",
		Input:      map[string]interface{}{"action": "inference"},
		Parameters: map[string]interface{}{"stream": true},
	})
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, sdkUserAgent(), gotUserAgent)
	assert.Equal(t, sdkUserAgent(), gotSDKUserAgent)
}

// TestPostDashScopeHTTPStreamAppliesExtraHeaders verifies SSE requests add custom headers and replace Authorization.
func TestPostDashScopeHTTPStreamAppliesExtraHeaders(t *testing.T) {
	requestHeaders := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestHeaders <- r.Header.Clone()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer server.Close()

	resp, _, err := postDashScopeHTTPStream(context.Background(), server.Client(), server.URL, "test-api-key", "sess-001", http.Header{
		"Authorization": {"Bearer gateway-token"},
		"X-Custom-Auth": {"credential"},
	}, &dashScopeGatewayHTTPRequest{})
	require.NoError(t, err)
	defer resp.Body.Close()

	headers := <-requestHeaders
	assert.Equal(t, "Bearer gateway-token", headers.Get("Authorization"))
	assert.Equal(t, "credential", headers.Get("X-Custom-Auth"))
}

// TestPostDashScopeHTTPStreamAcceptsSSEErrorStatus verifies gateway-mapped HTTP errors remain available to the SSE event parser.
func TestPostDashScopeHTTPStreamAcceptsSSEErrorStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("event:error\n:HTTP_STATUS/400\ndata:{\"code\":\"InvalidParameter\",\"message\":\"invalid\"}\n\n"))
	}))
	defer server.Close()

	resp, _, err := postDashScopeHTTPStream(context.Background(), server.Client(), server.URL, "test-api-key", "sess-001", nil, &dashScopeGatewayHTTPRequest{})
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestPostDashScopeHTTPStreamRejectsNonSSEErrorStatus verifies ordinary HTTP errors still fail before stream processing.
func TestPostDashScopeHTTPStreamRejectsNonSSEErrorStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":"InvalidParameter","message":"invalid","request_id":"req-json-error"}`))
	}))
	defer server.Close()

	_, _, err := postDashScopeHTTPStream(context.Background(), server.Client(), server.URL, "test-api-key", "sess-001", nil, &dashScopeGatewayHTTPRequest{})
	require.Error(t, err)
	assert.Equal(t, "req-json-error", RequestIDFromError(err))
}

// TestPostDashScopeHTTPSuccessFallsBackToHeaderRequestID verifies successful HTTP responses keep header request ids.
func TestPostDashScopeHTTPSuccessFallsBackToHeaderRequestID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-DashScope-RequestId", "req-header-success")
		_, _ = w.Write([]byte(`{"output":{"protocol_version":1},"usage":{}}`))
	}))
	defer server.Close()

	resp, _, err := postDashScopeHTTP(context.Background(), server.Client(), server.URL, "test-api-key", "sess-001", nil, &dashScopeGatewayHTTPRequest{
		Model:      "test-model",
		Input:      map[string]interface{}{"action": "inference"},
		Parameters: map[string]interface{}{},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, "req-header-success", resp.RequestID)
}

func TestPostDashScopeHTTPDecodeErrorKeepsHeaderRequestID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "req-invalid-success")
		_, _ = w.Write([]byte(`{"output":`))
	}))
	defer server.Close()

	_, _, err := postDashScopeHTTP(context.Background(), server.Client(), server.URL, "test-api-key", "sess-001", nil, &dashScopeGatewayHTTPRequest{})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decode HTTP response")
	assert.Equal(t, "req-invalid-success", RequestIDFromError(err))
}

func TestHTTPKeyNegotiationLocalFailureKeepsGatewayRequestID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"request_id":"req-key-negotiation","output":{"protocol_version":999}}`))
	}))
	defer server.Close()

	client := &Client{
		endpoint: server.URL,
		apiKey:   "test-api-key",
		model:    "test-model",
		route:    routeForModel("test-model"),
	}
	transport := newHTTPTransport(client, &http.Client{Timeout: time.Hour})
	transport.http = server.Client()

	_, _, _, err := transport.performKeyNegotiation(context.Background(), "sess-001", nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported protocol_version")
	assert.Equal(t, "req-key-negotiation", RequestIDFromError(err))
	var apiErr *APIError
	assert.False(t, errors.As(err, &apiErr), "local verification failures must not become API errors")
}

func TestHTTPInferenceLocalFailureKeepsGatewayRequestID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"request_id":"req-inference","output":{"protocol_version":999},"usage":{}}`))
	}))
	defer server.Close()

	client := &Client{
		endpoint: server.URL,
		apiKey:   "test-api-key",
		model:    "test-model",
		route:    routeForModel("test-model"),
	}
	transport := newHTTPTransport(client, &http.Client{Timeout: time.Hour})
	transport.http = server.Client()
	session := &httpSession{
		sessionKey:   make([]byte, 32),
		sessionKeyID: "key-001",
		sessionID:    "sess-001",
	}

	_, _, err := transport.performInference(context.Background(), session, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported protocol_version")
	assert.Equal(t, "req-inference", RequestIDFromError(err))
}

// TestDashScopeGatewayHTTPErrorIncludesRequestID verifies gateway errors keep request ids for log lookup.
func TestDashScopeGatewayHTTPErrorIncludesRequestID(t *testing.T) {
	err := dashScopeGatewayHTTPError(http.StatusInternalServerError, []byte(`{
		"request_id":"req-gateway-001",
		"code":"InternalError",
		"message":"Receive batching backend response failed!"
	}`), nil)

	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	assert.Equal(t, "InternalError", apiErr.Code)
	assert.Equal(t, "req-gateway-001", apiErr.RequestID)
	assert.Equal(t, "Receive batching backend response failed! (request_id: req-gateway-001)", err.Error())
}

// TestDashScopeGatewayHTTPErrorIncludesLegacyRequestID verifies old gateway errors keep camel-case request ids.
func TestDashScopeGatewayHTTPErrorIncludesLegacyRequestID(t *testing.T) {
	err := dashScopeGatewayHTTPError(http.StatusBadRequest, []byte(`{
		"requestId":"req-gateway-legacy-001",
		"code":"InvalidParameter",
		"message":"invalid protocol_version"
	}`), nil)

	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	assert.Equal(t, "InvalidParameter", apiErr.Code)
	assert.Equal(t, "req-gateway-legacy-001", apiErr.RequestID)
	assert.Equal(t, "invalid protocol_version (request_id: req-gateway-legacy-001)", err.Error())
}

// TestDashScopeGatewayHTTPErrorFallsBackToHeaderRequestID verifies request ids can come from response headers.
func TestDashScopeGatewayHTTPErrorFallsBackToHeaderRequestID(t *testing.T) {
	header := http.Header{}
	header.Set("X-Request-Id", "req-header-001")

	err := dashScopeGatewayHTTPError(http.StatusInternalServerError, []byte(`{
		"code":"InternalError",
		"message":"Receive batching backend response failed!"
	}`), header)

	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, "req-header-001", apiErr.RequestID)
	assert.Equal(t, "Receive batching backend response failed! (request_id: req-header-001)", err.Error())
}

func TestDashScopeGatewayHTTPErrorParsesSSEDataEnvelope(t *testing.T) {
	err := dashScopeGatewayHTTPError(http.StatusBadRequest, []byte(`data:{
		"request_id":"req-too-large",
		"code":"BadRequest.TooLarge",
		"message":"Exceeded limit on max bytes to request body : 6291456"
	}`), nil)

	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	assert.Equal(t, "BadRequest.TooLarge", apiErr.Code)
	assert.Equal(t, "Exceeded limit on max bytes to request body : 6291456", apiErr.Message)
	assert.Equal(t, "req-too-large", apiErr.RequestID)
}

func TestDashScopeGatewayHTTPErrorPreservesStatusForUnstructuredBody(t *testing.T) {
	header := http.Header{}
	header.Set("X-Request-Id", "req-unstructured")

	err := dashScopeGatewayHTTPError(http.StatusBadGateway, []byte("upstream unavailable"), header)

	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadGateway, apiErr.StatusCode)
	assert.Equal(t, "HTTP gateway returned status 502: upstream unavailable", apiErr.Message)
	assert.Equal(t, "req-unstructured", apiErr.RequestID)
}

// TestDashScopeMessageFromHTTPStreamDataReturnsRequestID verifies SSE data request ids are preserved.
func TestDashScopeMessageFromHTTPStreamDataReturnsRequestID(t *testing.T) {
	msg, requestID, err := dashScopeMessageFromHTTPStreamData([]byte(`{"request_id":"req-stream-001","output":{"choices":[{"index":0,"delta":{"content":"x"}}],"protocol_version":1}}`))
	require.NoError(t, err)
	require.NotNil(t, msg)
	assert.Equal(t, "req-stream-001", requestID)
}

func TestDecryptHTTPGatewayErrorPreservesMetadata(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	encrypted, err := encryptContent("max_tokens must be at least 1, got -10", sessionKey)
	require.NoError(t, err)

	got := decryptHTTPGatewayError(&APIError{
		StatusCode: http.StatusBadRequest,
		Code:       "InvalidParameter",
		Message:    encryptedBackendErrorStatusPrefix + encrypted,
		RequestID:  "req-http-400",
	}, sessionKey)

	var apiErr *APIError
	require.ErrorAs(t, got, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	assert.Equal(t, "InvalidParameter", apiErr.Code)
	assert.Equal(t, "max_tokens must be at least 1, got -10", apiErr.Message)
	assert.Equal(t, "req-http-400", apiErr.RequestID)
}

// TestManagerChatOverflowOnError verifies the result returned alongside a failed inference.
func TestManagerChatOverflowOnError(t *testing.T) {
	for _, overflow := range []bool{false, true} {
		state := newHTTPRecoveryTestServer(t)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req dashScopeGatewayHTTPRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			if req.Input["action"] == "key_negotiation" {
				state.handleKeyNegotiation(w, r, req)
				return
			}
			if overflow {
				w.Header().Set(dashScopeInnerPTUOverflowHeader, "true")
			}
			http.Error(w, "inference failed", http.StatusBadRequest)
		}))
		t.Cleanup(server.Close)
		mgr := newSessionManagerForTest(t, server.URL, state, nil)
		t.Cleanup(func() { assert.NoError(t, mgr.Close()) })
		for _, stream := range []bool{false, true} {
			got, err := mgr.Chat(context.Background(), "test-model", nil, &ChatCompletionRequest{
				Messages: []Message{{Role: "user", Content: "hello"}}, Stream: stream,
			})
			require.Error(t, err)
			if overflow {
				require.NotNil(t, got)
				assert.True(t, got.PTUOverflow)
			} else {
				assert.Nil(t, got)
			}
		}
	}
}

// TestDecodeHTTPInferenceInvalidCiphertext retains the header and the local error's request ID.
func TestDecodeHTTPInferenceInvalidCiphertext(t *testing.T) {
	for _, id := range []string{"req-bad-ciphertext", ""} {
		for _, overflow := range []bool{false, true} {
			response := &dashScopeGatewayHTTPResponse{PTUOverflow: overflow}
			gatewayErr := &APIError{StatusCode: http.StatusBadRequest, Message: encryptedBackendErrorStatusPrefix + "!", RequestID: id}
			completion, err := decodeHTTPInference(response, gatewayErr, []byte("0123456789abcdef0123456789abcdef"), nil)
			require.ErrorContains(t, err, "failed to decrypt HTTP gateway error")
			assert.Nil(t, apiErrorFrom(err))
			assert.Equal(t, id, RequestIDFromError(err))
			require.NotNil(t, completion)
			assert.Equal(t, id, completion.RequestID)
			assert.Equal(t, overflow, completion.PTUOverflow)
		}
	}
}

// TestReadStreamResponsePreservesHTTPErrorStatus covers unmarked gateway errors and event status precedence.
func TestReadStreamResponsePreservesHTTPErrorStatus(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 413, 422, 429, 500} {
		for _, prefix := range []string{"", "event:error\n", ":HTTP_STATUS/200\n"} {
			t.Run(fmt.Sprintf("Status%dPrefix%q", status, prefix), func(t *testing.T) {
				body := prefix + "data:{\"code\":\"UnknownGatewayCode\",\"message\":\"rejected\",\"request_id\":\"body-id\"}\n\n"
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream;charset=UTF-8")
					w.Header().Set("X-Request-Id", "header-id")
					w.WriteHeader(status)
					_, _ = io.WriteString(w, body)
				}))
				defer server.Close()
				resp, _, err := postDashScopeHTTPStream(context.Background(), server.Client(), server.URL, "key", "session", nil, &dashScopeGatewayHTTPRequest{})
				require.NoError(t, err)
				completion := &ChatCompletion{}
				delivered := false
				retry, err := readHTTPStreamResponse(context.Background(), resp, "session", nil, "key-id", completion, make(chan ChatCompletionChunk, 1), &delivered)
				var apiErr *APIError
				require.ErrorAs(t, err, &apiErr)
				assert.Equal(t, status, apiErr.StatusCode)
				assert.Equal(t, "UnknownGatewayCode", apiErr.Code)
				assert.Equal(t, "rejected", apiErr.Message)
				assert.Equal(t, "body-id", apiErr.RequestID)
				assert.Equal(t, "body-id", completion.RequestID)
				assert.False(t, retry)
				assert.False(t, delivered)
			})
		}
	}
	for _, deliveredInitially := range []bool{false, true} {
		t.Run(fmt.Sprintf("RecoveryDelivered%t", deliveredInitially), func(t *testing.T) {
			body := "data:{\"code\":\"SessionKeyUnavailable\",\"message\":\"expired\",\"request_id\":\"error-id\"}\n\n"
			for _, prefix := range []string{"", ":HTTP_STATUS/422\n"} {
				completion := &ChatCompletion{RequestID: "stream-id"}
				delivered := deliveredInitially
				status := 422
				if prefix != "" {
					status = 400 // The explicit event error status takes precedence.
				}
				resp := &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(prefix + body))}
				retry, err := readHTTPStreamResponse(context.Background(), resp, "session", nil, "key-id", completion, make(chan ChatCompletionChunk, 1), &delivered)
				var apiErr *APIError
				require.ErrorAs(t, err, &apiErr)
				assert.Equal(t, 422, apiErr.StatusCode)
				assert.Equal(t, !deliveredInitially, retry)
				if deliveredInitially {
					assert.Equal(t, "stream-id", completion.RequestID)
				} else {
					assert.Equal(t, "error-id", completion.RequestID)
				}
			}
		})
	}
}

// TestReadStreamResponseRejectsHTTPErrorWithoutPayload ensures terminal markers and EOF cannot hide HTTP errors.
func TestReadStreamResponseRejectsHTTPErrorWithoutPayload(t *testing.T) {
	for _, body := range []string{"", ":keepalive\n\n", "data:[DONE]\n\n"} {
		t.Run(fmt.Sprintf("Body%q", body), func(t *testing.T) {
			resp := &http.Response{StatusCode: 400, Header: http.Header{"X-Request-Id": {"header-id"}}, Body: io.NopCloser(strings.NewReader(body))}
			delivered := false
			retry, err := readHTTPStreamResponse(context.Background(), resp, "session", nil, "key-id", &ChatCompletion{}, make(chan ChatCompletionChunk, 1), &delivered)
			var apiErr *APIError
			require.ErrorAs(t, err, &apiErr)
			assert.Equal(t, 400, apiErr.StatusCode)
			assert.Equal(t, "header-id", apiErr.RequestID)
			assert.Contains(t, apiErr.Message, "without an error payload")
			assert.False(t, retry)
		})
	}
}

// TestReadStreamResponseDecryptsUnmarkedHTTPError preserves encrypted backend errors and recovery codes.
func TestReadStreamResponseDecryptsUnmarkedHTTPError(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	encrypted, err := encryptContent("backend rejected request", sessionKey)
	require.NoError(t, err)
	for _, code := range []string{"InvalidParameter", "UnprocessableEntity"} {
		t.Run(code, func(t *testing.T) {
			status := http.StatusBadRequest
			if code == "UnprocessableEntity" {
				status = http.StatusUnprocessableEntity
			}
			body := fmt.Sprintf("data:{\"code\":%q,\"message\":%q,\"request_id\":\"encrypted-id\"}\n\n", code, encryptedBackendErrorStatusPrefix+encrypted)
			resp := &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
			delivered := false
			retry, err := readHTTPStreamResponse(context.Background(), resp, "session", sessionKey, "key-id", &ChatCompletion{}, make(chan ChatCompletionChunk, 1), &delivered)
			var apiErr *APIError
			require.ErrorAs(t, err, &apiErr)
			assert.Equal(t, status, apiErr.StatusCode)
			assert.Equal(t, code, apiErr.Code)
			assert.Equal(t, "backend rejected request", apiErr.Message)
			assert.Equal(t, "encrypted-id", apiErr.RequestID)
			assert.Equal(t, code == "UnprocessableEntity", retry)
		})
	}
}

func TestReadStreamResponseReturnsDecryptedGatewayError(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	encrypted, err := encryptContent("max_tokens must be at least 1, got -10", sessionKey)
	require.NoError(t, err)

	body := fmt.Sprintf("event:error\n:HTTP_STATUS/400\ndata:{\"code\":\"InvalidParameter\",\"message\":%q,\"request_id\":\"req-stream-400\"}\n\n", encryptedBackendErrorStatusPrefix+encrypted)
	transport := &httpTransport{}
	completion := &ChatCompletion{}
	delivered := false
	retry, got := transport.readStreamResponse(
		context.Background(),
		&http.Response{Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}},
		&httpSession{sessionKey: sessionKey},
		completion,
		make(chan ChatCompletionChunk, 1),
		&delivered,
	)

	assert.False(t, retry)
	var apiErr *APIError
	require.ErrorAs(t, got, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	assert.Equal(t, "InvalidParameter", apiErr.Code)
	assert.Equal(t, "max_tokens must be at least 1, got -10", apiErr.Message)
	assert.Equal(t, "req-stream-400", apiErr.RequestID)
	assert.Equal(t, "req-stream-400", completion.RequestID)
}

func TestReadStreamResponseFreezesRequestIDAtFirstChunk(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	encrypted, err := encryptContent("hello", sessionKey)
	require.NoError(t, err)

	deltaOutput, err := json.Marshal(InferenceOutput{Choices: []InferenceChoice{{
		Delta: &ResponseMessage{Content: encrypted},
	}}})
	require.NoError(t, err)
	finishOutput, err := json.Marshal(InferenceOutput{Choices: []InferenceChoice{{
		FinishReason: "stop",
	}}})
	require.NoError(t, err)

	body := fmt.Sprintf(
		"data:%s\n\ndata:%s\n\n",
		mustMarshalString(t, dashScopeGatewayHTTPResponse{RequestID: "first-request-id", Output: deltaOutput}),
		mustMarshalString(t, dashScopeGatewayHTTPResponse{RequestID: "unexpected-later-id", Output: finishOutput}),
	)
	completion := &ChatCompletion{}
	delivered := false
	chunks := make(chan ChatCompletionChunk, 1)
	retry, got := (&httpTransport{}).readStreamResponse(
		context.Background(),
		&http.Response{Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}},
		&httpSession{sessionKey: sessionKey},
		completion,
		chunks,
		&delivered,
	)

	assert.False(t, retry)
	require.NoError(t, got)
	assert.True(t, delivered)
	assert.Equal(t, "first-request-id", completion.RequestID)
	assert.Equal(t, "hello", (<-chunks).Content)
}

func TestReadStreamResponseKeepsStreamRequestIDOnLaterError(t *testing.T) {
	previousDebug := debugEnabled
	previousLogOutput := log.Writer()
	var logs bytes.Buffer
	debugEnabled = true
	log.SetOutput(&logs)
	t.Cleanup(func() {
		debugEnabled = previousDebug
		log.SetOutput(previousLogOutput)
	})

	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	encrypted, err := encryptContent("hello", sessionKey)
	require.NoError(t, err)

	deltaOutput, err := json.Marshal(InferenceOutput{Choices: []InferenceChoice{{
		Delta: &ResponseMessage{Content: encrypted},
	}}})
	require.NoError(t, err)
	body := fmt.Sprintf(
		"data:%s\n\nevent:error\n:HTTP_STATUS/500\ndata:%s\n\n",
		mustMarshalString(t, dashScopeGatewayHTTPResponse{RequestID: "stream-request-id", Output: deltaOutput}),
		mustMarshalString(t, dashScopeGatewayHTTPErrorResponse{RequestID: "error-event-id", Message: "stream failed"}),
	)
	completion := &ChatCompletion{}
	delivered := false
	chunks := make(chan ChatCompletionChunk, 1)
	retry, got := (&httpTransport{}).readStreamResponse(
		context.Background(),
		&http.Response{Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}},
		&httpSession{sessionKey: sessionKey},
		completion,
		chunks,
		&delivered,
	)

	assert.False(t, retry)
	var apiErr *APIError
	require.ErrorAs(t, got, &apiErr)
	assert.Equal(t, "error-event-id", apiErr.RequestID)
	assert.Equal(t, "stream-request-id", completion.RequestID)
	assert.Equal(t, "hello", (<-chunks).Content)
	assert.Contains(t, logs.String(), `previous_request_id="" request_id="stream-request-id"`)
	assert.Contains(t, logs.String(), `stream_request_id="stream-request-id" error_request_id="error-event-id"`)
}

// TestReadStreamResponseRejectsPrematureEOF verifies an incomplete SSE response is not reported as success.
func TestReadStreamResponseRejectsPrematureEOF(t *testing.T) {
	transport := &httpTransport{}
	delivered := false

	retry, err := transport.readStreamResponse(
		context.Background(),
		&http.Response{Body: io.NopCloser(strings.NewReader("data:{\"usage\":{\"total_tokens\":1}}\n\n"))},
		&httpSession{},
		&ChatCompletion{},
		make(chan ChatCompletionChunk, 1),
		&delivered,
	)

	assert.False(t, retry)
	require.Error(t, err)
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

// TestReadStreamResponseAcceptsDoneEvent verifies the SSE completion marker ends a stream successfully.
func TestReadStreamResponseAcceptsDoneEvent(t *testing.T) {
	transport := &httpTransport{}
	delivered := false

	retry, err := transport.readStreamResponse(
		context.Background(),
		&http.Response{Body: io.NopCloser(strings.NewReader("data:[DONE]\n\n"))},
		&httpSession{},
		&ChatCompletion{},
		make(chan ChatCompletionChunk, 1),
		&delivered,
	)

	assert.False(t, retry)
	require.NoError(t, err)
}

// TestRecoverableHTTPSessionErrorsOnlyRetriesUnavailable verifies capacity pressure does not trigger renegotiation.
func TestRecoverableHTTPSessionErrorsOnlyRetriesUnavailable(t *testing.T) {
	assert.True(t, isRecoverableHTTPSessionError(&APIError{Code: sessionKeyUnavailableCode}))
	for _, apiErr := range []*APIError{
		{StatusCode: 429, Code: "SessionKeyLimitExceeded"},
		{StatusCode: 400, Code: "InvalidParameter", Message: "Multimodal input is not supported on this model"},
		{StatusCode: 413, Code: "RequestEntityTooLarge"},
		{StatusCode: 502, Code: "InternalError"},
	} {
		assert.False(t, isRecoverableHTTPSessionError(apiErr))
	}
}

// TestSDKProxyGatewayIsolation exercises real CONNECT tunnels, key negotiation,
// encrypted inference and streams through two independent Client/Manager instances.
func TestSDKProxyGatewayIsolation(t *testing.T) {
	for _, managerAPI := range []bool{false, true} {
		for _, streaming := range []bool{false, true} {
			for _, secureProxy := range []bool{false, true} {
				t.Run(fmt.Sprintf("Manager%tStream%tHTTPSProxy%t", managerAPI, streaming, secureProxy), func(t *testing.T) {
					t.Setenv("NO_PROXY", "*")
					state := newHTTPRecoveryTestServer(t)
					origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						assert.Empty(t, r.Header.Get("Proxy-Authorization"))
						assert.Equal(t, "Bearer test-api-key", r.Header.Get("Authorization"))
						var req dashScopeGatewayHTTPRequest
						if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&req)) {
							return
						}
						if req.Input["action"] == "key_negotiation" {
							state.handleKeyNegotiation(w, r, req)
							return
						}
						key := state.recordInferenceRequest(r, req)
						if streaming {
							state.writeStreamInference(w, key, "answer")
						} else {
							state.writeNonStreamInference(w, key, "answer")
						}
					}))
					defer origin.Close()
					first, firstCount := newGatewayProxy(t, origin.Listener.Addr().String(), secureProxy)
					second, secondCount := newGatewayProxy(t, origin.Listener.Addr().String(), secureProxy)
					trustProxyTestServers(t, origin, first, second)
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					var calls []func() (*ChatCompletion, error)
					for index, proxy := range []*httptest.Server{first, second} {
						opts := Options{
							Endpoint: origin.URL + "/api/v1/services", APIKey: "test-api-key",
							Model: "test-model", ProxyURL: authenticatedProxyURL(t, proxy.URL),
							DisableTransparencyReport: true,
						}
						req := &ChatCompletionRequest{Stream: streaming, Messages: []Message{{Role: "user", Content: "hello"}}}
						if managerAPI {
							manager, err := NewSessionManager(&SessionManagerOptions{Options: opts})
							require.NoError(t, err)
							defer manager.Close()
							manager.verifier.pubKeyCache.SetDefault(state.serverPubKeyPEM, &verifiedPubKeyCacheEntry{verifiedAt: time.Now()})
							headers := http.Header{"X-Session-Affinity": {fmt.Sprintf("proxy-%d", index)}}
							calls = append(calls, func() (*ChatCompletion, error) { return manager.Chat(ctx, "test-model", headers, req) })
						} else {
							client, err := NewClient(&opts)
							require.NoError(t, err)
							defer client.Close()
							client.pubKeyCache.SetDefault(state.serverPubKeyPEM, &verifiedPubKeyCacheEntry{verifiedAt: time.Now()})
							calls = append(calls, func() (*ChatCompletion, error) { return client.Chat(ctx, req) })
						}
					}
					var wg sync.WaitGroup
					for _, call := range calls {
						wg.Add(1)
						go func() {
							defer wg.Done()
							completion, err := call()
							if !assert.NoError(t, err) {
								return
							}
							if streaming {
								var content strings.Builder
								for chunk := range completion.Chunks {
									content.WriteString(chunk.Content)
								}
								assert.NoError(t, completion.Error)
								assert.Equal(t, "answer", content.String())
							} else {
								assert.Equal(t, "answer", completion.Content)
							}
						}()
					}
					wg.Wait()
					assert.Greater(t, firstCount.Load(), int32(0))
					assert.Greater(t, secondCount.Load(), int32(0))
					state.mu.Lock()
					assert.Equal(t, 2, state.keyNegotiations)
					assert.Equal(t, 2, state.inferences)
					state.mu.Unlock()
				})
			}
		}
	}
}

// TestHTTPPTUOverflow verifies gateway header precedence and absence semantics.
func TestHTTPPTUOverflow(t *testing.T) {
	for _, tc := range []struct {
		inner, public string
		want          bool
	}{
		{"true", "", true}, {"", "true", true}, {"false", "true", false},
		{"", "false", false}, {"", "", false},
	} {
		header := make(http.Header)
		if tc.inner != "" {
			header.Set("x-dashscope-inner-ptu-overflow", tc.inner)
		}
		if tc.public != "" {
			header.Set("x-dashscope-ptu-overflow", tc.public)
		}
		assert.Equal(t, tc.want, httpPTUOverflow(header), "inner=%q public=%q", tc.inner, tc.public)
	}
}
