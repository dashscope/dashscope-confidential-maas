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
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSplitBytesSmallData verifies small payloads are returned as a single chunk.
func TestSplitBytesSmallData(t *testing.T) {
	data := []byte("hello")
	chunks := splitBytes(data, 1024)
	require.Len(t, chunks, 1)
	assert.Equal(t, data, chunks[0])
}

// TestSplitBytesExactBoundary verifies payloads exactly at the limit are not split.
func TestSplitBytesExactBoundary(t *testing.T) {
	data := []byte("abcdef")
	chunks := splitBytes(data, 6)
	require.Len(t, chunks, 1)
	assert.Equal(t, data, chunks[0])
}

// TestSplitBytesMultipleChunks verifies oversized payloads are split into ordered chunks.
func TestSplitBytesMultipleChunks(t *testing.T) {
	data := []byte("abcdefghij")
	chunks := splitBytes(data, 3)
	require.Len(t, chunks, 4)
	assert.Equal(t, []byte("abc"), chunks[0])
	assert.Equal(t, []byte("def"), chunks[1])
	assert.Equal(t, []byte("ghi"), chunks[2])
	assert.Equal(t, []byte("j"), chunks[3])
}

// TestSplitBytesUTF8SafeBoundary verifies chunk boundaries do not corrupt UTF-8.
func TestSplitBytesUTF8SafeBoundary(t *testing.T) {
	data := []byte(`{"content":"` + strings.Repeat("A", 7) + `🙂中文"}`)
	chunks := splitBytes(data, 20)
	require.True(t, len(chunks) > 1)

	var reassembled []byte
	for _, chunk := range chunks {
		assert.True(t, utf8.Valid(chunk), "each fragment data must be valid UTF-8")
		reassembled = append(reassembled, chunk...)
	}
	assert.Equal(t, data, reassembled)
}

// TestUnsafeByteSplitCorruptsUTF8FragmentData documents why fragment splitting must preserve UTF-8.
func TestUnsafeByteSplitCorruptsUTF8FragmentData(t *testing.T) {
	original := []byte(`{"content":"🙂"}`)
	emojiOffset := strings.Index(string(original), "🙂")
	require.NotEqual(t, -1, emojiOffset)

	unsafeFirst := original[:emojiOffset+1]
	unsafeData := string(unsafeFirst)
	encoded, err := json.Marshal(map[string]string{"data": unsafeData})
	require.NoError(t, err)

	var decoded map[string]string
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	assert.NotEqual(t, unsafeFirst, []byte(decoded["data"]))
	assert.Contains(t, decoded["data"], "�")
}

// TestSplitBytesReassemblyIntegrity verifies split chunks can be reassembled byte-for-byte.
func TestSplitBytesReassemblyIntegrity(t *testing.T) {
	msg := map[string]interface{}{
		"messages": []map[string]string{
			{"role": "user", "content": strings.Repeat("A", 1000)},
			{"role": "assistant", "content": strings.Repeat("B", 1000)},
		},
	}
	data, err := json.Marshal(msg)
	require.NoError(t, err)

	for _, chunkSize := range []int{100, 256, 500, 1024} {
		chunks := splitBytes(data, chunkSize)
		var reassembled []byte
		for _, c := range chunks {
			reassembled = append(reassembled, c...)
		}
		assert.Equal(t, data, reassembled, "chunkSize=%d", chunkSize)
		assert.True(t, json.Valid(reassembled), "chunkSize=%d", chunkSize)
	}
}

// TestIsConnectionErrorAcceptsGatewayTimeoutMessage verifies legacy gateway timeout payloads are reconnectable.
func TestIsConnectionErrorAcceptsGatewayTimeoutMessage(t *testing.T) {
	err := errors.New(websocketGatewayResponseTimeout)
	assert.True(t, isConnectionError(err))
}

func newTestWSPair(t *testing.T) (*websocket.Conn, *websocket.Conn, func()) {
	t.Helper()
	connCh := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		connCh <- conn
	}))
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	clientConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	require.NoError(t, err)

	serverConn := <-connCh
	cleanup := func() {
		clientConn.Close()
		serverConn.Close()
		server.Close()
	}
	return clientConn, serverConn, cleanup
}

// TestDialWebSocketUsesAPIKeyAuthorization verifies an unset extra-header configuration preserves existing authentication.
func TestDialWebSocketUsesAPIKeyAuthorization(t *testing.T) {
	requestHeaders := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestHeaders <- r.Header.Clone()
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, err := dialWebSocket(context.Background(), wsURL, "api-key", nil, nil)
	require.NoError(t, err)
	defer conn.Close()

	headers := <-requestHeaders
	assert.Equal(t, "Bearer api-key", headers.Get("Authorization"))
}

// TestDialWebSocketExtraHeadersOverrideAuthorization verifies custom headers are applied to WebSocket handshakes.
func TestDialWebSocketExtraHeadersOverrideAuthorization(t *testing.T) {
	requestHeaders := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestHeaders <- r.Header.Clone()
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, err := dialWebSocket(context.Background(), wsURL, "api-key", http.Header{
		"Authorization": {"Bearer gateway-token"},
		"X-Custom-Auth": {"credential"},
	}, nil)
	require.NoError(t, err)
	defer conn.Close()

	headers := <-requestHeaders
	assert.Equal(t, "Bearer gateway-token", headers.Get("Authorization"))
	assert.Equal(t, "credential", headers.Get("X-Custom-Auth"))
}

func readAllMessages(conn *websocket.Conn) [][]byte {
	var msgs [][]byte
	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			break
		}
		msgs = append(msgs, msg)
	}
	return msgs
}

func testFragmentRequest(taskID string) *DashScopeMessage {
	return &DashScopeMessage{
		Header: DashScopeHeader{
			TaskID:     taskID,
			Action:     "continue-task",
			Streaming:  "duplex",
			Attributes: map[string]interface{}{"model": "test"},
		},
		Payload: DashScopePayload{
			TaskGroup: "aigc",
			Task:      "text-generation",
			Function:  "generation",
			Model:     "test-model",
		},
	}
}

func newTestWebSocketSession(conn *websocket.Conn) *webSocketSession {
	return &webSocketSession{
		conn:   conn,
		taskID: "test-task",
		done:   make(chan struct{}),
	}
}

// TestSendFragmentedEnvelopeStructure verifies websocket fragments keep the DashScope envelope fields.
func TestSendFragmentedEnvelopeStructure(t *testing.T) {
	clientConn, serverConn, cleanup := newTestWSPair(t)
	defer cleanup()

	session := newTestWebSocketSession(clientConn)

	originalJSON := []byte(`{"payload":{"input":{"action":"inference","messages":[` +
		`{"role":"user","content":"` + strings.Repeat("X", fragmentRawChunkSize+1024) + `"}]}}}`)

	err := sendFragmented(session, testFragmentRequest("test-task-id"), originalJSON)
	require.NoError(t, err)
	clientConn.Close()

	received := readAllMessages(serverConn)
	require.True(t, len(received) > 1, "expected multiple fragments, got %d", len(received))

	var reassembled []byte
	var firstFragmentID string
	for i, raw := range received {
		var envelope DashScopeMessage
		err := json.Unmarshal(raw, &envelope)
		require.NoError(t, err, "fragment %d", i)

		assert.Equal(t, "test-task-id", envelope.Header.TaskID)
		assert.Equal(t, "continue-task", envelope.Header.Action)
		assert.Equal(t, "duplex", envelope.Header.Streaming)
		assert.Equal(t, "aigc", envelope.Payload.TaskGroup)
		assert.Equal(t, "text-generation", envelope.Payload.Task)
		assert.Equal(t, "generation", envelope.Payload.Function)
		assert.Equal(t, "test-model", envelope.Payload.Model)

		action, _ := envelope.Payload.Input["action"].(string)
		assert.Equal(t, "fragment", action)

		fragmentID, _ := envelope.Payload.Input["fragment_id"].(string)
		assert.NotEmpty(t, fragmentID)
		if i == 0 {
			firstFragmentID = fragmentID
		} else {
			assert.Equal(t, firstFragmentID, fragmentID, "all fragments must share same fragment_id")
		}

		indexF, _ := envelope.Payload.Input["fragment_index"].(float64)
		totalF, _ := envelope.Payload.Input["fragment_total"].(float64)
		assert.Equal(t, float64(i), indexF)
		assert.Equal(t, float64(len(received)), totalF)

		data, _ := envelope.Payload.Input["data"].(string)
		assert.NotEmpty(t, data)
		assert.True(t, utf8.ValidString(data))
		reassembled = append(reassembled, []byte(data)...)
		assert.LessOrEqual(t, len(raw), fragmentFrameSizeLimit)
	}

	assert.Equal(t, originalJSON, reassembled)
}

// TestSendInferenceRequestNoFragmentWhenSmall verifies small websocket inference requests are sent as one message.
func TestSendInferenceRequestNoFragmentWhenSmall(t *testing.T) {
	clientConn, serverConn, cleanup := newTestWSPair(t)
	defer cleanup()

	session := newTestWebSocketSession(clientConn)
	inferReq := &DashScopeMessage{
		Header: DashScopeHeader{TaskID: "small-task", Action: "continue-task"},
		Payload: DashScopePayload{
			Input: map[string]interface{}{
				"action":   "inference",
				"messages": []map[string]string{{"role": "user", "content": "hi"}},
			},
		},
	}

	err := sendWebSocketInferenceRequest(session, inferReq)
	require.NoError(t, err)
	clientConn.Close()

	received := readAllMessages(serverConn)
	require.Len(t, received, 1, "small message should not be fragmented")

	var msg DashScopeMessage
	err = json.Unmarshal(received[0], &msg)
	require.NoError(t, err)
	action, _ := msg.Payload.Input["action"].(string)
	assert.Equal(t, "inference", action)
}

// TestSendInferenceRequestFragmentWhenLarge verifies large websocket inference requests are fragmented safely.
func TestSendInferenceRequestFragmentWhenLarge(t *testing.T) {
	clientConn, serverConn, cleanup := newTestWSPair(t)
	defer cleanup()

	inferReq := testFragmentRequest("large-task")
	inferReq.Payload.Input = map[string]interface{}{
		"action": "inference",
		"messages": []map[string]string{
			{"role": "user", "content": strings.Repeat("hello ", 50000)},
		},
	}
	inferReq.Payload.Parameters = map[string]interface{}{
		"stream":     true,
		"max_tokens": 128,
	}
	originalJSON, err := json.Marshal(inferReq)
	require.NoError(t, err)

	session := newTestWebSocketSession(clientConn)
	err = sendWebSocketInferenceRequest(session, inferReq)
	require.NoError(t, err)
	clientConn.Close()

	received := readAllMessages(serverConn)
	require.True(t, len(received) > 1, "expected multiple fragments, got %d", len(received))

	var reassembled []byte
	for i, raw := range received {
		var envelope DashScopeMessage
		require.NoError(t, json.Unmarshal(raw, &envelope), "fragment %d", i)

		data, _ := envelope.Payload.Input["data"].(string)
		assert.True(t, utf8.ValidString(data))
		reassembled = append(reassembled, []byte(data)...)
	}

	assert.Equal(t, originalJSON, reassembled)
}

// TestSendFragmentedTooLargeError verifies the websocket fragment count limit is enforced.
func TestSendFragmentedTooLargeError(t *testing.T) {
	clientConn, _, cleanup := newTestWSPair(t)
	defer cleanup()

	session := newTestWebSocketSession(clientConn)

	largeData := []byte(strings.Repeat("A", fragmentRawChunkSize*maxFragmentCount+1))
	err := sendFragmented(session, testFragmentRequest("task"), largeData)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "too large")
}

// TestSendFragmentedEnvelopeTooLargeError verifies encoded fragment envelopes must stay below the frame limit.
func TestSendFragmentedEnvelopeTooLargeError(t *testing.T) {
	clientConn, _, cleanup := newTestWSPair(t)
	defer cleanup()

	session := newTestWebSocketSession(clientConn)
	req := testFragmentRequest("task")
	req.Header.Attributes = map[string]interface{}{"large": strings.Repeat("A", fragmentFrameSizeLimit)}

	err := sendFragmented(session, req, []byte("A"))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "encoded message too large")
}

// TestWebSocketProxyTunnel checks HTTP(S) proxy tunnels, TLS, authentication and WebSocket data.
func TestWebSocketProxyTunnel(t *testing.T) {
	for _, secureProxy := range []bool{false, true} {
		for _, secureTarget := range []bool{false, true} {
			t.Run(fmt.Sprintf("HTTPSProxy%tWSS%t", secureProxy, secureTarget), func(t *testing.T) {
				origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					assert.Equal(t, "Bearer key", r.Header.Get("Authorization"))
					assert.Empty(t, r.Header.Get("Proxy-Authorization"))
					conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
					if !assert.NoError(t, err) {
						return
					}
					defer conn.Close()
					messageType, payload, err := conn.ReadMessage()
					if assert.NoError(t, err) {
						assert.NoError(t, conn.WriteMessage(messageType, payload))
					}
				}))
				if secureTarget {
					origin.EnableHTTP2 = true
					origin.StartTLS()
				} else {
					origin.Start()
				}
				defer origin.Close()
				proxy, count := newGatewayProxy(t, origin.Listener.Addr().String(), secureProxy)
				trustProxyTestServers(t, origin, proxy)
				http.DefaultTransport.(*http.Transport).TLSClientConfig.NextProtos = []string{"h2", "http/1.1"}
				client, err := NewClient(&Options{
					Endpoint: "ws" + strings.TrimPrefix(origin.URL, "http"), APIKey: "key", Model: "model",
					ProxyURL: authenticatedProxyURL(t, proxy.URL), DisableTransparencyReport: true,
				})
				require.NoError(t, err)
				defer client.Close()
				transport := client.transport.(*webSocketTransport)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				conn, err := dialWebSocket(ctx, client.endpoint, client.apiKey, nil, transport.proxyTransport)
				require.NoError(t, err)
				defer conn.Close()
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
				require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte("payload")))
				_, payload, err := conn.ReadMessage()
				require.NoError(t, err)
				assert.Equal(t, "payload", string(payload))
				assert.Equal(t, int32(1), count.Load())
			})
		}
	}
}

// TestWebSocketProxyCancellation verifies cancellation interrupts a stalled CONNECT without a deadline.
func TestWebSocketProxyCancellation(t *testing.T) {
	connected := make(chan struct{})
	release := make(chan struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodConnect, r.Method)
		close(connected)
		<-release
	}))
	defer proxy.Close()
	defer close(release)
	client, err := NewClient(&Options{
		Endpoint: "ws://gateway.invalid", APIKey: "key", Model: "model",
		ProxyURL: proxy.URL, DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	defer client.Close()
	transport := client.transport.(*webSocketTransport)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		conn, err := dialWebSocket(ctx, client.endpoint, client.apiKey, nil, transport.proxyTransport)
		if conn != nil {
			_ = conn.Close()
		}
		result <- err
	}()
	select {
	case <-connected:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "proxy did not receive CONNECT")
	}
	cancel()
	select {
	case err := <-result:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "CONNECT did not stop after cancellation")
	}
}

// TestWebSocketProxyAuthentication checks URL userinfo matches net/http authentication semantics.
func TestWebSocketProxyAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name string
		user *url.Userinfo
	}{
		{"Anonymous", nil},
		{"UsernameOnly", url.User("proxy-user")},
		{"EmptyPassword", url.UserPassword("proxy-user", "")},
		{"EscapedPassword", url.UserPassword("proxy user", "p@ss:/word")},
	} {
		for _, secure := range []bool{false, true} {
			t.Run(fmt.Sprintf("%sHTTPS%t", tc.name, secure), func(t *testing.T) {
				var hits atomic.Int32
				handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					assert.Equal(t, http.MethodConnect, r.Method)
					assert.Empty(t, r.Header.Get("Authorization"))
					expected := ""
					if tc.user != nil {
						password, _ := tc.user.Password()
						expected = "Basic " + base64.StdEncoding.EncodeToString([]byte(tc.user.Username()+":"+password))
					}
					assert.Equal(t, expected, r.Header.Get("Proxy-Authorization"))
					http.Error(w, "test proxy rejects CONNECT", http.StatusBadGateway)
				})
				var proxy *httptest.Server
				if secure {
					proxy = httptest.NewTLSServer(handler)
				} else {
					proxy = httptest.NewServer(handler)
				}
				defer proxy.Close()
				trustProxyTestServers(t, proxy)
				proxyURL, err := url.Parse(proxy.URL)
				require.NoError(t, err)
				proxyURL.User = tc.user
				client, err := NewClient(&Options{
					Endpoint: "wss://gateway.invalid", APIKey: "key", Model: "model",
					ProxyURL: proxyURL.String(), DisableTransparencyReport: true,
				})
				require.NoError(t, err)
				defer client.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				transport := client.transport.(*webSocketTransport)
				conn, err := dialWebSocket(ctx, client.endpoint, client.apiKey, nil, transport.proxyTransport)
				require.ErrorContains(t, err, "Bad Gateway")
				assert.Nil(t, conn)
				assert.Equal(t, int32(1), hits.Load())
			})
		}
	}
}

// TestWebSocketProxyRejectsUntrustedTLS verifies proxy and target certificate failures stop the connection.
func TestWebSocketProxyRejectsUntrustedTLS(t *testing.T) {
	for _, secureProxy := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTPSProxy%t", secureProxy), func(t *testing.T) {
			var hits atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
			var origin *httptest.Server
			if secureProxy {
				origin = httptest.NewServer(handler)
			} else {
				origin = httptest.NewTLSServer(handler)
			}
			defer origin.Close()
			proxy, _ := newGatewayProxy(t, origin.Listener.Addr().String(), secureProxy)
			trustProxyTestServers(t) // Empty trust roots reject either TLS peer.
			client, err := NewClient(&Options{
				Endpoint: "ws" + strings.TrimPrefix(origin.URL, "http"), APIKey: "key", Model: "model",
				ProxyURL: authenticatedProxyURL(t, proxy.URL), DisableTransparencyReport: true,
			})
			require.NoError(t, err)
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			transport := client.transport.(*webSocketTransport)
			conn, err := dialWebSocket(ctx, client.endpoint, client.apiKey, nil, transport.proxyTransport)
			var certError x509.UnknownAuthorityError
			require.ErrorAs(t, err, &certError)
			assert.Nil(t, conn)
			assert.Zero(t, hits.Load())
		})
	}
}
