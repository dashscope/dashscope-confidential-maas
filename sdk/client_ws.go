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
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dashscope/dashscope-confidential-maas/pkg/protocol"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

const (
	websocketGatewayPingInterval = 30 * time.Second
	websocketGatewayPingTimeout  = 5 * time.Second
	// Some DashScope WebSocket gateways report idle timeout as a task failure
	// payload instead of a WebSocket close frame. ReuseSession treats it as a
	// reconnectable connection loss for compatibility with those gateways.
	websocketGatewayResponseTimeout = "inference failed: [] Response timeout."
	finishTaskAckTimeout            = time.Second
	fragmentFrameSizeLimit          = 256 * 1024
	fragmentEnvelopeReserve         = 32 * 1024
	fragmentRawChunkSize            = fragmentFrameSizeLimit - fragmentEnvelopeReserve
	maxFragmentCount                = 64
)

type webSocketTransport struct {
	client         *Client
	proxyTransport *http.Transport

	chatMu  sync.Mutex
	mu      sync.Mutex
	current *webSocketSession
}

type webSocketSession struct {
	sessionKey  []byte
	attestation *AttestationResult
	taskID      string

	conn      *websocket.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func newWebSocketTransport(client *Client, proxyTransport *http.Transport) *webSocketTransport {
	return &webSocketTransport{client: client, proxyTransport: proxyTransport}
}

func (t *webSocketTransport) Chat(ctx context.Context, req *ChatCompletionRequest) (*ChatCompletion, error) {
	t.chatMu.Lock()
	var unlockOnce sync.Once
	releaseChatLock := func() {
		unlockOnce.Do(t.chatMu.Unlock)
	}
	if !req.Stream {
		defer releaseChatLock()
	}

	session, err := t.prepareSession(ctx, req.RequestID)
	if err != nil {
		if req.Stream {
			releaseChatLock()
		}
		return &ChatCompletion{TaskID: req.RequestID}, err
	}
	failureCompletion := &ChatCompletion{TaskID: session.taskID, Attestation: session.attestation}

	completion, err := t.doInference(ctx, session, req, func() {
		t.finishStreamChat(session, releaseChatLock)
	})
	if err != nil && t.client.reuseSession && isConnectionError(err) {
		debugf("connection lost, reconnecting task_id=%s error=%v", session.taskID, err)
		session, err = t.reconnect(ctx, req.RequestID)
		if err != nil {
			if req.Stream {
				releaseChatLock()
			}
			return failureCompletion, err
		}
		failureCompletion = &ChatCompletion{TaskID: session.taskID, Attestation: session.attestation}
		completion, err = t.doInference(ctx, session, req, func() {
			t.finishStreamChat(session, releaseChatLock)
		})
	}
	if req.Stream && (completion == nil || err != nil) {
		releaseChatLock()
	}
	if err != nil {
		return failureCompletion, err
	}
	if completion != nil && completion.Attestation == nil {
		completion.Attestation = session.attestation
	}

	if !t.client.reuseSession && !req.Stream {
		t.mu.Lock()
		t.closeSession()
		t.mu.Unlock()
	}
	return completion, nil
}

func (t *webSocketTransport) Close() error {
	t.chatMu.Lock()
	defer t.chatMu.Unlock()

	t.mu.Lock()
	defer t.mu.Unlock()

	var err error
	if t.client.reuseSession && t.current != nil {
		err = finishTaskAllowLegacyUnsupported(t.current)
	}
	if closeErr := t.closeSession(); closeErr != nil && err == nil {
		err = closeErr
	}
	return err
}

func (t *webSocketTransport) prepareSession(ctx context.Context, taskID string) (*webSocketSession, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.current != nil {
		if !t.client.reuseSession {
			t.closeSession()
		} else if taskID != "" && t.current.taskID != taskID {
			_ = finishTaskAllowLegacyUnsupported(t.current)
			t.closeSession()
		}
	}
	if t.current == nil {
		if err := t.establishSession(ctx, taskID); err != nil {
			return nil, err
		}
	}
	return t.current, nil
}

func (t *webSocketTransport) reconnect(ctx context.Context, taskID string) (*webSocketSession, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.closeSession()
	if err := t.establishSession(ctx, taskID); err != nil {
		return nil, fmt.Errorf("reconnect failed: %w", err)
	}
	return t.current, nil
}

func (t *webSocketTransport) establishSession(ctx context.Context, taskID string) error {
	if taskID == "" {
		taskID = uuid.New().String()
	}

	conn, err := dialWebSocket(ctx, t.client.endpoint, t.client.apiKey, t.client.gatewayExtraHeaders, t.proxyTransport)
	if err != nil {
		return err
	}

	sessionKey, result, err := t.performKeyNegotiation(conn, taskID)
	if err != nil {
		conn.Close()
		return err
	}

	t.current = newWebSocketSession(conn, sessionKey, result, taskID)
	return nil
}

func (t *webSocketTransport) performKeyNegotiation(conn *websocket.Conn, taskID string) ([]byte, *AttestationResult, error) {
	keyNegReq, clientPrivKey, clientPubKey, err := t.client.buildKeyNegotiationRequest()
	if err != nil {
		return nil, nil, err
	}
	keyNegReq.Header = DashScopeHeader{
		TaskID:     taskID,
		Streaming:  "duplex",
		Action:     "run-task",
		Attributes: sdkHeaderAttributes(),
	}

	if err := conn.WriteJSON(keyNegReq); err != nil {
		return nil, nil, fmt.Errorf("failed to send key negotiation request: %w", err)
	}

	var taskStartedResp DashScopeMessage
	if err := conn.ReadJSON(&taskStartedResp); err != nil {
		return nil, nil, fmt.Errorf("failed to read task-started response: %w", err)
	}
	if taskStartedResp.Header.Event == "task-failed" || taskStartedResp.Header.ErrorName != "" {
		return nil, nil, fmt.Errorf("task failed: [%s] %s", taskStartedResp.Header.ErrorName, taskStartedResp.Header.ErrorMessage)
	}
	if taskStartedResp.Header.Event != "task-started" {
		return nil, nil, fmt.Errorf("unexpected first response event: %s (expected: task-started)", taskStartedResp.Header.Event)
	}

	var keyNegResp DashScopeMessage
	if err := conn.ReadJSON(&keyNegResp); err != nil {
		return nil, nil, fmt.Errorf("failed to read key negotiation result: %w", err)
	}
	if keyNegResp.Header.Event == "task-failed" || keyNegResp.Header.ErrorName != "" {
		return nil, nil, fmt.Errorf("key negotiation failed: [%s] %s", keyNegResp.Header.ErrorName, keyNegResp.Header.ErrorMessage)
	}

	sessionKey, result, _, err := t.client.finishKeyNegotiation(clientPrivKey, clientPubKey, keyNegResp.Payload.Output)
	return sessionKey, result, err
}

func (t *webSocketTransport) closeSession() error {
	if t.current == nil {
		return nil
	}
	err := t.current.Close()
	t.current = nil
	return err
}

func (t *webSocketTransport) finishStreamChat(session *webSocketSession, finish func()) {
	if finish != nil {
		defer finish()
	}

	if t.client.reuseSession {
		select {
		case <-session.done:
			t.mu.Lock()
			if t.current == session {
				t.current = nil
			}
			t.mu.Unlock()
		default:
		}
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.current == session {
		_ = t.closeSession()
		return
	}
	_ = session.Close()
}

func newWebSocketSession(conn *websocket.Conn, sessionKey []byte, attestation *AttestationResult, taskID string) *webSocketSession {
	session := &webSocketSession{
		sessionKey:  sessionKey,
		attestation: attestation,
		taskID:      taskID,
		conn:        conn,
		done:        make(chan struct{}),
	}
	session.startGatewayKeepAlive()
	return session
}

func (s *webSocketSession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		clear(s.sessionKey)
		s.sessionKey = nil
		err = s.conn.Close()
	})
	return err
}

func (s *webSocketSession) startGatewayKeepAlive() {
	go func() {
		ticker := time.NewTicker(websocketGatewayPingInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				deadline := time.Now().Add(websocketGatewayPingTimeout)
				if err := s.conn.WriteControl(websocket.PingMessage, []byte("keepalive"), deadline); err != nil {
					log.Printf("[WARN] websocket gateway ping failed task_id=%s error=%v", s.taskID, err)
					return
				}
			case <-s.done:
				return
			}
		}
	}()
}

func (t *webSocketTransport) doInference(ctx context.Context, session *webSocketSession, req *ChatCompletionRequest, finishStreamChat func()) (*ChatCompletion, error) {
	if req.Stream {
		return t.performInferenceStream(ctx, session, req, finishStreamChat)
	}
	return t.performInference(ctx, session, req)
}

func (t *webSocketTransport) performInference(ctx context.Context, session *webSocketSession, req *ChatCompletionRequest) (*ChatCompletion, error) {
	inferReq, err := buildInferenceRequest(ctx, cmaasMultimodalEncLegacy, session.sessionKey, "", t.client.model, t.client.route, req)
	if err != nil {
		return nil, err
	}
	inferReq.Header = DashScopeHeader{
		TaskID:     session.taskID,
		Streaming:  "duplex",
		Action:     "continue-task",
		Attributes: sdkHeaderAttributes(),
	}
	if err := sendWebSocketInferenceRequest(session, inferReq); err != nil {
		return nil, err
	}

	var resp DashScopeMessage
	if err := session.conn.ReadJSON(&resp); err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	if isErrorResponse(&resp) {
		return nil, webSocketResponseError(&resp, session.sessionKey)
	}

	output, usage, err := parseInferenceResponse(&resp)
	if err != nil {
		return nil, err
	}
	completion, err := completionFromInferenceResponse(output, usage, session.sessionKey, session.attestation)
	if err != nil {
		return nil, err
	}
	completion.applyPTUMetadata(resp.Payload.ServiceTier, resp.Header.Attributes[dashScopeInnerPTUOverflowHeader] == "true")
	completion.TaskID = session.taskID
	if !t.client.reuseSession {
		if err := finishTaskAllowLegacyUnsupported(session); err != nil {
			return nil, err
		}
	}
	return completion, nil
}

func (t *webSocketTransport) performInferenceStream(ctx context.Context, session *webSocketSession, req *ChatCompletionRequest, finishStreamChat func()) (*ChatCompletion, error) {
	streamCtx, cleanupStream := t.client.streamContext(ctx)
	streamStarted := false
	defer func() {
		if !streamStarted {
			cleanupStream()
		}
	}()

	inferReqSource := req
	if req.StreamOptions == nil {
		reqCopy := *req
		reqCopy.StreamOptions = &StreamOptions{IncludeUsage: true}
		inferReqSource = &reqCopy
	}

	inferReq, err := buildInferenceRequest(streamCtx, cmaasMultimodalEncLegacy, session.sessionKey, "", t.client.model, t.client.route, inferReqSource)
	if err != nil {
		return nil, err
	}
	inferReq.Header = DashScopeHeader{
		TaskID:     session.taskID,
		Streaming:  "duplex",
		Action:     "continue-task",
		Attributes: sdkHeaderAttributes(),
	}
	if err := sendWebSocketInferenceRequest(session, inferReq); err != nil {
		return nil, err
	}

	chunks := make(chan ChatCompletionChunk, 10)
	streamDone := make(chan struct{})
	completion := &ChatCompletion{
		Chunks:         chunks,
		TaskID:         session.taskID,
		Attestation:    session.attestation,
		streamDone:     streamDone,
		reportMessages: cloneMessages(inferReqSource.Messages),
	}
	stopSessionClose := context.AfterFunc(streamCtx, func() {
		_ = session.Close()
	})
	go func() {
		defer func() {
			stopSessionClose()
			cleanupStream()
		}()
		defer close(streamDone)
		if finishStreamChat != nil {
			defer finishStreamChat()
		}
		defer func() {
			if streamCtx.Err() != nil {
				_ = session.Close()
			}
		}()
		defer close(chunks)

		for {
			var resp DashScopeMessage
			if err := session.conn.ReadJSON(&resp); err != nil {
				if streamCtx.Err() != nil {
					completion.Error = streamCtx.Err()
					return
				}
				if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
					return
				}
				completion.Error = fmt.Errorf("failed to read streaming response: %w", err)
				return
			}
			if isErrorResponse(&resp) {
				completion.applyPTUMetadata("", resp.Header.Attributes[dashScopeInnerPTUOverflowHeader] == "true")
				completion.Error = webSocketResponseError(&resp, session.sessionKey)
				return
			}

			done, _, err := handleStreamMessage(streamCtx, &resp, session.sessionKey, completion, chunks)
			if err != nil {
				completion.Error = err
				return
			}
			if done {
				if !t.client.reuseSession {
					if err := finishTaskAllowLegacyUnsupported(session); err != nil {
						completion.Error = err
						return
					}
				}
				return
			}
		}
	}()

	streamStarted = true
	return completion, nil
}

func sendWebSocketInferenceRequest(session *webSocketSession, inferReq *DashScopeMessage) error {
	reqJSON, err := json.Marshal(inferReq)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}
	if len(reqJSON) <= fragmentFrameSizeLimit {
		if err := session.conn.WriteMessage(websocket.TextMessage, reqJSON); err != nil {
			return fmt.Errorf("failed to send inference request: %w", err)
		}
		return nil
	}
	return sendFragmented(session, inferReq, reqJSON)
}

func sendFinishTask(session *webSocketSession) error {
	finishReq := map[string]interface{}{
		"header": map[string]interface{}{
			"task_id":    session.taskID,
			"action":     "finish-task",
			"streaming":  "duplex",
			"attributes": sdkHeaderAttributes(),
		},
		"payload": map[string]interface{}{
			"input": map[string]interface{}{
				"action": "stop",
			},
		},
	}

	reqJSON, err := json.Marshal(finishReq)
	if err != nil {
		return fmt.Errorf("failed to marshal finish-task request: %w", err)
	}
	if err := session.conn.WriteMessage(websocket.TextMessage, reqJSON); err != nil {
		return fmt.Errorf("failed to send finish-task request: %w", err)
	}
	return nil
}

func readFinishTaskAck(session *webSocketSession) error {
	_ = session.conn.SetReadDeadline(time.Now().Add(finishTaskAckTimeout))
	defer session.conn.SetReadDeadline(time.Time{})

	var resp DashScopeMessage
	if err := session.conn.ReadJSON(&resp); err != nil {
		return fmt.Errorf("failed to read finish-task ack: %w", err)
	}
	if isErrorResponse(&resp) {
		return webSocketResponseError(&resp, session.sessionKey)
	}
	if resp.Header.Event != "" && resp.Header.Event != "task-finished" {
		return fmt.Errorf("unexpected finish-task ack event: %s", resp.Header.Event)
	}
	return nil
}

// webSocketResponseError derives a numeric status only when the WebSocket
// gateway error frame omits status_code. HTTP paths use their response status.
func webSocketResponseError(resp *DashScopeMessage, sessionKey []byte) error {
	err := responseError(resp, sessionKey)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == 0 {
		apiErr.StatusCode = statusCodeForErrorCode(apiErr.Code)
	}
	return err
}

func finishTaskAllowLegacyUnsupported(session *webSocketSession) error {
	err := sendFinishTask(session)
	if err == nil {
		err = readFinishTaskAck(session)
	}
	if isLegacyUnsupportedFinishTaskError(err) {
		return nil
	}
	return err
}

func isLegacyUnsupportedFinishTaskError(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 400 {
		return false
	}
	message := strings.ToLower(apiErr.Message)
	return strings.Contains(message, "required parameter(s) missing or invalid")
}

func isConnectionError(err error) bool {
	if err == nil {
		return false
	}
	if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
		return true
	}
	return err.Error() == websocketGatewayResponseTimeout
}

func dialWebSocket(ctx context.Context, endpoint, apiKey string, extraHeaders http.Header, proxyTransport *http.Transport) (*websocket.Conn, error) {
	headers := http.Header{}
	headers.Add("Authorization", "Bearer "+apiKey)
	applyExtraHeaders(headers, extraHeaders)

	dialer := websocket.Dialer{
		ReadBufferSize:  128 * 1024,
		WriteBufferSize: 128 * 1024,
	}

	var conn *websocket.Conn
	var err error
	if proxyTransport == nil {
		conn, _, err = dialer.DialContext(ctx, endpoint, headers)
	} else {
		conn, err = dialWebSocketViaProxy(ctx, endpoint, headers, dialer, proxyTransport)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to dial WebSocket: %w", err)
	}
	return conn, nil
}

// dialWebSocketViaProxy adapts Gorilla's HTTP CONNECT support for HTTP(S) proxies.
func dialWebSocketViaProxy(ctx context.Context, endpoint string, headers http.Header, dialer websocket.Dialer, transport *http.Transport) (*websocket.Conn, error) {
	configuredProxy, err := transport.Proxy(&http.Request{URL: &url.URL{Scheme: "https"}})
	if err != nil {
		return nil, err
	}
	tlsConfig := transport.TLSClientConfig.Clone()
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	}
	// Both CONNECT and WebSocket upgrade require HTTP/1.1, including over TLS.
	tlsConfig.NextProtos = []string{"http/1.1"}
	dialer.TLSClientConfig = tlsConfig
	proxyURL := *configuredProxy
	if user := proxyURL.User; user != nil {
		// Gorilla requires an explicit password, even when it is empty.
		password, _ := user.Password()
		proxyURL.User = url.UserPassword(user.Username(), password)
	}
	proxyDial := (&net.Dialer{}).DialContext
	if proxyURL.Scheme == "https" {
		proxyDial = (&tls.Dialer{Config: tlsConfig}).DialContext
		proxyURL.Scheme = "http"
		if proxyURL.Port() == "" {
			proxyURL.Host = net.JoinHostPort(proxyURL.Hostname(), "443")
		}
	}
	dialer.Proxy = http.ProxyURL(&proxyURL)
	var stopCancel func() bool
	dialer.NetDialContext = func(dialCtx context.Context, network, address string) (net.Conn, error) {
		conn, err := proxyDial(dialCtx, network, address)
		if err == nil {
			// Gorilla's CONNECT response read does not observe context cancellation.
			stopCancel = context.AfterFunc(ctx, func() { _ = conn.Close() })
		}
		return conn, err
	}
	conn, _, err := dialer.DialContext(ctx, endpoint, headers)
	if stopCancel != nil {
		stopCancel()
	}
	if ctx.Err() != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, ctx.Err()
	}
	return conn, err
}

func sendFragmented(session *webSocketSession, inferReq *DashScopeMessage, data []byte) error {
	chunks := splitBytes(data, fragmentRawChunkSize)
	if len(chunks) > maxFragmentCount {
		return fmt.Errorf("message too large: %d bytes requires %d fragments (max %d)",
			len(data), len(chunks), maxFragmentCount)
	}

	fragmentID := uuid.New().String()
	for i, chunk := range chunks {
		envelope := &DashScopeMessage{
			Header: DashScopeHeader{
				TaskID:     inferReq.Header.TaskID,
				Streaming:  "duplex",
				Action:     "continue-task",
				Attributes: inferReq.Header.Attributes,
			},
			Payload: DashScopePayload{
				TaskGroup: inferReq.Payload.TaskGroup,
				Task:      inferReq.Payload.Task,
				Function:  inferReq.Payload.Function,
				Model:     inferReq.Payload.Model,
				Input: map[string]interface{}{
					"action":           "fragment",
					"protocol_version": protocol.CurrentProtocolVersion,
					"fragment_id":      fragmentID,
					"fragment_index":   i,
					"fragment_total":   len(chunks),
					"data":             string(chunk),
				},
			},
		}
		envJSON, err := json.Marshal(envelope)
		if err != nil {
			return fmt.Errorf("failed to marshal fragment %d/%d: %w", i+1, len(chunks), err)
		}
		if len(envJSON) > fragmentFrameSizeLimit {
			return fmt.Errorf("fragment %d/%d encoded message too large: %d bytes exceeds %d",
				i+1, len(chunks), len(envJSON), fragmentFrameSizeLimit)
		}
		if err := session.conn.WriteMessage(websocket.TextMessage, envJSON); err != nil {
			return fmt.Errorf("failed to send fragment %d/%d: %w", i+1, len(chunks), err)
		}
	}
	return nil
}

func splitBytes(data []byte, maxSize int) [][]byte {
	if maxSize <= 0 {
		return [][]byte{data}
	}
	if len(data) <= maxSize {
		return [][]byte{data}
	}
	var chunks [][]byte
	for len(data) > maxSize {
		end := maxSize
		for end > 0 && !utf8.RuneStart(data[end]) {
			end--
		}
		if end == 0 {
			_, size := utf8.DecodeRune(data)
			end = size
		}
		chunks = append(chunks, data[:end])
		data = data[end:]
	}
	if len(data) > 0 {
		chunks = append(chunks, data)
	}
	return chunks
}
