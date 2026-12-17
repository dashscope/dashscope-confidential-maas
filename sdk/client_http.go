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
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	dashScopeSessionIDHeader         = "X-DashScope-SessionId"
	dashScopeSDKUserAgentHeader      = "X-DashScope-CMaaS-User-Agent"
	dashScopeInnerPTUOverflowHeader  = "x-dashscope-inner-ptu-overflow"
	dashScopePTUOverflowHeader       = "x-dashscope-ptu-overflow"
	httpSessionRecoveryRetries       = 2
	httpKeyNegotiationRequestTimeout = 30 * time.Second
	sessionKeyUnavailableCode        = "SessionKeyUnavailable"
	unprocessableEntityCode          = "UnprocessableEntity"
)

func shortSessionID(sessionID string) string {
	if sessionID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:])[:12]
}

type httpTransport struct {
	client *Client
	http   *http.Client

	mu                 sync.Mutex
	current            *httpSession
	negotiation        *httpSessionNegotiation
	activeStreams      sync.WaitGroup
	negotiationTimeout time.Duration
}

type httpSession struct {
	sessionKey   []byte
	sessionKeyID string
	attestation  *AttestationResult
	sessionID    string
}

// httpSessionNegotiation lets concurrent requests wait for one key negotiation result.
type httpSessionNegotiation struct {
	done chan struct{}
	err  error
}

// dashScopeGatewayHTTPRequest is the DashScope HTTP gateway envelope. It is
// intentionally different from DashScopeMessage: HTTP sends model/input/
// parameters at the top level, while WebSocket sends header/payload directly.
type dashScopeGatewayHTTPRequest struct {
	Task       string                 `json:"task,omitempty"`
	Model      string                 `json:"model,omitempty"`
	Input      map[string]interface{} `json:"input,omitempty"`
	Parameters map[string]interface{} `json:"parameters,omitempty"`
}

// dashScopeGatewayHTTPResponse is the successful HTTP gateway response body.
type dashScopeGatewayHTTPResponse struct {
	RequestID   string          `json:"request_id,omitempty"`
	Output      json.RawMessage `json:"output,omitempty"`
	Usage       json.RawMessage `json:"usage,omitempty"`
	ServiceTier string          `json:"x_service_tier,omitempty"`
	PTUOverflow bool            `json:"-"` // From the HTTP response headers.
}

// dashScopeGatewayHTTPErrorResponse is the HTTP gateway error response body.
type dashScopeGatewayHTTPErrorResponse struct {
	Code            string `json:"code,omitempty"`
	Message         string `json:"message,omitempty"`
	RequestID       string `json:"request_id,omitempty"`
	LegacyRequestID string `json:"requestId,omitempty"`
}

func newHTTPTransport(client *Client, httpClient *http.Client) *httpTransport {
	return &httpTransport{
		client:             client,
		http:               httpClient,
		negotiationTimeout: httpKeyNegotiationRequestTimeout,
	}
}

func (t *httpTransport) Chat(ctx context.Context, req *ChatCompletionRequest) (*ChatCompletion, error) {
	session, err := t.sessionForRequest(ctx, nil, false, nil)
	if err != nil {
		debugf("http session acquisition failed stream=%t request_id=%q error=%v", req.Stream, RequestIDFromError(err), err)
		return httpCompletionForError(nil, err), err
	}

	if req.Stream {
		completion, err := t.performInferenceStream(ctx, session, req)
		if err != nil {
			return httpCompletionForError(session, err), err
		}
		return completion, nil
	}
	defer func() {
		session.Close()
	}()

	debugf("http inference request started session_id_hash=%q session_key_id_hash=%q attempt=0", shortSessionID(session.sessionID), shortSessionID(session.sessionKeyID))
	completion, overflowedRequestBytes, err := t.performInference(ctx, session, req)
	var alreadyPadded bool
	for attempt := 0; attempt < httpSessionRecoveryRetries && isRecoverableHTTPSessionError(err); attempt++ {
		debugf("http inference retry scheduled session_id_hash=%q session_key_id_hash=%q request_id=%q attempt=%d reason=%q", shortSessionID(session.sessionID), shortSessionID(session.sessionKeyID), RequestIDFromError(err), attempt+1, sessionKeyUnavailableCode)
		recovered, recoverErr := t.recoverSession(ctx, session, attempt > 0, err, overflowedRequestBytes, &alreadyPadded)
		if recoverErr != nil {
			return httpCompletionForError(session, recoverErr), recoverErr
		}
		session.Close()
		session = recovered
		debugf("http inference request started session_id_hash=%q session_key_id_hash=%q attempt=%d", shortSessionID(session.sessionID), shortSessionID(session.sessionKeyID), attempt+1)
		completion, overflowedRequestBytes, err = t.performInference(ctx, session, req)
	}
	if err != nil {
		debugf("http inference failed session_id_hash=%q session_key_id_hash=%q request_id=%q error=%v", shortSessionID(session.sessionID), shortSessionID(session.sessionKeyID), RequestIDFromError(err), err)
		return httpCompletionForError(session, err), err
	}
	debugf("http inference completed session_id_hash=%q session_key_id_hash=%q request_id=%q", shortSessionID(session.sessionID), shortSessionID(session.sessionKeyID), completion.RequestID)
	if completion != nil && completion.Attestation == nil {
		completion.Attestation = session.attestation
	}
	return completion, nil
}

func httpCompletionForError(session *httpSession, err error) *ChatCompletion {
	completion := &ChatCompletion{}
	if session != nil {
		completion.Attestation = session.attestation
	}
	completion.RequestID = RequestIDFromError(err)
	return completion
}

func (t *httpTransport) Close() error {
	t.activeStreams.Wait()
	if t.http != nil && t.http.Transport != nil {
		t.http.CloseIdleConnections()
	}

	t.mu.Lock()
	session := t.current
	t.current = nil
	t.mu.Unlock()
	session.Close()
	return nil
}

func (t *httpTransport) establishSession(ctx context.Context, preferredSessionID string, padToBytes *int) (*httpSession, error) {
	var lastErr error
	for attempt := 0; attempt <= httpSessionRecoveryRetries; attempt++ {
		sessionID := preferredSessionID
		if sessionID == "" || attempt > 0 {
			sessionID = uuid.NewString()
		}
		debugf("http key negotiation started session_id_hash=%q attempt=%d", shortSessionID(sessionID), attempt)
		sessionKey, result, sessionKeyID, err := t.performKeyNegotiation(ctx, sessionID, padToBytes)
		if err == nil {
			return &httpSession{
				sessionKey:   sessionKey,
				sessionKeyID: sessionKeyID,
				attestation:  result,
				sessionID:    sessionID,
			}, nil
		}
		lastErr = err
		debugf("http key negotiation failed session_id_hash=%q request_id=%q attempt=%d recoverable=%t error=%v", shortSessionID(sessionID), RequestIDFromError(err), attempt, isRecoverableHTTPSessionError(err), err)
		if !isRecoverableHTTPSessionError(err) {
			break
		}
	}
	return nil, lastErr
}

func (t *httpTransport) performKeyNegotiation(ctx context.Context, sessionID string, padToBytes *int) ([]byte, *AttestationResult, string, error) {
	keyNegReq, clientPrivKey, clientPubKey, err := buildKeyNegotiationRequest(t.client.route, t.client.model, padToBytes)
	if err != nil {
		return nil, nil, "", err
	}
	requestCtx, cancel := context.WithTimeout(ctx, t.negotiationTimeout)
	defer cancel()
	resp, _, err := postDashScopeHTTP(requestCtx, t.http, t.client.endpoint, t.client.apiKey, sessionID, t.client.gatewayExtraHeaders, dashScopeGatewayRequestFromMessage(keyNegReq))
	if err != nil {
		return nil, nil, "", err
	}
	sessionKey, result, output, err := t.client.finishKeyNegotiation(clientPrivKey, clientPubKey, resp.Output)
	if err != nil {
		return nil, nil, "", withRequestID(err, resp.RequestID)
	}
	if output.SessionKeyID == "" {
		clear(sessionKey)
		return nil, nil, "", withRequestID(fmt.Errorf("missing session_key_id in key negotiation response"), resp.RequestID)
	}
	debugf("http key negotiation completed session_id_hash=%q session_key_id_hash=%q request_id=%q", shortSessionID(sessionID), shortSessionID(output.SessionKeyID), resp.RequestID)
	return sessionKey, result, output.SessionKeyID, nil
}

func (t *httpTransport) recoverSession(ctx context.Context, failed *httpSession, rotateSessionID bool, cause error, overflowedRequestBytes int, alreadyPadded *bool) (*httpSession, error) {
	var padToBytes *int
	if overflowedRequestBytes > 0 && !*alreadyPadded {
		apiErr := apiErrorFrom(cause)
		if apiErr != nil && apiErr.StatusCode == http.StatusUnprocessableEntity && apiErr.Code == sessionKeyUnavailableCode {
			padToBytes = &overflowedRequestBytes
		}
	}
	debugf("http session recovery started failed_session_id_hash=%q failed_session_key_id_hash=%q rotate_session_id=%t", shortSessionID(failed.sessionID), shortSessionID(failed.sessionKeyID), rotateSessionID)
	session, err := t.sessionForRequest(ctx, failed, rotateSessionID, padToBytes)
	if padToBytes != nil && *padToBytes == 0 {
		*alreadyPadded = true
	}
	if err != nil {
		debugf("http session recovery failed failed_session_id_hash=%q failed_session_key_id_hash=%q rotate_session_id=%t request_id=%q error=%v", shortSessionID(failed.sessionID), shortSessionID(failed.sessionKeyID), rotateSessionID, RequestIDFromError(err), err)
		return nil, fmt.Errorf("HTTP session recovery failed: %w", err)
	}
	debugf("http session recovery completed failed_session_id_hash=%q failed_session_key_id_hash=%q session_id_hash=%q session_key_id_hash=%q rotate_session_id=%t", shortSessionID(failed.sessionID), shortSessionID(failed.sessionKeyID), shortSessionID(session.sessionID), shortSessionID(session.sessionKeyID), rotateSessionID)
	return session, nil
}

func (t *httpTransport) sessionForRequest(ctx context.Context, failed *httpSession, rotateSessionID bool, padToBytes *int) (*httpSession, error) {
	for {
		t.mu.Lock()
		if t.negotiation != nil {
			negotiation := t.negotiation
			t.mu.Unlock()
			select {
			case <-ctx.Done():
				debugf("http session negotiation wait canceled error=%v", ctx.Err())
				return nil, ctx.Err()
			case <-negotiation.done:
				if negotiation.err != nil {
					debugf("http session negotiation wait failed request_id=%q error=%v", RequestIDFromError(negotiation.err), negotiation.err)
					leaderCanceled := errors.Is(negotiation.err, context.Canceled) || errors.Is(negotiation.err, context.DeadlineExceeded)
					if ctx.Err() == nil && leaderCanceled {
						continue
					}
					return nil, negotiation.err
				}
				continue
			}
		}
		if t.current != nil {
			if failed == nil || t.current.sessionID != failed.sessionID || t.current.sessionKeyID != failed.sessionKeyID {
				session := t.current.clone()
				t.mu.Unlock()
				return session, nil
			}
		}

		negotiation := &httpSessionNegotiation{done: make(chan struct{})}
		t.negotiation = negotiation
		preferredSessionID := ""
		if failed != nil && !rotateSessionID {
			preferredSessionID = failed.sessionID
		}
		t.mu.Unlock()

		newSession, err := t.establishSession(ctx, preferredSessionID, padToBytes)

		t.mu.Lock()
		oldSession := t.current
		if err == nil {
			t.current = newSession
		}
		negotiation.err = err
		t.negotiation = nil
		close(negotiation.done)
		var result *httpSession
		if err == nil {
			result = newSession.clone()
		}
		t.mu.Unlock()

		if err == nil && oldSession != nil {
			oldSession.Close()
		}
		return result, err
	}
}

func (s *httpSession) Close() {
	if s == nil {
		return
	}
	clear(s.sessionKey)
	s.sessionKey = nil
}

func (s *httpSession) clone() *httpSession {
	if s == nil {
		return nil
	}
	return &httpSession{
		sessionKey:   append([]byte(nil), s.sessionKey...),
		sessionKeyID: s.sessionKeyID,
		attestation:  s.attestation,
		sessionID:    s.sessionID,
	}
}

// snapshotHTTPStreamRequest retains the plaintext needed by asynchronous
// retries without duplicating immutable long-prompt strings.
func snapshotHTTPStreamRequest(req *ChatCompletionRequest) (*ChatCompletionRequest, error) {
	snapshot := *req
	snapshot.Temperature = clonePointer(req.Temperature)
	snapshot.TopP = clonePointer(req.TopP)
	snapshot.TopK = clonePointer(req.TopK)
	snapshot.MaxTokens = clonePointer(req.MaxTokens)
	snapshot.FrequencyPenalty = clonePointer(req.FrequencyPenalty)
	snapshot.PresencePenalty = clonePointer(req.PresencePenalty)
	snapshot.RepetitionPenalty = clonePointer(req.RepetitionPenalty)
	snapshot.ThinkingTokenBudget = clonePointer(req.ThinkingTokenBudget)
	snapshot.Logprobs = clonePointer(req.Logprobs)
	snapshot.TopLogprobs = clonePointer(req.TopLogprobs)
	snapshot.N = clonePointer(req.N)
	snapshot.Seed = clonePointer(req.Seed)
	snapshot.ParallelToolCalls = clonePointer(req.ParallelToolCalls)
	snapshot.Stop = append([]string(nil), req.Stop...)
	snapshot.StopTokenIDs = append([]int(nil), req.StopTokenIDs...)
	snapshot.ResponseFormat = append(json.RawMessage(nil), req.ResponseFormat...)
	snapshot.ToolChoice = append(json.RawMessage(nil), req.ToolChoice...)
	if req.StreamOptions != nil {
		options := *req.StreamOptions
		snapshot.StreamOptions = &options
	}

	snapshot.Messages = cloneMessages(req.Messages)

	snapshot.Tools = append([]Tool(nil), req.Tools...)
	for i := range snapshot.Tools {
		parameters, err := cloneJSONMap(req.Tools[i].Function.Parameters)
		if err != nil {
			return nil, fmt.Errorf("failed to snapshot tool %d parameters: %w", i, err)
		}
		snapshot.Tools[i].Function.Parameters = parameters
	}
	kwargs, err := cloneJSONMap(req.ChatTemplateKwargs)
	if err != nil {
		return nil, fmt.Errorf("failed to snapshot chat_template_kwargs: %w", err)
	}
	snapshot.ChatTemplateKwargs = kwargs
	return &snapshot, nil
}

func clonePointer[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func cloneJSONMap(value map[string]interface{}) (map[string]interface{}, error) {
	if value == nil {
		return nil, nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var clone map[string]interface{}
	if err := json.Unmarshal(data, &clone); err != nil {
		return nil, err
	}
	return clone, nil
}

func (t *httpTransport) performInference(ctx context.Context, session *httpSession, req *ChatCompletionRequest) (*ChatCompletion, int, error) {
	inferReq, err := buildInferenceRequest(ctx, t.client.multimodalEncryption, session.sessionKey, session.sessionKeyID, t.client.model, t.client.route, req)
	if err != nil {
		return nil, 0, err
	}
	httpResp, overflowedRequestBytes, err := postDashScopeHTTP(ctx, t.http, t.client.endpoint, t.client.apiKey, session.sessionID, t.client.gatewayExtraHeaders, dashScopeGatewayRequestFromMessage(inferReq))
	completion, err := decodeHTTPInference(httpResp, err, session.sessionKey, session.attestation)
	return completion, overflowedRequestBytes, err
}

// decodeHTTPInference retains the inference response metadata even when its body cannot be used.
func decodeHTTPInference(httpResp *dashScopeGatewayHTTPResponse, err error, key []byte, attestation *AttestationResult) (*ChatCompletion, error) {
	if httpResp == nil {
		return nil, err
	}
	errorMetadata := func(requestID string) *ChatCompletion {
		return &ChatCompletion{RequestID: requestID, Attestation: attestation, PTUOverflow: httpResp.PTUOverflow}
	}
	if err != nil {
		err = decryptHTTPGatewayError(err, key)
		return errorMetadata(RequestIDFromError(err)), err
	}
	resp := dashScopeMessageFromGatewayHTTP(httpResp)
	if isErrorResponse(resp) {
		return errorMetadata(httpResp.RequestID), withRequestID(responseError(resp, key), httpResp.RequestID)
	}
	output, usage, err := parseInferenceResponse(resp)
	if err != nil {
		return errorMetadata(httpResp.RequestID), withRequestID(err, httpResp.RequestID)
	}
	completion, err := completionFromInferenceResponse(output, usage, key, attestation)
	if err != nil {
		return errorMetadata(httpResp.RequestID), withRequestID(err, httpResp.RequestID)
	}
	completion.applyPTUMetadata(resp.Payload.ServiceTier, httpResp.PTUOverflow)
	completion.RequestID = httpResp.RequestID
	return completion, nil
}

func (t *httpTransport) performInferenceStream(ctx context.Context, session *httpSession, req *ChatCompletionRequest) (*ChatCompletion, error) {
	streamCtx, cleanupStream := t.client.streamContext(ctx)
	streamStarted := false
	defer func() {
		if !streamStarted {
			cleanupStream()
		}
	}()

	inferReqSource, err := snapshotHTTPStreamRequest(req)
	if err != nil {
		return nil, fmt.Errorf("failed to snapshot HTTP stream request: %w", err)
	}
	if inferReqSource.StreamOptions == nil {
		inferReqSource.StreamOptions = &StreamOptions{IncludeUsage: true}
	}

	currentSession := session
	defer func() { currentSession.Close() }()
	var overflowedRequestBytes int
	var alreadyPadded bool
	var httpResp *http.Response
	attemptsUsed := 0
	for ; attemptsUsed <= httpSessionRecoveryRetries; attemptsUsed++ {
		var inferReq *DashScopeMessage
		inferReq, err = buildInferenceRequest(streamCtx, t.client.multimodalEncryption, currentSession.sessionKey, currentSession.sessionKeyID, t.client.model, t.client.route, inferReqSource)
		if err != nil {
			return nil, err
		}
		debugf("http inference stream request started session_id_hash=%q session_key_id_hash=%q attempt=%d", shortSessionID(currentSession.sessionID), shortSessionID(currentSession.sessionKeyID), attemptsUsed)
		httpResp, overflowedRequestBytes, err = postDashScopeHTTPStream(streamCtx, t.http, t.client.endpoint, t.client.apiKey, currentSession.sessionID, t.client.gatewayExtraHeaders, dashScopeGatewayRequestFromMessage(inferReq))
		if err != nil {
			err = decryptHTTPGatewayError(err, currentSession.sessionKey)
		}
		if err == nil {
			debugf("http inference stream opened session_id_hash=%q session_key_id_hash=%q request_id=%q attempt=%d", shortSessionID(currentSession.sessionID), shortSessionID(currentSession.sessionKeyID), dashScopeHTTPGatewayRequestID("", httpResp.Header), attemptsUsed)
			break
		}
		debugf("http inference stream open failed session_id_hash=%q session_key_id_hash=%q request_id=%q attempt=%d recoverable=%t error=%v", shortSessionID(currentSession.sessionID), shortSessionID(currentSession.sessionKeyID), RequestIDFromError(err), attemptsUsed, isRecoverableHTTPSessionError(err), err)
		if attemptsUsed == httpSessionRecoveryRetries || !isRecoverableHTTPSessionError(err) {
			return nil, err
		}
		recovered, recoverErr := t.recoverSession(streamCtx, currentSession, attemptsUsed > 0, err, overflowedRequestBytes, &alreadyPadded)
		if recoverErr != nil {
			return nil, recoverErr
		}
		currentSession.Close()
		currentSession = recovered
	}

	chunks := make(chan ChatCompletionChunk, 10)
	streamDone := make(chan struct{})
	requestID := dashScopeHTTPGatewayRequestID("", httpResp.Header)
	completion := &ChatCompletion{
		Chunks:           chunks,
		RequestID:        requestID,
		InitialRequestID: requestID,
		Attestation:      currentSession.attestation,
		streamDone:       streamDone,
		reportMessages:   inferReqSource.Messages,
	}

	t.activeStreams.Add(1)
	go func(currentSession *httpSession, httpResp *http.Response, attemptsUsed int) {
		defer t.activeStreams.Done()
		defer cleanupStream()
		defer close(streamDone)
		defer func() { currentSession.Close() }()
		defer close(chunks)

		delivered := false
		for attempt := attemptsUsed; ; attempt++ {
			retry, err := t.readStreamResponse(streamCtx, httpResp, currentSession, completion, chunks, &delivered)
			if err != nil {
				debugf("http inference stream read failed session_id_hash=%q session_key_id_hash=%q request_id=%q attempt=%d delivered=%t recoverable=%t retry=%t error=%v", shortSessionID(currentSession.sessionID), shortSessionID(currentSession.sessionKeyID), completion.RequestID, attempt, delivered, isRecoverableHTTPSessionError(err), retry, err)
				if retry && attempt < httpSessionRecoveryRetries {
					completion.PTUOverflow = false
					recoveredSession, recoverErr := t.recoverSession(streamCtx, currentSession, attempt > 0, err, overflowedRequestBytes, &alreadyPadded)
					if recoverErr != nil {
						completion.Error = recoverErr
						return
					}
					currentSession.Close()
					currentSession = recoveredSession
					completion.Attestation = recoveredSession.attestation
					inferReq, buildErr := buildInferenceRequest(streamCtx, t.client.multimodalEncryption, currentSession.sessionKey, currentSession.sessionKeyID, t.client.model, t.client.route, inferReqSource)
					if buildErr != nil {
						completion.Error = buildErr
						return
					}
					debugf("http inference stream retry started session_id_hash=%q session_key_id_hash=%q attempt=%d", shortSessionID(currentSession.sessionID), shortSessionID(currentSession.sessionKeyID), attempt+1)
					httpResp, overflowedRequestBytes, buildErr = postDashScopeHTTPStream(streamCtx, t.http, t.client.endpoint, t.client.apiKey, currentSession.sessionID, t.client.gatewayExtraHeaders, dashScopeGatewayRequestFromMessage(inferReq))
					if buildErr != nil {
						completion.Error = decryptHTTPGatewayError(buildErr, currentSession.sessionKey)
						completion.RequestID = RequestIDFromError(completion.Error)
						completion.PTUOverflow = httpResp != nil && httpPTUOverflow(httpResp.Header)
						return
					}
					completion.RequestID = dashScopeHTTPGatewayRequestID("", httpResp.Header)
					debugf("http inference stream retry opened session_id_hash=%q session_key_id_hash=%q request_id=%q attempt=%d", shortSessionID(currentSession.sessionID), shortSessionID(currentSession.sessionKeyID), completion.RequestID, attempt+1)
					continue
				}
				completion.Error = err
				return
			}
			debugf("http inference stream completed session_id_hash=%q session_key_id_hash=%q request_id=%q attempt=%d delivered=%t", shortSessionID(currentSession.sessionID), shortSessionID(currentSession.sessionKeyID), completion.RequestID, attempt, delivered)
			return
		}
	}(currentSession, httpResp, attemptsUsed)

	// The stream goroutine now owns and clears the request-local session copy.
	streamStarted = true
	currentSession = nil
	return completion, nil
}

func (t *httpTransport) readStreamResponse(ctx context.Context, httpResp *http.Response, session *httpSession, completion *ChatCompletion, chunks chan<- ChatCompletionChunk, delivered *bool) (bool, error) {
	return readHTTPStreamResponse(ctx, httpResp, session.sessionID, session.sessionKey, session.sessionKeyID, completion, chunks, delivered)
}

// readHTTPStreamResponse reads one SSE response body. It returns retry=true
// when the failure happened before any chunk was delivered and is a
// recoverable session error, so callers may re-negotiate and replay.
func readHTTPStreamResponse(ctx context.Context, httpResp *http.Response, sessionID string, sessionKey []byte, sessionKeyID string, completion *ChatCompletion, chunks chan<- ChatCompletionChunk, delivered *bool) (retry bool, streamErr error) {
	defer httpResp.Body.Close()
	completion.PTUOverflow = httpPTUOverflow(httpResp.Header)
	defer func() {
		// A replay before the first delivered chunk can use a different capacity pool.
		if retry {
			completion.ServiceTier = ""
		}
	}()

	scanner := bufio.NewScanner(httpResp.Body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	eventType := ""
	eventStatusCode := 0
	for scanner.Scan() {
		rawLine := scanner.Text()
		line := strings.TrimSpace(rawLine)
		if line == "" {
			eventType = ""
			eventStatusCode = 0
			continue
		}
		if strings.HasPrefix(line, "event:") {
			eventType = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, ":HTTP_STATUS/") {
			statusCode, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, ":HTTP_STATUS/")))
			if err != nil {
				return false, fmt.Errorf("failed to parse HTTP stream status: %w", err)
			}
			eventStatusCode = statusCode
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		// Some gateways omit SSE error markers on an HTTP error response.
		// Prefer an explicit event error status, then the outer HTTP error status.
		statusCode := 0
		if eventStatusCode >= http.StatusBadRequest {
			statusCode = eventStatusCode
		} else if httpResp.StatusCode >= http.StatusBadRequest {
			statusCode = httpResp.StatusCode
		}
		if eventType == "error" || statusCode >= http.StatusBadRequest {
			if data == "[DONE]" {
				data = "stream ended without an error payload"
			}
			err := dashScopeGatewayHTTPError(statusCode, []byte(data), httpResp.Header)
			err = decryptHTTPGatewayError(err, sessionKey)
			errorRequestID := RequestIDFromError(err)
			if errorRequestID != "" && !*delivered {
				completion.RequestID = errorRequestID
			}
			debugf("http inference stream error event session_id_hash=%q session_key_id_hash=%q stream_request_id=%q error_request_id=%q status=%d delivered=%t error=%v", shortSessionID(sessionID), shortSessionID(sessionKeyID), completion.RequestID, errorRequestID, statusCode, *delivered, err)
			return !*delivered && isRecoverableHTTPSessionError(err), err
		}
		if data == "[DONE]" {
			return false, nil
		}
		resp, requestID, err := dashScopeMessageFromHTTPStreamData([]byte(data))
		if err != nil {
			return false, fmt.Errorf("failed to parse HTTP stream event: %w", err)
		}
		// Keep the ID of the attempt that produced the first chunk.
		if requestID != "" && !*delivered {
			if requestID != completion.RequestID {
				debugf("http inference stream request id updated session_id_hash=%q session_key_id_hash=%q previous_request_id=%q request_id=%q", shortSessionID(sessionID), shortSessionID(sessionKeyID), completion.RequestID, requestID)
			}
			completion.RequestID = requestID
		}
		done, messageDelivered, err := handleStreamMessage(ctx, resp, sessionKey, completion, chunks)
		if messageDelivered {
			*delivered = true
		}
		if err != nil {
			return !*delivered && isRecoverableHTTPSessionError(err), err
		}
		if done {
			return false, nil
		}
	}
	if err := scanner.Err(); err != nil {
		debugf("http inference stream scanner stopped session_id_hash=%q session_key_id_hash=%q request_id=%q context_error=%v error=%v", shortSessionID(sessionID), shortSessionID(sessionKeyID), completion.RequestID, ctx.Err(), err)
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, fmt.Errorf("failed to read HTTP stream response: %w", err)
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if httpResp.StatusCode >= http.StatusBadRequest {
		return false, dashScopeGatewayHTTPError(httpResp.StatusCode, []byte("stream ended without an error payload"), httpResp.Header)
	}
	debugf("http inference stream ended unexpectedly session_id_hash=%q session_key_id_hash=%q request_id=%q context_error=%v", shortSessionID(sessionID), shortSessionID(sessionKeyID), completion.RequestID, ctx.Err())
	return false, fmt.Errorf("HTTP stream ended before completion: %w", io.ErrUnexpectedEOF)
}

func isRecoverableHTTPSessionError(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.Code == sessionKeyUnavailableCode || apiErr.Code == unprocessableEntityCode
}

func isHTTPEndpoint(endpoint string) bool {
	return strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://")
}

func dashScopeGatewayRequestFromMessage(msg *DashScopeMessage) *dashScopeGatewayHTTPRequest {
	if msg == nil {
		return nil
	}
	input := make(map[string]interface{}, len(msg.Payload.Input))
	for k, v := range msg.Payload.Input {
		input[k] = v
	}
	return &dashScopeGatewayHTTPRequest{
		Task:       msg.Payload.Task,
		Model:      msg.Payload.Model,
		Input:      input,
		Parameters: msg.Payload.Parameters,
	}
}

// SetPTUOverflowHeader adds the public response header for overflow requests.
func SetPTUOverflowHeader(header http.Header, overflow bool) {
	if overflow {
		header[dashScopePTUOverflowHeader] = []string{"true"}
	}
}

func httpPTUOverflow(header http.Header) bool {
	value := header.Get(dashScopeInnerPTUOverflowHeader)
	if value == "" {
		value = header.Get(dashScopePTUOverflowHeader)
	}
	return value == "true"
}

func dashScopeMessageFromGatewayHTTP(resp *dashScopeGatewayHTTPResponse) *DashScopeMessage {
	if resp == nil {
		return nil
	}
	return &DashScopeMessage{
		Header: DashScopeHeader{
			StatusCode: 200,
			StatusName: "Success",
		},
		Payload: DashScopePayload{
			Output:      resp.Output,
			Usage:       resp.Usage,
			ServiceTier: resp.ServiceTier,
		},
	}
}

func dashScopeMessageFromHTTPStreamData(data []byte) (*DashScopeMessage, string, error) {
	var gatewayResp dashScopeGatewayHTTPResponse
	if err := json.Unmarshal(data, &gatewayResp); err != nil {
		return nil, "", err
	}
	if len(gatewayResp.Output) == 0 && len(gatewayResp.Usage) == 0 {
		return nil, "", fmt.Errorf("missing output or usage in HTTP gateway stream event")
	}
	return dashScopeMessageFromGatewayHTTP(&gatewayResp), gatewayResp.RequestID, nil
}

func postDashScopeHTTP(ctx context.Context, client *http.Client, endpoint, apiKey, sessionID string, extraHeaders http.Header, req *dashScopeGatewayHTTPRequest) (*dashScopeGatewayHTTPResponse, int, error) {
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to marshal HTTP request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBytes))
	if err != nil {
		return nil, 0, fmt.Errorf("failed to create HTTP request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", sdkUserAgent())
	httpReq.Header.Set(dashScopeSDKUserAgentHeader, sdkUserAgent())
	httpReq.Header.Set(dashScopeSessionIDHeader, sessionID)
	applyExtraHeaders(httpReq.Header, extraHeaders)

	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to send HTTP request: %w", err)
	}
	defer httpResp.Body.Close()
	resp := dashScopeGatewayHTTPResponse{PTUOverflow: httpPTUOverflow(httpResp.Header)}
	var overflowedRequestBytes int
	if resp.PTUOverflow {
		overflowedRequestBytes = len(reqBytes)
	}
	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return &resp, overflowedRequestBytes, withRequestID(fmt.Errorf("failed to read HTTP response: %w", err), dashScopeHTTPGatewayRequestID("", httpResp.Header))
	}

	if httpResp.StatusCode != http.StatusOK {
		return &resp, overflowedRequestBytes, dashScopeGatewayHTTPError(httpResp.StatusCode, body, httpResp.Header)
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return &resp, overflowedRequestBytes, withRequestID(fmt.Errorf("failed to decode HTTP response: %w", err), dashScopeHTTPGatewayRequestID("", httpResp.Header))
	}
	resp.RequestID = dashScopeHTTPGatewayRequestID(resp.RequestID, httpResp.Header)
	return &resp, overflowedRequestBytes, nil
}

func postDashScopeHTTPStream(ctx context.Context, client *http.Client, endpoint, apiKey, sessionID string, extraHeaders http.Header, req *dashScopeGatewayHTTPRequest) (*http.Response, int, error) {
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to marshal HTTP stream request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBytes))
	if err != nil {
		return nil, 0, fmt.Errorf("failed to create HTTP stream request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", sdkUserAgent())
	httpReq.Header.Set(dashScopeSDKUserAgentHeader, sdkUserAgent())
	httpReq.Header.Set(dashScopeSessionIDHeader, sessionID)
	httpReq.Header.Set("Accept", "text/event-stream")
	httpReq.Header.Set("X-DashScope-SSE", "enable")
	applyExtraHeaders(httpReq.Header, extraHeaders)

	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to send HTTP stream request: %w", err)
	}
	var overflowedRequestBytes int
	if httpPTUOverflow(httpResp.Header) {
		overflowedRequestBytes = len(reqBytes)
	}
	responseMediaType, _, _ := mime.ParseMediaType(httpResp.Header.Get("Content-Type"))
	responseIsSSE := strings.EqualFold(responseMediaType, "text/event-stream")
	if httpResp.StatusCode != http.StatusOK && !responseIsSSE {
		defer httpResp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(httpResp.Body, 4096))
		return httpResp, overflowedRequestBytes, dashScopeGatewayHTTPError(httpResp.StatusCode, body, httpResp.Header)
	}
	return httpResp, overflowedRequestBytes, nil
}

func dashScopeGatewayHTTPError(statusCode int, body []byte, header http.Header) error {
	trimmed := strings.TrimSpace(string(body))
	payload := trimmed
	if strings.HasPrefix(payload, "data:") {
		payload = strings.TrimSpace(strings.TrimPrefix(payload, "data:"))
	}
	var resp dashScopeGatewayHTTPErrorResponse
	if err := json.Unmarshal([]byte(payload), &resp); err == nil && (resp.Code != "" || resp.Message != "") {
		message := resp.Message
		if message == "" {
			message = payload
		}
		if statusCode == 0 {
			statusCode = statusCodeForErrorCode(resp.Code)
		}
		if statusCode == 0 {
			statusCode = http.StatusInternalServerError
		}
		requestID := resp.RequestID
		if requestID == "" {
			requestID = resp.LegacyRequestID
		}
		requestID = dashScopeHTTPGatewayRequestID(requestID, header)
		return &APIError{StatusCode: statusCode, Code: resp.Code, Message: message, RequestID: requestID}
	}
	if statusCode == 0 {
		statusCode = http.StatusInternalServerError
	}
	return &APIError{
		StatusCode: statusCode,
		Message:    "HTTP gateway returned status " + strconv.Itoa(statusCode) + ": " + trimmed,
		RequestID:  dashScopeHTTPGatewayRequestID("", header),
	}
}

func decryptHTTPGatewayError(err error, sessionKey []byte) error {
	apiErr := apiErrorFrom(err)
	if apiErr == nil {
		return err
	}
	plaintext, encrypted, decryptErr := decryptEncryptedErrorStatus(apiErr.Message, sessionKey)
	if !encrypted {
		return err
	}
	if decryptErr != nil {
		return withRequestID(fmt.Errorf("failed to decrypt HTTP gateway error: %w", decryptErr), apiErr.RequestID)
	}
	decrypted := *apiErr
	decrypted.Message = plaintext
	return &decrypted
}

func apiErrorFrom(err error) *APIError {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	return nil
}

func dashScopeHTTPGatewayRequestID(bodyRequestID string, header http.Header) string {
	if bodyRequestID != "" {
		return bodyRequestID
	}
	if header == nil {
		return ""
	}
	if requestID := header.Get("X-Request-Id"); requestID != "" {
		return requestID
	}
	return header.Get("X-DashScope-RequestId")
}
