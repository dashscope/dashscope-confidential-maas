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
	"fmt"
	"net/http"
)

func (st *modelState) chat(ctx context.Context, m *SessionManager, apiKey, base, sessionID string, req *ChatCompletionRequest) (*ChatCompletion, error) {
	session, err := st.sessionForRequest(ctx, m, apiKey, base, sessionID)
	if err != nil {
		return managerCompletionForError(nil, err), err
	}

	if req.Stream {
		return st.performInferenceStream(ctx, m, apiKey, base, session, req)
	}

	var alreadyPadded bool
	var completion *ChatCompletion
	session, _, err = st.withRecovery(ctx, m, apiKey, base, session, &alreadyPadded, func(s *Session, attempt int) (int, error) {
		debugf("manager inference request started model=%q session_id_hash=%q session_key_id_hash=%q attempt=%d", st.model, shortSessionID(s.ID), shortSessionID(s.KeyID), attempt)
		var fnErr error
		var overflowedRequestBytes int
		completion, overflowedRequestBytes, fnErr = m.performInference(ctx, st, apiKey, s, req)
		// A replay discards this attempt's response, even if renegotiation fails.
		if attempt < m.maxRetries && isRecoverableHTTPSessionError(fnErr) {
			completion = nil
		}
		return overflowedRequestBytes, fnErr
	})
	if err != nil {
		debugf("manager inference failed model=%q session_id_hash=%q request_id=%q error=%v", st.model, shortSessionID(session.ID), RequestIDFromError(err), err)
		if completion == nil {
			completion = managerCompletionForError(session, err)
		}
		return completion, err
	}
	if completion != nil && completion.Attestation == nil {
		completion.Attestation = session.Attestation
	}
	return completion, nil
}

// withRecovery runs fn(session) and recovers from recoverable session errors
// (SessionKeyUnavailable / 422): the first recovery rekeys the failed
// session's own ID, later recoveries switch to fresh random session IDs, at
// most maxRetries recoveries per call. It returns the session that produced
// the final result (or the last failed one), the number of recoveries
// performed, and fn's final error. A negotiation failure aborts immediately;
// when the budget is exhausted on a recoverable failure the failed session is
// dropped from the cache, so the next request does not start from a
// confirmed-bad key.
func (st *modelState) withRecovery(ctx context.Context, m *SessionManager, apiKey, base string, session *Session, alreadyPadded *bool, fn func(s *Session, attempt int) (int, error)) (*Session, int, error) {
	overflowedRequestBytes, err := fn(session, 0)
	attempt := 0
	for attempt < m.maxRetries && isRecoverableHTTPSessionError(err) {
		debugf("manager recovery scheduled model=%q session_id_hash=%q session_key_id_hash=%q request_id=%q attempt=%d", st.model, shortSessionID(session.ID), shortSessionID(session.KeyID), RequestIDFromError(err), attempt+1)
		recovered, recoverErr := st.refreshSession(ctx, m, apiKey, base, recoveryTarget(base, session, attempt), session, err, overflowedRequestBytes, alreadyPadded)
		if recoverErr != nil {
			return session, attempt, recoverErr
		}
		session = recovered
		attempt++
		overflowedRequestBytes, err = fn(session, attempt)
	}
	if err != nil && isRecoverableHTTPSessionError(err) {
		st.invalidateIfStill(base, session)
	}
	return session, attempt, err
}

func managerCompletionForError(session *Session, err error) *ChatCompletion {
	completion := &ChatCompletion{}
	if session != nil {
		completion.Attestation = session.Attestation
	}
	completion.RequestID = RequestIDFromError(err)
	return completion
}

func (m *SessionManager) performInference(ctx context.Context, st *modelState, apiKey string, session *Session, req *ChatCompletionRequest) (*ChatCompletion, int, error) {
	inferReq, err := buildInferenceRequest(ctx, m.multimodalEncryption, session.Key, session.KeyID, st.model, st.route, req)
	if err != nil {
		return nil, 0, err
	}
	httpResp, overflowedRequestBytes, err := postDashScopeHTTP(ctx, m.httpClient, st.endpoint, apiKey, session.ID, m.gatewayExtraHeaders, dashScopeGatewayRequestFromMessage(inferReq))
	completion, err := decodeHTTPInference(httpResp, err, session.Key, session.Attestation)
	return completion, overflowedRequestBytes, err
}

func (st *modelState) performInferenceStream(ctx context.Context, m *SessionManager, apiKey, base string, session *Session, req *ChatCompletionRequest) (*ChatCompletion, error) {
	streamCtx, cleanupStream := m.streamContext(ctx)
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

	var alreadyPadded bool
	var httpResp *http.Response
	var overflowedRequestBytes int
	currentSession, attemptsUsed, err := st.withRecovery(streamCtx, m, apiKey, base, session, &alreadyPadded, func(s *Session, attempt int) (int, error) {
		inferReq, buildErr := buildInferenceRequest(streamCtx, m.multimodalEncryption, s.Key, s.KeyID, st.model, st.route, inferReqSource)
		if buildErr != nil {
			return 0, buildErr
		}
		debugf("manager inference stream request started model=%q session_id_hash=%q session_key_id_hash=%q attempt=%d", st.model, shortSessionID(s.ID), shortSessionID(s.KeyID), attempt)
		resp, size, openErr := postDashScopeHTTPStream(streamCtx, m.httpClient, st.endpoint, apiKey, s.ID, m.gatewayExtraHeaders, dashScopeGatewayRequestFromMessage(inferReq))
		overflowedRequestBytes = size
		if openErr != nil {
			openErr = decryptHTTPGatewayError(openErr, s.Key)
			debugf("manager inference stream open failed model=%q session_id_hash=%q request_id=%q attempt=%d recoverable=%t error=%v", st.model, shortSessionID(s.ID), RequestIDFromError(openErr), attempt, isRecoverableHTTPSessionError(openErr), openErr)
			if attempt == m.maxRetries || !isRecoverableHTTPSessionError(openErr) {
				httpResp = resp
			}
			return size, openErr
		}
		debugf("manager inference stream opened model=%q session_id_hash=%q session_key_id_hash=%q request_id=%q attempt=%d", st.model, shortSessionID(s.ID), shortSessionID(s.KeyID), dashScopeHTTPGatewayRequestID("", resp.Header), attempt)
		httpResp = resp
		return size, nil
	})
	if err != nil {
		if httpResp != nil && httpPTUOverflow(httpResp.Header) {
			return &ChatCompletion{PTUOverflow: true, RequestID: RequestIDFromError(err), Attestation: currentSession.Attestation}, err
		}
		return nil, err
	}

	chunks := make(chan ChatCompletionChunk, 10)
	streamDone := make(chan struct{})
	requestID := dashScopeHTTPGatewayRequestID("", httpResp.Header)
	completion := &ChatCompletion{
		Chunks:           chunks,
		RequestID:        requestID,
		InitialRequestID: requestID,
		Attestation:      currentSession.Attestation,
		streamDone:       streamDone,
		reportMessages:   inferReqSource.Messages,
	}

	m.activeStreams.Add(1)
	m.retainModelState(st)
	go func(currentSession *Session, httpResp *http.Response, attempt int) {
		defer m.activeStreams.Done()
		defer m.releaseModelState(st.model, st)
		defer cleanupStream()
		defer close(streamDone)
		defer close(chunks)

		delivered := false
		for {
			retry, readErr := readHTTPStreamResponse(streamCtx, httpResp, currentSession.ID, currentSession.Key, currentSession.KeyID, completion, chunks, &delivered)
			if readErr == nil {
				return // stream completed
			}
			debugf("manager inference stream read failed model=%q session_id_hash=%q request_id=%q attempt=%d delivered=%t retry=%t error=%v", st.model, shortSessionID(currentSession.ID), completion.RequestID, attempt, delivered, retry, readErr)
			for retry && attempt < m.maxRetries {
				completion.PTUOverflow = false
				recovered, recoverErr := st.refreshSession(streamCtx, m, apiKey, base, recoveryTarget(base, currentSession, attempt), currentSession, readErr, overflowedRequestBytes, &alreadyPadded)
				if recoverErr != nil {
					completion.Error = recoverErr
					return
				}
				attempt++
				currentSession = recovered
				completion.Attestation = recovered.Attestation
				inferReq, buildErr := buildInferenceRequest(streamCtx, m.multimodalEncryption, currentSession.Key, currentSession.KeyID, st.model, st.route, inferReqSource)
				if buildErr != nil {
					completion.Error = buildErr
					return
				}
				var reopenErr error
				httpResp, overflowedRequestBytes, reopenErr = postDashScopeHTTPStream(streamCtx, m.httpClient, st.endpoint, apiKey, currentSession.ID, m.gatewayExtraHeaders, dashScopeGatewayRequestFromMessage(inferReq))
				if reopenErr == nil {
					completion.RequestID = dashScopeHTTPGatewayRequestID("", httpResp.Header)
					readErr = nil // reopened; continue with the new stream
					break
				}
				reopenErr = decryptHTTPGatewayError(reopenErr, currentSession.Key)
				completion.RequestID = RequestIDFromError(reopenErr)
				completion.PTUOverflow = httpResp != nil && httpPTUOverflow(httpResp.Header)
				// A failed reopen is this attempt's outcome: keep recovering
				// while budget remains (nothing was delivered, so replay is
				// safe) instead of aborting the stream early.
				debugf("manager inference stream reopen failed model=%q session_id_hash=%q request_id=%q attempt=%d recoverable=%t error=%v", st.model, shortSessionID(currentSession.ID), completion.RequestID, attempt, isRecoverableHTTPSessionError(reopenErr), reopenErr)
				readErr = reopenErr
				retry = isRecoverableHTTPSessionError(reopenErr)
			}
			if readErr != nil {
				if retry && isRecoverableHTTPSessionError(readErr) {
					st.invalidateIfStill(base, currentSession)
				}
				completion.Error = readErr
				return
			}
		}
	}(currentSession, httpResp, attemptsUsed)

	streamStarted = true
	return completion, nil
}
