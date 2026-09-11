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
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// doneObservedContext lets a test wait until negotiateFor reaches its waiter
// select without adding synchronization hooks to production code.
type doneObservedContext struct {
	context.Context
	observed chan struct{}
	once     sync.Once
}

func (c *doneObservedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Done()
}

func newSessionManagerForTest(t *testing.T, endpoint string, state *httpRecoveryTestServer, tune func(*SessionManager)) *SessionManager {
	t.Helper()
	mgr, err := NewSessionManager(&SessionManagerOptions{
		Options: Options{
			Endpoint:                  endpoint + "/api/v1/services",
			APIKey:                    "test-api-key",
			DisableTransparencyReport: true,
		},
	})
	require.NoError(t, err)
	mgr.verifier.pubKeyCache.SetDefault(state.serverPubKeyPEM, &verifiedPubKeyCacheEntry{verifiedAt: time.Now()})
	if tune != nil {
		tune(mgr)
	}
	return mgr
}

func TestManagerChatReusesSessionForSameConversation(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	for i := 0; i < 3; i++ {
		headers := http.Header{}
		headers.Set("X-DashScope-CMaaS-Proxy-Affinity", "conv-1")
		completion, err := mgr.Chat(context.Background(), "test-model", headers, &ChatCompletionRequest{
			Messages: []Message{{Role: "user", Content: "hello"}},
		})
		require.NoError(t, err)
		assert.Equal(t, "answer", completion.Content)
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 1, state.keyNegotiations, "same conversation must reuse one session")
	assert.Equal(t, 3, state.inferences)
}

func cachedSessionCount(m *SessionManager, model string) int {
	m.mu.Lock()
	st := m.models[model]
	m.mu.Unlock()
	if st == nil {
		return 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.sessions)
}

// TestManagerShortRequestsReuseShardSessions verifies that short header-less
// requests share a bounded pool of cached shard sessions instead of
// negotiating a one-shot session per request.
func TestManagerShortRequestsReuseShardSessions(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, func(m *SessionManager) {
		m.shortSessionShards = 4
	})
	defer mgr.Close()

	// Concurrent short requests without affinity headers must share the four
	// shard sessions, so the negotiation count is bounded by the shard count.
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := mgr.Chat(context.Background(), "test-model", http.Header{}, &ChatCompletionRequest{
				Messages: []Message{{Role: "user", Content: "short"}},
			})
			assert.NoError(t, err)
		}()
	}
	wg.Wait()

	state.mu.Lock()
	assert.Greater(t, state.keyNegotiations, 1, "short requests should spread across shards")
	assert.LessOrEqual(t, state.keyNegotiations, 4, "negotiations must be bounded by the shard count")
	state.mu.Unlock()
	assert.Equal(t, state.keyNegotiations, cachedSessionCount(mgr, "test-model"), "shard sessions must enter the pool")

	// A second burst hits warm shards: no further negotiations.
	for i := 0; i < 10; i++ {
		_, err := mgr.Chat(context.Background(), "test-model", http.Header{}, &ChatCompletionRequest{
			Messages: []Message{{Role: "user", Content: "short"}},
		})
		require.NoError(t, err)
	}

	state.mu.Lock()
	assert.LessOrEqual(t, state.keyNegotiations, 4, "warm shards must not renegotiate")
	before := state.keyNegotiations
	state.mu.Unlock()

	// Explicit-affinity sessions still cache independently of the shard pool.
	h := http.Header{}
	h.Set("x-session-affinity", "conv-cached")
	_, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "short"}},
	})
	require.NoError(t, err)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, before+1, state.keyNegotiations, "header-affinity request must negotiate exactly once")
	assert.Equal(t, state.keyNegotiations, cachedSessionCount(mgr, "test-model"), "shard and header-affinity sessions must all be cached")
}

func TestManagerRecoversUnderSameSessionID(t *testing.T) {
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
			count := state.inferences
			state.mu.Unlock()
			if count == 1 {
				writeSessionUnavailable(w)
				return
			}
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	completion, err := mgr.Chat(context.Background(), "test-model", http.Header{}, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "answer", completion.Content)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 2, state.keyNegotiations)
	require.Len(t, state.sessionIDs, 2)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1], "recovery must reuse the same session ID")
}

// TestManagerRecoversFrom422UnprocessableEntity covers the real-gateway case
// where the session key has gone stale (e.g. server-side rotation) and the
// gateway rejects the encrypted payload with 422 UnprocessableEntity instead
// of SessionKeyUnavailable. The SessionManager must treat this as recoverable and
// renegotiate rather than failing the request.
func TestManagerRecoversFrom422UnprocessableEntity(t *testing.T) {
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
			count := state.inferences
			state.mu.Unlock()
			if count == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
					Code:    "UnprocessableEntity",
					Message: "Failed to decrypt request payload.",
				})
				return
			}
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	completion, err := mgr.Chat(context.Background(), "test-model", http.Header{}, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "answer", completion.Content)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 2, state.keyNegotiations, "422 UnprocessableEntity must trigger renegotiation")
}

// brokenSlotServer returns 422 for every inference under the first session
// ID it ever sees (simulating a backend slot that is permanently broken,
// e.g. evicted under load), while fresh session IDs work normally.
func brokenSlotServer(t *testing.T, state *httpRecoveryTestServer, breakAll bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var brokenID string
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			id := r.Header.Get(dashScopeSessionIDHeader)
			sessionKey, decrypted := state.tryRecordInferenceRequest(r, req)
			if !decrypted {
				// Stale key (concurrent rekey): answer like the gateway.
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
					Code:    "UnprocessableEntity",
					Message: "Failed to decrypt request payload.",
				})
				return
			}
			mu.Lock()
			if brokenID == "" {
				brokenID = id
			}
			reject := breakAll || id == brokenID
			mu.Unlock()
			if reject {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
					Code:    "UnprocessableEntity",
					Message: "Failed to decrypt request payload.",
				})
				return
			}
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
}

// TestManagerRecoversViaRandomLane covers the backend-capacity case: the
// session's backend slot is broken, so rekeying the same session ID does not
// help. The first recovery rekeys in place (expired-key path), the second
// escapes to a fresh random session ID, and the escaped session stays cached.
func TestManagerRecoversViaRandomLane(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := brokenSlotServer(t, state, false)
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	h := http.Header{}
	h.Set("x-session-affinity", "conv-backup")
	completion, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "answer", completion.Content)

	state.mu.Lock()
	assert.Equal(t, 3, state.keyNegotiations, "original + same-lane rekey + random escape")
	require.Len(t, state.sessionIDs, 3)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1], "first recovery must rekey the same session ID")
	assert.NotEqual(t, state.sessionIDs[0], state.sessionIDs[2], "second recovery must escape to a fresh random session ID")
	state.mu.Unlock()

	// The escaped session stays cached: subsequent requests reuse it.
	completion, err = mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "answer", completion.Content)
	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 3, state.keyNegotiations, "escaped session must be reused without renegotiating")
}

// TestManagerRecoveryRekeysFailedSessionID covers recovery after the escaped
// session itself expires: the recovery must rekey the failed session's own
// (random-lane) ID in place, not fall back to the original broken one.
func TestManagerRecoveryRekeysFailedSessionID(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	var mu sync.Mutex
	var brokenID string
	escapeInferences := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			id := r.Header.Get(dashScopeSessionIDHeader)
			sessionKey := state.recordInferenceRequest(r, req)
			mu.Lock()
			if brokenID == "" {
				brokenID = id
			}
			reject := false
			if id == brokenID {
				reject = true // broken slot: 422 forever
			} else {
				escapeInferences++
				reject = escapeInferences == 2 // the escape key expires once
			}
			mu.Unlock()
			if reject {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
					Code:    "UnprocessableEntity",
					Message: "Failed to decrypt request payload.",
				})
				return
			}
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	h := http.Header{}
	h.Set("x-session-affinity", "conv-rekey-escape")

	// Chat 1 escapes the broken slot: original + rekey + escape negotiations.
	completion, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "answer", completion.Content)

	// Chat 2 hits the cached escape session whose key is now expired; recovery
	// must rekey the escaped session ID itself.
	completion, err = mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "answer", completion.Content)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 4, state.keyNegotiations)
	require.Len(t, state.sessionIDs, 4)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1], "first recovery rekeys the original ID")
	assert.NotEqual(t, state.sessionIDs[0], state.sessionIDs[2], "second recovery escapes to a new ID")
	assert.Equal(t, state.sessionIDs[2], state.sessionIDs[3], "expired escape key must rekey the escape ID, not fall back to the broken original")
}

// TestManagerRecoveryNeverReturnsToBrokenLane covers the repeated-conflict
// case: after a conversation escaped its broken original slot to a random
// lane and that lane breaks too, recovery must mint another fresh random
// session ID instead of returning to any previously broken lane.
func TestManagerRecoveryNeverReturnsToBrokenLane(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	var mu sync.Mutex
	broken := map[string]bool{}
	firstID := ""
	writeReject := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
			Code:    "UnprocessableEntity",
			Message: "Failed to decrypt request payload.",
		})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			id := r.Header.Get(dashScopeSessionIDHeader)
			mu.Lock()
			if firstID == "" {
				firstID = id
				broken[id] = true // the original slot is broken from the start
			}
			mu.Unlock()
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			id := r.Header.Get(dashScopeSessionIDHeader)
			sessionKey := state.recordInferenceRequest(r, req)
			mu.Lock()
			reject := broken[id]
			mu.Unlock()
			if reject {
				writeReject(w)
				return
			}
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	h := http.Header{}
	h.Set("x-session-affinity", "conv-switchback")
	chat := func() (*ChatCompletion, error) {
		return mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
			Messages: []Message{{Role: "user", Content: "hello"}},
		})
	}

	// Original lane broken: the ladder ends on a fresh random lane.
	completion, err := chat()
	require.NoError(t, err)
	assert.Equal(t, "answer", completion.Content)

	// The escaped lane breaks as well.
	state.mu.Lock()
	require.Len(t, state.sessionIDs, 3)
	escapedID := state.sessionIDs[2]
	state.mu.Unlock()
	mu.Lock()
	broken[escapedID] = true
	mu.Unlock()

	completion, err = chat()
	require.NoError(t, err)
	assert.Equal(t, "answer", completion.Content)

	state.mu.Lock()
	assert.Equal(t, 5, state.keyNegotiations, "original, rekey, random escape, escape rekey, second random escape")
	require.Len(t, state.sessionIDs, 5)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1], "first recovery rekeys the original lane")
	assert.NotEqual(t, state.sessionIDs[0], state.sessionIDs[2], "second recovery escapes to a random lane")
	assert.Equal(t, state.sessionIDs[2], state.sessionIDs[3], "recovery on the escaped lane rekeys it in place")
	assert.NotEqual(t, state.sessionIDs[0], state.sessionIDs[4], "broken escape lane must not return to the original lane")
	assert.NotEqual(t, state.sessionIDs[2], state.sessionIDs[4], "broken escape lane must not be reused")
	state.mu.Unlock()

	// The freshly escaped session stays cached.
	completion, err = chat()
	require.NoError(t, err)
	assert.Equal(t, "answer", completion.Content)
	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 5, state.keyNegotiations, "recovered session must be reused")
}

// TestManagerRecoveryBudgetIsBounded verifies a permanently failing backend
// exhausts the recovery budget and surfaces the error, with negotiations
// bounded at one per stage (original + one per recovery).
func TestManagerRecoveryBudgetIsBounded(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := brokenSlotServer(t, state, true)
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	h := http.Header{}
	h.Set("x-session-affinity", "conv-doomed")
	_, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.Error(t, err)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 3, state.keyNegotiations, "budget: original negotiation + one per recovery, no more")
}

// TestManagerLateRequestJoinsBackupRecovery verifies a late initial request
// cannot start a stale primary rekey while another request is moving the same
// logical session to a fresh random lane.
func TestManagerLateRequestJoinsBackupRecovery(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)

	var mu sync.Mutex
	var firstID string
	broken := false
	escapeBlocked := make(chan struct{}, 1)
	releaseEscape := make(chan struct{})

	writeReject := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
			Code:    "UnprocessableEntity",
			Message: "Failed to decrypt request payload.",
		})
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			id := r.Header.Get(dashScopeSessionIDHeader)
			mu.Lock()
			if firstID == "" {
				firstID = id
			}
			isEscape := id != firstID
			mu.Unlock()
			if isEscape {
				escapeBlocked <- struct{}{}
				<-releaseEscape
			}
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			id := r.Header.Get(dashScopeSessionIDHeader)
			sessionKey := state.recordInferenceRequest(r, req)
			mu.Lock()
			reject := broken && id == firstID
			mu.Unlock()
			if reject {
				writeReject(w)
				return
			}
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	h := http.Header{}
	h.Set("x-session-affinity", "conv-interleave")
	chat := func() error {
		_, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
			Messages: []Message{{Role: "user", Content: "hello"}},
		})
		return err
	}

	// Warmup caches a session under the original ID; then the slot breaks.
	require.NoError(t, chat())
	mu.Lock()
	broken = true
	mu.Unlock()

	// The first request rekeys the broken primary, then blocks while
	// negotiating the random escape lane.
	recoveryErr := make(chan error, 1)
	go func() { recoveryErr <- chat() }()
	<-escapeBlocked

	// A request arriving in the cache gap must wait for that escape negotiation
	// instead of starting another negotiation on the primary lane.
	lateErr := make(chan error, 1)
	go func() { lateErr <- chat() }()

	close(releaseEscape)
	assert.NoError(t, <-recoveryErr, "recovery request")
	assert.NoError(t, <-lateErr, "late request")

	state.mu.Lock()
	assert.Equal(t, 3, state.keyNegotiations, "warmup + primary rekey + random escape; the late request must not negotiate")
	require.Len(t, state.sessionIDs, 3)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1])
	assert.NotEqual(t, state.sessionIDs[0], state.sessionIDs[2])
	state.mu.Unlock()

	mgr.mu.Lock()
	st := mgr.models["test-model"]
	mgr.mu.Unlock()
	require.NotNil(t, st)
	st.mu.Lock()
	defer st.mu.Unlock()
	require.Len(t, st.sessions, 1)
	for _, el := range st.sessions {
		assert.Equal(t, state.sessionIDs[2], el.Value.(*sessionEntry).session.ID, "the successful recovery must remain cached")
	}
}

// TestManagerConcurrentRequestsScatterOnEscape verifies concurrent requests
// on the same broken session share the same-lane rekey through singleflight,
// then each escape on its own random session ID so the conflicting batch
// scatters across machines instead of hopping between lanes as one herd.
func TestManagerConcurrentRequestsScatterOnEscape(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)

	const requests = 16
	var mu sync.Mutex
	brokenID := ""
	arrived := 0
	release := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			id := r.Header.Get(dashScopeSessionIDHeader)
			sessionKey := state.recordInferenceRequest(r, req)
			mu.Lock()
			if brokenID == "" {
				brokenID = id
			}
			if id != brokenID {
				mu.Unlock()
				state.writeNonStreamInference(w, sessionKey, "answer")
				return
			}
			// Gate: hold each wave of conflicting requests until all of them
			// arrived, so every request is mid-recovery when the wave breaks
			// and the scatter cannot be shortcut by a cache hit.
			arrived++
			ch := release
			if arrived == requests {
				arrived = 0
				close(ch)
				release = make(chan struct{})
			}
			mu.Unlock()
			<-ch
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
				Code:    "UnprocessableEntity",
				Message: "Failed to decrypt request payload.",
			})
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()
	defer func() { // never let handler cleanup block on a filled gate
		mu.Lock()
		defer mu.Unlock()
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	h := http.Header{}
	h.Set("x-session-affinity", "conv-concurrent-escape")
	var wg sync.WaitGroup
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			completion, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
				Messages: []Message{{Role: "user", Content: "hello"}},
			})
			if assert.NoError(t, err) {
				assert.Equal(t, "answer", completion.Content)
			}
		}()
	}
	wg.Wait()

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 2+requests, state.keyNegotiations, "original + one merged rekey + one random escape per request")
	require.Len(t, state.sessionIDs, 2+requests)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1], "first recovery rekeys the same session ID")
	seen := map[string]bool{}
	for _, id := range state.sessionIDs[2:] {
		assert.False(t, seen[id], "escape session IDs must be unique per request")
		seen[id] = true
	}
}

// TestManagerRandomEscapeNegotiationFailureIsIsolated verifies that a failed
// random target does not abort waiters that selected different random targets.
func TestManagerRandomEscapeNegotiationFailureIsIsolated(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		require.Equal(t, "key_negotiation", req.Input["action"])
		state.handleKeyNegotiation(w, r, req)
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()
	st, err := mgr.acquireModelState("test-model")
	require.NoError(t, err)
	defer mgr.releaseModelState("test-model", st)

	const base = "test-model\x00conv-escape-failure"
	leader := &negotiationCall{
		sessionID: "cmaas-random-a",
		done:      make(chan struct{}),
	}
	st.mu.Lock()
	st.inflight[base] = leader
	st.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	observed := make(chan struct{})
	waiterCtx := &doneObservedContext{Context: ctx, observed: observed}
	type result struct {
		session *Session
		err     error
	}
	resultCh := make(chan result, 1)
	go func() {
		session, err := st.refreshSession(waiterCtx, mgr, base, "cmaas-random-b", &Session{ID: "cmaas-failed"})
		resultCh <- result{session: session, err: err}
	}()

	select {
	case <-observed: // waiter has selected the in-flight negotiation
	case <-time.After(time.Second):
		require.FailNow(t, "waiter did not observe the in-flight negotiation")
	}
	st.mu.Lock()
	delete(st.inflight, base)
	leader.err = fmt.Errorf("temporary key negotiation failure")
	close(leader.done)
	st.mu.Unlock()

	var got result
	select {
	case got = <-resultCh:
	case <-time.After(time.Second):
		require.FailNow(t, "waiter did not finish its own negotiation")
	}
	require.NoError(t, got.err)
	require.NotNil(t, got.session)
	assert.Equal(t, "cmaas-random-b", got.session.ID)
	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 1, state.keyNegotiations, "the waiter must negotiate its own random target")
}

func TestManagerConcurrentRequestsShareOneNegotiation(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	release := make(chan struct{})
	bothStarted := make(chan struct{})
	var startedOnce sync.Once
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.mu.Lock()
			count := state.inferences
			state.mu.Unlock()
			if count == 2 {
				startedOnce.Do(func() { close(bothStarted) })
			}
			<-release
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			headers := http.Header{}
			headers.Set("X-DashScope-CMaaS-Proxy-Affinity", "conv-1")
			_, chatErr := mgr.Chat(context.Background(), "test-model", headers, &ChatCompletionRequest{
				Messages: []Message{{Role: "user", Content: "hello"}},
			})
			errs <- chatErr
		}()
	}
	select {
	case <-bothStarted:
	case <-time.After(time.Second):
		require.FailNow(t, "concurrent requests did not reach inference")
	}
	releaseAll()
	for i := 0; i < 2; i++ {
		require.NoError(t, <-errs)
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 1, state.keyNegotiations, "concurrent requests on same conv must share one negotiation")
	assert.Equal(t, 2, state.inferences)
}

func TestManagerLRUEvictsOldestSession(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, func(m *SessionManager) {
		m.sessionsPerModel = 2
	})
	defer mgr.Close()

	// Explicit affinity headers keep sessions deterministic and cacheable, so
	// this exercises the LRU eviction path (short-request shard sessions
	// would muddy the per-conversation eviction accounting).
	convs := []string{"conv-A", "conv-B", "conv-C"}
	for _, c := range convs {
		h := http.Header{}
		h.Set("X-DashScope-CMaaS-Proxy-Affinity", c)
		_, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
			Messages: []Message{{Role: "user", Content: c}},
		})
		require.NoError(t, err)
	}
	// Re-hit conv-A: evicted by LRU, must renegotiate.
	h := http.Header{}
	h.Set("X-DashScope-CMaaS-Proxy-Affinity", "conv-A")
	_, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "conv-A"}},
	})
	require.NoError(t, err)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 4, state.keyNegotiations, "A/B/C then A-again after eviction")
}

func TestManagerSessionTTLTriggersRenegotiation(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, func(m *SessionManager) {
		m.sessionTTL = 30 * time.Millisecond
	})
	defer mgr.Close()

	// A fixed affinity header keeps the session deterministic and cacheable, so
	// the second request only renegotiates because the TTL expired.
	h := http.Header{}
	h.Set("X-DashScope-CMaaS-Proxy-Affinity", "conv-ttl")
	_, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)
	time.Sleep(60 * time.Millisecond)
	_, err = mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 2, state.keyNegotiations, "expired session must renegotiate")
}

func TestManagerSessionTTLRefreshesOnActiveUse(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, func(m *SessionManager) {
		m.sessionTTL = 120 * time.Millisecond
	})
	defer mgr.Close()

	h := http.Header{}
	h.Set("x-session-affinity", "conv-active")
	chat := func() {
		_, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
			Messages: []Message{{Role: "user", Content: "hello"}},
		})
		require.NoError(t, err)
	}

	// Each request lands well within the TTL of the previous one: the idle TTL
	// must slide on every hit, so the whole burst shares one negotiation.
	chat()
	time.Sleep(50 * time.Millisecond)
	chat()
	time.Sleep(50 * time.Millisecond)
	chat()

	state.mu.Lock()
	assert.Equal(t, 1, state.keyNegotiations, "active use within the TTL must extend session lifetime")
	state.mu.Unlock()

	// Once traffic stops for longer than the TTL, the session expires and the
	// next request renegotiates.
	time.Sleep(300 * time.Millisecond)
	chat()

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 2, state.keyNegotiations, "session idle beyond the TTL must renegotiate")
}

func TestManagerDropsModelStateAfterFailedNegotiation(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	// The gateway rejecting every key negotiation mimics an unknown model.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unknown model", http.StatusNotFound)
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	h := http.Header{}
	h.Set("x-session-affinity", "conv-bad")
	_, err := mgr.Chat(context.Background(), "invalid-000001", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.Error(t, err)
	assert.NotContains(t, mgr.Models(), "invalid-000001",
		"a failed negotiation must not leave a permanent per-model state")
}

// TestManagerKeepsAcquiredModelStateRegistered verifies cleanup cannot remove
// a state after Chat acquired its pointer but before it registered cache or
// negotiation work.
func TestManagerKeepsAcquiredModelStateRegistered(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	mgr := newSessionManagerForTest(t, "http://127.0.0.1", state, nil)
	defer mgr.Close()

	st, err := mgr.acquireModelState("test-model")
	require.NoError(t, err)
	concurrent, err := mgr.acquireModelState("test-model")
	require.NoError(t, err)
	require.Same(t, st, concurrent)

	mgr.releaseModelState("test-model", st)
	assert.Contains(t, mgr.Models(), "test-model", "the concurrent Chat must keep the idle state registered")

	mgr.releaseModelState("test-model", concurrent)
	assert.NotContains(t, mgr.Models(), "test-model", "the idle state is removed after its final user releases it")
}

func TestManagerConcurrentFailedNegotiationsLeaveNoState(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unknown model", http.StatusNotFound)
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	// Mixed shared and distinct affinities exercise both the singleflight wait
	// path and parallel failing negotiations on the same model state.
	convs := []string{"conv-0", "conv-1", "conv-2", "conv-3"}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			h := http.Header{}
			h.Set("x-session-affinity", convs[i%4])
			_, err := mgr.Chat(context.Background(), "invalid-model", h, &ChatCompletionRequest{
				Messages: []Message{{Role: "user", Content: "hello"}},
			})
			assert.Error(t, err)
		}(i)
	}
	wg.Wait()

	assert.NotContains(t, mgr.Models(), "invalid-model",
		"concurrent failures must not leak the per-model state")
}

func TestManagerCloseWaitsForInflightStream(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.writeStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)

	h := http.Header{}
	h.Set("x-session-affinity", "conv-close")
	completion, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Stream:   true,
		Messages: []Message{{Role: "user", Content: "hello"}},
	})
	require.NoError(t, err)

	require.NoError(t, mgr.Close())

	// Close returned, so the stream goroutine must already have finished and
	// closed the chunk channel; draining it must terminate, not hang.
	for range completion.Chunks {
	}
}

func TestManagerCloseConcurrentWithStreamStart(t *testing.T) {
	// Hammer the window between Chat acquiring its read lock and the stream
	// registering with activeStreams: Close must not clear session key
	// material while a starting stream can still use it (-race verifier).
	for i := 0; i < 20; i++ {
		state := newHTTPRecoveryTestServer(t)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req dashScopeGatewayHTTPRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			switch action, _ := req.Input["action"].(string); action {
			case "key_negotiation":
				state.handleKeyNegotiation(w, r, req)
			case "inference":
				sessionKey := state.recordInferenceRequest(r, req)
				state.writeStreamInference(w, sessionKey, "answer")
			default:
				require.FailNow(t, "unexpected action", action)
			}
		}))

		mgr := newSessionManagerForTest(t, server.URL, state, nil)
		h := http.Header{}
		h.Set("x-session-affinity", "conv-close")

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			completion, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
				Stream:   true,
				Messages: []Message{{Role: "user", Content: "hello"}},
			})
			if err != nil {
				return // rejected because Close won the race is a valid outcome
			}
			for range completion.Chunks {
			}
		}()
		go func() {
			defer wg.Done()
			mgr.Close()
		}()
		wg.Wait()

		mgr.Close()
		server.Close()
	}
}

func TestNewSessionManagerMergesGatewayExtraHeaders(t *testing.T) {
	t.Setenv(gatewayExtraHeadersEnv, "Authorization=Bearer environment-token,X-Environment=enabled,X-Shared=environment")
	optionHeaders := http.Header{
		"Authorization": {"Bearer option-token"},
		"X-Option":      {"enabled"},
		"X-Shared":      {"option"},
	}
	mgr, err := NewSessionManager(&SessionManagerOptions{Options: Options{
		Endpoint:                  "https://example.com/api/v1/services",
		APIKey:                    "key",
		GatewayExtraHeaders:       optionHeaders,
		DisableTransparencyReport: true,
	}})
	require.NoError(t, err)
	defer mgr.Close()

	assert.Equal(t, "Bearer option-token", mgr.gatewayExtraHeaders.Get("Authorization"))
	assert.Equal(t, "enabled", mgr.gatewayExtraHeaders.Get("X-Environment"))
	assert.Equal(t, "enabled", mgr.gatewayExtraHeaders.Get("X-Option"))
	assert.Equal(t, "option", mgr.gatewayExtraHeaders.Get("X-Shared"))

	// The manager must snapshot the merged headers at construction time.
	optionHeaders.Set("Authorization", "Bearer mutated-token")
	assert.Equal(t, "Bearer option-token", mgr.gatewayExtraHeaders.Get("Authorization"))
	t.Setenv(gatewayExtraHeadersEnv, "Authorization=Bearer changed-environment-token")
	assert.Equal(t, "Bearer option-token", mgr.gatewayExtraHeaders.Get("Authorization"))
}

func TestNewSessionManagerRejectsInvalidGatewayExtraHeaders(t *testing.T) {
	t.Setenv(gatewayExtraHeadersEnv, "Authorization=top-secret%zz")
	_, err := NewSessionManager(&SessionManagerOptions{Options: Options{
		Endpoint: "https://example.com/api/v1/services",
		APIKey:   "key",
	}})
	require.Error(t, err)
	assert.ErrorContains(t, err, gatewayExtraHeadersEnv)
	assert.NotContains(t, err.Error(), "top-secret")

	t.Setenv(gatewayExtraHeadersEnv, "")
	_, err = NewSessionManager(&SessionManagerOptions{Options: Options{
		Endpoint:            "https://example.com/api/v1/services",
		APIKey:              "key",
		GatewayExtraHeaders: http.Header{"Bad Header": {"value"}},
	}})
	assert.ErrorContains(t, err, "GatewayExtraHeaders")

	_, err = NewSessionManager(&SessionManagerOptions{Options: Options{
		Endpoint: "https://example.com/api/v1/services",
		APIKey:   "key",
		GatewayExtraHeaders: http.Header{
			"Authorization": {"Bearer first"},
			"authorization": {"Bearer second"},
		},
	}})
	assert.ErrorContains(t, err, "duplicate HTTP header name")
}

func TestManagerMultipleModelsShareOnePubKeyCache(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	for _, model := range []string{"model-a", "model-b", "model-c"} {
		_, err := mgr.Chat(context.Background(), model, http.Header{}, &ChatCompletionRequest{
			Messages: []Message{{Role: "user", Content: "hello"}},
		})
		require.NoError(t, err)
	}
	assert.Equal(t, 1, mgr.verifier.pubKeyCache.ItemCount(), "all models must share one pubkey cache entry (same server)")
	models := mgr.Models()
	assert.Equal(t, []string{"model-a", "model-b", "model-c"}, models)
}

func TestManagerHeaderAffinityWins(t *testing.T) {
	// A reserved-prefix header must retain its session ID and override request content.
	const affinity = "auto:rand:customer-session"

	state := newHTTPRecoveryTestServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			sessionKey := state.recordInferenceRequest(r, req)
			state.writeNonStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	h := http.Header{}
	h.Set("X-DashScope-CMaaS-Proxy-Affinity", affinity)
	// Two different message bodies with the same header must share a session.
	_, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "prompt-A"}},
	})
	require.NoError(t, err)
	_, err = mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "prompt-B"}},
	})
	require.NoError(t, err)

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 1, state.keyNegotiations, "same session header must reuse one session")
	assert.Equal(t, []string{sessionIDFromBase("test-model\x00" + affinity)}, state.sessionIDs)
}

func TestManagerRejectsInvalidInput(t *testing.T) {
	mgr, err := NewSessionManager(&SessionManagerOptions{
		Options: Options{
			Endpoint:                  "https://example.com/api/v1/services",
			APIKey:                    "test",
			DisableTransparencyReport: true,
		},
	})
	require.NoError(t, err)
	defer mgr.Close()

	_, err = mgr.Chat(context.Background(), "test-model", nil, nil)
	assert.IsType(t, &ValidationError{}, err)

	_, err = mgr.Chat(context.Background(), "test-model", nil, &ChatCompletionRequest{})
	assert.IsType(t, &ValidationError{}, err)

	_, err = mgr.Chat(context.Background(), "", nil, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "x"}},
	})
	assert.IsType(t, &ValidationError{}, err)
}

func TestNewSessionManagerRejectsNonHTTPEndpoint(t *testing.T) {
	_, err := NewSessionManager(&SessionManagerOptions{
		Options: Options{
			Endpoint: "ws://example.com/api/v1/services",
			APIKey:   "test",
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP endpoint")
}

// TestManagerStreamReopenFailureFallsThroughToNextLane: the stream opens on
// the primary session, the first read fails with a recoverable error before
// any chunk is delivered, and the in-place rekey's reopen ALSO fails. The
// reopen failure must consume recovery budget (not abort the stream), so the
// request still succeeds after escaping to a fresh random lane.
func TestManagerStreamReopenFailureFallsThroughToNextLane(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	var mu sync.Mutex
	primaryID := ""
	primaryInferences := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			id := r.Header.Get(dashScopeSessionIDHeader)
			sessionKey := state.recordInferenceRequest(r, req)
			mu.Lock()
			if primaryID == "" {
				primaryID = id
			}
			isPrimary := id == primaryID
			if isPrimary {
				primaryInferences++
			}
			n := primaryInferences
			mu.Unlock()
			if isPrimary && n == 1 {
				// First read on the original session fails before delivery.
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				_, _ = fmt.Fprintf(w, "event:error\n:HTTP_STATUS/422\ndata:{\"code\":\"UnprocessableEntity\",\"message\":\"Failed to decrypt request payload.\"}\n\n")
				return
			}
			if isPrimary {
				// The in-place rekey's reopen fails too (slot still broken).
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
					Code:    "UnprocessableEntity",
					Message: "Failed to decrypt request payload.",
				})
				return
			}
			state.writeStreamInference(w, sessionKey, "answer")
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	h := http.Header{}
	h.Set("x-session-affinity", "conv-stream-reopen")
	completion, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
		Stream:   true,
	})
	require.NoError(t, err)
	var sb strings.Builder
	for chunk := range completion.Chunks {
		sb.WriteString(chunk.Content)
	}
	require.NoError(t, completion.Error)
	assert.Equal(t, "answer", sb.String())

	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 3, state.keyNegotiations, "initial + same-lane rekey + random escape")
	require.Len(t, state.sessionIDs, 3)
	assert.Equal(t, state.sessionIDs[0], state.sessionIDs[1], "first recovery must rekey the same session ID")
	assert.NotEqual(t, state.sessionIDs[0], state.sessionIDs[2], "second recovery must escape to a fresh random session ID")
}

// TestManagerStreamReopenFailureExhaustsBudgetAndInvalidates: every reopen
// fails recoverably, so the stream surfaces the error and the last failed
// session is dropped from the cache - the next request renegotiates instead
// of reusing a confirmed-bad key.
func TestManagerStreamReopenFailureExhaustsBudgetAndInvalidates(t *testing.T) {
	state := newHTTPRecoveryTestServer(t)
	var mu sync.Mutex
	inferences := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dashScopeGatewayHTTPRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		switch action, _ := req.Input["action"].(string); action {
		case "key_negotiation":
			state.handleKeyNegotiation(w, r, req)
		case "inference":
			_ = state.recordInferenceRequest(r, req)
			mu.Lock()
			inferences++
			n := inferences
			mu.Unlock()
			if n == 1 {
				// The initial open succeeds; the first read fails before delivery.
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				_, _ = fmt.Fprintf(w, "event:error\n:HTTP_STATUS/422\ndata:{\"code\":\"UnprocessableEntity\",\"message\":\"Failed to decrypt request payload.\"}\n\n")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(dashScopeGatewayHTTPErrorResponse{
				Code:    "UnprocessableEntity",
				Message: "Failed to decrypt request payload.",
			})
		default:
			require.FailNow(t, "unexpected action", action)
		}
	}))
	defer server.Close()

	mgr := newSessionManagerForTest(t, server.URL, state, nil)
	defer mgr.Close()

	h := http.Header{}
	h.Set("x-session-affinity", "conv-stream-exhaust")
	completion, err := mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
		Stream:   true,
	})
	require.NoError(t, err)
	for range completion.Chunks {
	}
	require.Error(t, completion.Error)

	state.mu.Lock()
	assert.Equal(t, 3, state.keyNegotiations, "initial + 2 recoveries exhaust the budget")
	state.mu.Unlock()
	assert.Equal(t, 0, cachedSessionCount(mgr, "test-model"), "confirmed-bad session must be dropped")

	// The next request must renegotiate from scratch instead of reusing a
	// cached bad session.
	_, err = mgr.Chat(context.Background(), "test-model", h, &ChatCompletionRequest{
		Messages: []Message{{Role: "user", Content: "hello"}},
		Stream:   true,
	})
	require.Error(t, err)
	state.mu.Lock()
	defer state.mu.Unlock()
	assert.Equal(t, 6, state.keyNegotiations, "second request renegotiates (initial + 2 recoveries)")
	assert.Equal(t, 0, cachedSessionCount(mgr, "test-model"))
}
