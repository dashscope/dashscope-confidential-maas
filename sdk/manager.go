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
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/pkg/tdx"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"

	"github.com/patrickmn/go-cache"
)

const (
	defaultSessionsPerModel      = 8192
	defaultSessionTTL            = 480 * time.Second
	defaultShortSessionShards    = 64
	defaultManagerRecoveryTries  = 2
	defaultManagerNegotiationTTL = 30 * time.Second
)

// SessionManagerOptions configures a SessionManager. Options is embedded for shared endpoint
// and security settings. Options.Model and Options.ReuseSession are ignored:
// the SessionManager keys state per request model and manages HTTP sessions itself.
type SessionManagerOptions struct {
	Options

	// SessionsPerModel caps concurrently cached sessions per model (LRU).
	// Default: 8192.
	SessionsPerModel int

	// APIKeyPassthrough requires a single Authorization: Bearer header on each
	// Chat call. The request key authenticates negotiation, inference and recovery;
	// Options.APIKey is ignored. Static Authorization extra headers are rejected.
	// Sessions are isolated by credential as well as model and affinity, while
	// sharing the per-model cache capacity. Disabled by default.
	APIKeyPassthrough bool

	// SessionTTL expires idle sessions. Must be lower than the server-side
	// session-key idle TTL. Default: 480s.
	SessionTTL time.Duration

	// ShortSessionShards bounds the per-model pool of cached sessions that
	// short header-less requests are spread across; each such request reuses
	// a random shard's session instead of negotiating its own. Default: 64.
	ShortSessionShards int

	// AffinityLongRequestTokens configures the threshold above which
	// ResolveAffinity derives a deterministic affinity key from the leading
	// content (approximate tokens, CJK-aware); shorter requests are routed
	// randomly. Applies only when no recognized session header is present.
	// Default: DefaultAffinityLongRequestTokens.
	AffinityLongRequestTokens int

	// AffinityHashWindowTokens sets the estimated-token budget shared by
	// tools and leading messages. Complete tools and messages through the
	// first non-system message are included even if they exceed this budget.
	// Default: DefaultAffinityHashWindowTokens.
	AffinityHashWindowTokens int
}

// Session is one negotiated gateway session. Key material is manager-owned;
// callers must not mutate or zero these fields.
type Session struct {
	ID          string
	Key         []byte
	KeyID       string
	Attestation *AttestationResult
	Model       string
	CreatedAt   time.Time
}

// SessionManager owns per-model session pools with LRU eviction and singleflight
// negotiation. Sessions are keyed by a deterministic ID derived from the
// request affinity (headers or head-hash), so the same conversation reuses
// one session (and one backend node) across requests and across LRU evictions.
type SessionManager struct {
	baseEndpoint         string
	apiKey               string
	apiKeyPassthrough    bool
	gatewayExtraHeaders  http.Header
	multimodalEncryption multimodalEncryptionMode
	httpClient           *http.Client

	verifier                     *keyNegotiationVerifier
	reportWriter                 *reportWriter
	noPromptInTransparencyReport bool
	reportWG                     sync.WaitGroup

	sessionsPerModel          int
	sessionTTL                time.Duration
	shortSessionShards        int
	affinityLongRequestTokens int
	affinityHashWindowTokens  int
	negotiationTimeout        time.Duration
	maxRetries                int

	mu     sync.Mutex
	models map[string]*modelState

	activeStreams  sync.WaitGroup
	closeMu        sync.RWMutex
	closed         bool
	streamShutdown context.Context
	cancelStreams  context.CancelFunc
}

type modelState struct {
	model    string
	route    modelRoute
	endpoint string
	cap      int
	ttl      time.Duration

	mu       sync.Mutex
	sessions map[string]*list.Element
	lru      *list.List
	inflight map[string]*negotiationCall

	// refs is protected by SessionManager.mu. It keeps the state registered
	// while a Chat that already acquired its pointer is still running.
	refs int
}

type sessionEntry struct {
	base      string
	sessionID string
	session   *Session
	expiresAt time.Time
}

type negotiationCall struct {
	sessionID string
	done      chan struct{}
	err       error
}

// NewSessionManager builds a SessionManager. The endpoint must be HTTP; WebSocket transport
// is intentionally out of scope for the manager.
func NewSessionManager(opts *SessionManagerOptions) (*SessionManager, error) {
	if opts == nil {
		return nil, fmt.Errorf("options are required")
	}
	if opts.Endpoint == "" {
		return nil, fmt.Errorf("endpoint is required")
	}
	if opts.APIKey == "" && !opts.APIKeyPassthrough {
		return nil, fmt.Errorf("missing API key: set Options.APIKey or enable SessionManagerOptions.APIKeyPassthrough")
	}
	if !isHTTPEndpoint(opts.Endpoint) {
		return nil, fmt.Errorf("manager requires an HTTP endpoint (http:// or https://)")
	}

	gatewayExtraHeaders, err := resolveGatewayExtraHeaders(opts.GatewayExtraHeaders)
	if err != nil {
		return nil, err
	}
	apiKey := opts.APIKey
	if opts.APIKeyPassthrough {
		if _, exists := gatewayExtraHeaders["Authorization"]; exists {
			return nil, fmt.Errorf("APIKeyPassthrough conflicts with static Authorization in GatewayExtraHeaders/CMAAS_GATEWAY_EXTRA_HEADERS; remove that header or disable passthrough")
		}
		apiKey = ""
	}

	ttl := opts.PubKeyCacheTTL
	if ttl == 0 {
		ttl = 12 * time.Hour
	} else if ttl < 0 {
		ttl = -1
	}

	var pubKeyCache *cache.Cache
	if ttl > 0 {
		pubKeyCache = cache.New(ttl, ttl/2)
	}

	var rw *reportWriter
	if !opts.DisableTransparencyReport {
		reportDir := opts.TransparencyReportDir
		if reportDir == "" {
			if d, err := defaultReportDir(); err == nil {
				reportDir = d
			}
		}
		if reportDir != "" {
			rw = newReportWriter(reportDir)
		}
	}

	transparencyServices, err := newTransparencyServices(&opts.Options)
	if err != nil {
		return nil, err
	}

	sessionsPerModel := opts.SessionsPerModel
	if sessionsPerModel <= 0 {
		sessionsPerModel = defaultSessionsPerModel
	}
	sessionTTL := opts.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	longRequestTokens := opts.AffinityLongRequestTokens
	if longRequestTokens <= 0 {
		longRequestTokens = DefaultAffinityLongRequestTokens
	}
	hashWindowTokens := opts.AffinityHashWindowTokens
	if hashWindowTokens <= 0 {
		hashWindowTokens = DefaultAffinityHashWindowTokens
	}
	shortSessionShards := opts.ShortSessionShards
	if shortSessionShards <= 0 {
		shortSessionShards = defaultShortSessionShards
	}

	httpClient, err := utils.NewHTTPClientWithProxy(opts.ProxyURL, time.Hour)
	if err != nil {
		return nil, err
	}
	quoteVerifier, err := tdx.NewQuoteVerifierWithProxy("", opts.ProxyURL)
	if err != nil {
		return nil, err
	}

	streamShutdown, cancelStreams := context.WithCancel(context.Background())
	multimodalEncryption := cmaasMultimodalEncV1
	if opts.UseLegacyMultimodalEncryption {
		multimodalEncryption = cmaasMultimodalEncLegacy
	}
	return &SessionManager{
		baseEndpoint:         opts.Endpoint,
		apiKey:               apiKey,
		apiKeyPassthrough:    opts.APIKeyPassthrough,
		gatewayExtraHeaders:  gatewayExtraHeaders,
		multimodalEncryption: multimodalEncryption,
		httpClient:           httpClient,
		verifier: &keyNegotiationVerifier{
			pubKeyCache: pubKeyCache,
			teeVerifiers: map[string]teeVerifier{
				"TDX": &tdxVerifier{quoteVerifier: quoteVerifier},
			},
			transparencyServices: transparencyServices,
			allowFallback:        opts.AllowAttestationFallback,
		},
		reportWriter:                 rw,
		noPromptInTransparencyReport: opts.NoPromptInTransparencyReport,
		sessionsPerModel:             sessionsPerModel,
		shortSessionShards:           shortSessionShards,
		sessionTTL:                   sessionTTL,
		affinityLongRequestTokens:    longRequestTokens,
		affinityHashWindowTokens:     hashWindowTokens,
		negotiationTimeout:           defaultManagerNegotiationTTL,
		maxRetries:                   defaultManagerRecoveryTries,
		models:                       make(map[string]*modelState),
		streamShutdown:               streamShutdown,
		cancelStreams:                cancelStreams,
	}, nil
}

// Chat resolves affinity from headers+messages, picks (or negotiates) the
// corresponding session, and performs inference with automatic recovery on
// SessionKeyUnavailable/422. The first recovery rekeys the failed session's
// own ID; later recoveries mint fresh random session IDs, so a batch of
// conflicting requests scatters across backend machines instead of staying
// pinned to a fixed backup lane.
// On failure, Chat returns a completion only when the inference response reported PTU overflow.
func (m *SessionManager) Chat(ctx context.Context, model string, headers http.Header, req *ChatCompletionRequest) (*ChatCompletion, error) {
	// Fixed-key managers own a single credential and retain the existing session
	// ID derivation. Only passthrough needs credential-scoped session identities.
	credentialScope := ""
	apiKey := m.apiKey
	if m.apiKeyPassthrough {
		var err error
		apiKey, err = requestBearerAPIKey(headers)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256([]byte(apiKey))
		credentialScope = hex.EncodeToString(digest[:]) + "\x00"
	}
	if req == nil {
		return nil, &ValidationError{Message: "request is required"}
	}
	if len(req.Messages) == 0 {
		return nil, &ValidationError{Message: "messages are required"}
	}
	if model == "" {
		return nil, &ValidationError{Message: "model is required"}
	}

	m.closeMu.RLock()
	defer m.closeMu.RUnlock()
	if m.closed {
		return nil, fmt.Errorf("manager is closed")
	}

	st, err := m.acquireModelState(model)
	if err != nil {
		return nil, err
	}
	defer m.releaseModelState(model, st)

	affinity := ResolveAffinity(headers, req.Messages, req.Tools, m.affinityLongRequestTokens, m.affinityHashWindowTokens)
	if isRandomAffinity(affinity, headers) {
		affinity = randomShortShardAffinity(m.shortSessionShards)
	}
	// The server isolates session keys by authenticated identity. Reusing a session
	// across API keys may therefore fail key lookup and trigger renegotiation.
	// Include the credential scope in passthrough mode to prevent such reuse.
	// This base also determines session IDs, so changes may affect routing.
	base := credentialScope + model + "\x00" + affinity

	completion, chatErr := st.chat(ctx, m, apiKey, base, sessionIDFromBase(base), req)
	if m.reportWriter != nil {
		if chatErr == nil && completion != nil && completion.streamDone != nil {
			m.reportWG.Add(1)
			go func() {
				defer m.reportWG.Done()
				<-completion.streamDone
				if err := writeTransparencyReport(m.reportWriter, m.verifier.teeVerifiers, model, true, m.noPromptInTransparencyReport, req, completion, completion.Error); err != nil {
					log.Printf("[WARN] failed to write transparency report: %v", err)
				}
			}()
		} else {
			if err := writeTransparencyReport(m.reportWriter, m.verifier.teeVerifiers, model, true, m.noPromptInTransparencyReport, req, completion, chatErr); err != nil {
				log.Printf("[WARN] failed to write transparency report: %v", err)
			}
		}
	}
	if chatErr != nil && (completion == nil || !completion.PTUOverflow) {
		return nil, chatErr
	}
	return completion, chatErr
}

// requestBearerAPIKey parses the authorization envelope, not the API key format.
// Keys are opaque; only HTTP header safety and unambiguous framing are checked.
func requestBearerAPIKey(headers http.Header) (string, error) {
	var values []string
	for name, entries := range headers {
		if strings.EqualFold(name, "Authorization") {
			values = append(values, entries...)
		}
	}
	if len(values) == 1 && utils.ValidateExtraHeaders(http.Header{"Authorization": values}) == nil {
		scheme, apiKey, found := strings.Cut(values[0], " ")
		apiKey = strings.TrimLeft(apiKey, " ") // Spaces after the scheme are envelope separators.
		// Reject boundary whitespace rather than silently changing a credential
		// when HTTP intermediaries or serialization trim header values.
		if found && strings.EqualFold(scheme, "Bearer") && apiKey != "" && strings.Trim(apiKey, " \t") == apiKey {
			return apiKey, nil
		}
	}
	return "", &APIError{
		StatusCode: http.StatusUnauthorized,
		Code:       "invalid_api_key",
		Message:    "APIKeyPassthrough requires one valid Authorization: Bearer <API_KEY> header",
	}
}

// Models returns the sorted list of models with per-model state (i.e. that
// have received at least one request).
func (m *SessionManager) Models() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.models))
	for k := range m.models {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Close rejects new requests, cancels in-flight streams, waits for them to
// finish, then drops all cached sessions (zeroing key material) and closes
// the transparency report writer.
func (m *SessionManager) Close() error {
	if m.cancelStreams != nil {
		m.cancelStreams()
	}

	// Acquiring the write lock also waits for in-flight Chats (read-lock
	// holders) to finish registering their streams, so the Wait below cannot
	// miss a stream that is starting but has not called Add yet.
	m.closeMu.Lock()
	if m.closed {
		m.closeMu.Unlock()
		return nil
	}
	m.closed = true
	m.closeMu.Unlock()

	m.activeStreams.Wait()
	if m.httpClient != nil && m.httpClient.Transport != nil {
		m.httpClient.CloseIdleConnections()
	}

	m.mu.Lock()
	for _, st := range m.models {
		st.mu.Lock()
		for _, el := range st.sessions {
			e := el.Value.(*sessionEntry)
			if e.session != nil {
				clear(e.session.Key)
				e.session.Key = nil
			}
		}
		st.sessions = make(map[string]*list.Element)
		st.lru.Init()
		st.mu.Unlock()
	}
	m.models = make(map[string]*modelState)
	m.mu.Unlock()

	m.reportWG.Wait()
	if m.reportWriter != nil {
		return m.reportWriter.Close()
	}
	return nil
}

func (m *SessionManager) acquireModelState(model string) (*modelState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.models[model]; ok {
		st.refs++
		return st, nil
	}
	route := routeForModel(model)
	endpoint, err := httpEndpointForRoute(m.baseEndpoint, route)
	if err != nil {
		return nil, fmt.Errorf("invalid HTTP endpoint for model %q: %w", model, err)
	}
	st := &modelState{
		model:    model,
		route:    route,
		endpoint: endpoint,
		cap:      m.sessionsPerModel,
		ttl:      m.sessionTTL,
		sessions: make(map[string]*list.Element),
		lru:      list.New(),
		inflight: make(map[string]*negotiationCall),
		refs:     1,
	}
	m.models[model] = st
	return st, nil
}

func (m *SessionManager) releaseModelState(model string, st *modelState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.models[model] != st {
		return
	}
	st.refs--
	if st.refs != 0 {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.sessions) == 0 && len(st.inflight) == 0 {
		delete(m.models, model)
	}
}

func (m *SessionManager) retainModelState(st *modelState) {
	m.mu.Lock()
	st.refs++
	m.mu.Unlock()
}

func (m *SessionManager) streamContext(parent context.Context) (context.Context, func()) {
	streamCtx, cancel := context.WithCancel(parent)
	if m.streamShutdown == nil {
		return streamCtx, cancel
	}
	stopShutdown := context.AfterFunc(m.streamShutdown, cancel)
	return streamCtx, func() {
		stopShutdown()
		cancel()
	}
}

func (st *modelState) sessionForRequest(ctx context.Context, m *SessionManager, apiKey, base, sessionID string) (*Session, error) {
	st.mu.Lock()
	if e := st.lookupLocked(base); e != nil {
		s := e.session
		st.mu.Unlock()
		return s, nil
	}
	st.mu.Unlock()
	return st.negotiateFor(ctx, m, apiKey, base, sessionID, true, nil, nil)
}

// negotiateFor serializes negotiations for one logical session. A waiter
// rechecks the cache after the current negotiation completes, so a late initial
// request cannot overwrite an in-progress recovery with an older lane.
func (st *modelState) negotiateFor(ctx context.Context, m *SessionManager, apiKey, base, target string, anySession bool, failed *Session, padToBytes *int) (*Session, error) {
	for {
		st.mu.Lock()
		if e := st.lookupLocked(base); e != nil && e.session != failed {
			// Initial requests accept either lane. During first-stage recovery,
			// any replacement of failed is newer; the second stage still requires
			// the requested escape lane.
			firstRecovery := failed != nil && target == failed.ID
			if anySession || e.sessionID == target || firstRecovery {
				s := e.session
				st.mu.Unlock()
				return s, nil
			}
		}
		if failed != nil {
			st.invalidateIfStillLocked(base, failed)
		}
		if call := st.inflight[base]; call != nil {
			st.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-call.done:
				if call.err != nil {
					// The base-level gate serializes different escape targets, but an
					// error for one random target says nothing about another target.
					if call.sessionID != target {
						continue
					}
					leaderCanceled := errors.Is(call.err, context.Canceled) || errors.Is(call.err, context.DeadlineExceeded)
					if ctx.Err() == nil && leaderCanceled {
						continue
					}
					return nil, call.err
				}
				continue
			}
		}
		call := &negotiationCall{sessionID: target, done: make(chan struct{})}
		st.inflight[base] = call
		st.mu.Unlock()

		session, err := m.negotiate(ctx, st, apiKey, target, padToBytes)

		st.mu.Lock()
		delete(st.inflight, base)
		if err == nil {
			st.storeLocked(base, target, session)
		}
		call.err = err
		close(call.done)
		st.mu.Unlock()
		return session, err
	}
}

// refreshSession recovers the failed session by negotiating target. Cache
// validation, invalidation, and registering the next negotiation happen under
// one lock in negotiateFor, leaving no cache gap for a late initial request.
func (st *modelState) refreshSession(ctx context.Context, m *SessionManager, apiKey, base, target string, failed *Session, cause error, overflowedRequestBytes int, alreadyPadded *bool) (*Session, error) {
	var padToBytes *int
	if overflowedRequestBytes > 0 && !*alreadyPadded {
		apiErr := apiErrorFrom(cause)
		if apiErr != nil && apiErr.StatusCode == http.StatusUnprocessableEntity && apiErr.Code == sessionKeyUnavailableCode {
			padToBytes = &overflowedRequestBytes
		}
	}
	session, err := st.negotiateFor(ctx, m, apiKey, base, target, false, failed, padToBytes)
	if padToBytes != nil && *padToBytes == 0 {
		*alreadyPadded = true
	}
	return session, err
}

func (st *modelState) lookupLocked(base string) *sessionEntry {
	el, ok := st.sessions[base]
	if !ok {
		return nil
	}
	e := el.Value.(*sessionEntry)
	if time.Now().After(e.expiresAt) {
		delete(st.sessions, base)
		st.lru.Remove(el)
		return nil
	}
	// Sliding idle TTL: a hit means the session is actively used, so extend
	// its lifetime. Only sessions idle for the full TTL expire.
	e.expiresAt = time.Now().Add(st.ttl)
	st.lru.MoveToFront(el)
	return e
}

// storeLocked caches the completed negotiation for this logical session.
func (st *modelState) storeLocked(base, sessionID string, s *Session) {
	if el, ok := st.sessions[base]; ok {
		e := el.Value.(*sessionEntry)
		e.sessionID = sessionID
		e.session = s
		e.expiresAt = time.Now().Add(st.ttl)
		st.lru.MoveToFront(el)
		return
	}
	e := &sessionEntry{base: base, sessionID: sessionID, session: s, expiresAt: time.Now().Add(st.ttl)}
	el := st.lru.PushFront(e)
	st.sessions[base] = el
	for len(st.sessions) > st.cap {
		back := st.lru.Back()
		if back == nil {
			break
		}
		be := back.Value.(*sessionEntry)
		delete(st.sessions, be.base)
		st.lru.Remove(back)
	}
}

// invalidateIfStill removes the cached session only when it is still the
// given one, so a concurrent recovery's fresher session is never dropped.
func (st *modelState) invalidateIfStill(base string, session *Session) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.invalidateIfStillLocked(base, session)
}

func (st *modelState) invalidateIfStillLocked(base string, session *Session) {
	if el, ok := st.sessions[base]; ok {
		if e := el.Value.(*sessionEntry); e.session == session {
			delete(st.sessions, base)
			st.lru.Remove(el)
		}
	}
}

// negotiate performs exactly one key negotiation for sessionID. It never
// retries session-level failures itself: the inference loops own the
// recovery budget and decide whether to rekey in place or switch lanes
// to a new session ID, so retries are not multiplied across layers.
func (m *SessionManager) negotiate(ctx context.Context, st *modelState, apiKey, sessionID string, padToBytes *int) (*Session, error) {
	debugf("manager key negotiation started model=%q session_id_hash=%q", st.model, shortSessionID(sessionID))
	session, err := m.negotiateOnce(ctx, st, apiKey, sessionID, padToBytes)
	if err != nil {
		debugf("manager key negotiation failed model=%q session_id_hash=%q error=%v", st.model, shortSessionID(sessionID), err)
	}
	return session, err
}

func (m *SessionManager) negotiateOnce(ctx context.Context, st *modelState, apiKey, sessionID string, padToBytes *int) (*Session, error) {
	keyNegReq, clientPrivKey, clientPubKey, err := buildKeyNegotiationRequest(st.route, st.model, padToBytes)
	if err != nil {
		return nil, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, m.negotiationTimeout)
	defer cancel()
	resp, _, err := postDashScopeHTTP(requestCtx, m.httpClient, st.endpoint, apiKey, sessionID, m.gatewayExtraHeaders, dashScopeGatewayRequestFromMessage(keyNegReq))
	if err != nil {
		return nil, err
	}
	sessionKey, result, output, err := m.verifier.finishKeyNegotiation(clientPrivKey, clientPubKey, resp.Output)
	if err != nil {
		return nil, withRequestID(err, resp.RequestID)
	}
	if output.SessionKeyID == "" {
		clear(sessionKey)
		return nil, withRequestID(fmt.Errorf("missing session_key_id in key negotiation response"), resp.RequestID)
	}
	debugf("manager key negotiation completed model=%q session_id_hash=%q session_key_id_hash=%q request_id=%q", st.model, shortSessionID(sessionID), shortSessionID(output.SessionKeyID), resp.RequestID)
	return &Session{
		ID:          sessionID,
		Key:         sessionKey,
		KeyID:       output.SessionKeyID,
		Attestation: result,
		Model:       st.model,
		CreatedAt:   time.Now(),
	}, nil
}

func sessionIDFromBase(base string) string {
	sum := sha256.Sum256([]byte(base))
	return "cmaas-" + hex.EncodeToString(sum[:])[:24]
}

// recoveryTarget picks the wire session ID for the n-th recovery of one
// request: recovery 0 rekeys the failed session's own ID (a fresh key on the
// same slot fixes the common expired-key 422 without moving the request);
// later recoveries mint a fresh random session ID, so a conflicting batch
// scatters across backend machines instead of hopping between fixed lanes as
// one herd.
func recoveryTarget(base string, failed *Session, recovery int) string {
	if recovery == 0 {
		return failed.ID
	}
	return randomSessionID()
}

// randomSessionID returns a fresh random wire session ID in the standard
// "cmaas-" format. The gateway routes by session ID, so random IDs scatter
// conflicting requests over the fleet. Recoveries deliberately do not merge:
// merging would keep the whole conflicting batch on one machine.
func randomSessionID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is exceptional; fall back to a time-derived ID
		// so recovery still leaves the failed lane.
		sum := sha256.Sum256([]byte(fmt.Sprintf("cmaas-rand-fallback-%d", time.Now().UnixNano())))
		return "cmaas-" + hex.EncodeToString(sum[:])[:24]
	}
	return "cmaas-" + hex.EncodeToString(b[:])
}
