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

package tdx

import (
	"bytes"
	"encoding/pem"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCollateralProxyIsolation verifies independent proxy routes fetch and cache collateral separately.
func TestCollateralProxyIsolation(t *testing.T) {
	_, quote := loadTestQuote(t, "tdx_quote_4.dat")
	collateral := loadTestCollateral(t, quote, true)
	var originCount atomic.Int32
	origin := newCollateralTestServer(collateral, &originCount)
	defer origin.Close()
	target, err := url.Parse(origin.URL)
	require.NoError(t, err)
	reverse := httputil.NewSingleHostReverseProxy(target)
	var proxyCounts [2]atomic.Int32
	providers := make([]*CollateralProvider, 2)
	for index := range providers {
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "pccs.invalid", r.URL.Host)
			proxyCounts[index].Add(1)
			reverse.ServeHTTP(w, r)
		}))
		defer proxy.Close()
		verifier, err := NewQuoteVerifierWithProxy("http://pccs.invalid", proxy.URL)
		require.NoError(t, err)
		providers[index] = verifier.collateralProvider.(*CollateralProvider)
		assert.NotSame(t, NewQuoteVerifier("http://pccs.invalid").collateralProvider, providers[index])
		providers[index].SetRetryPolicy(0, 0)
		defer providers[index].httpClient.CloseIdleConnections()
		same, err := NewQuoteVerifierWithProxy("http://pccs.invalid/sgx/certification/v4/", proxy.URL)
		require.NoError(t, err)
		assert.Same(t, providers[index], same.collateralProvider)
		parsed, err := url.Parse(proxy.URL)
		require.NoError(t, err)
		parsed.User = url.UserPassword("other-user", "secret")
		otherCredentials, err := NewQuoteVerifierWithProxy("http://pccs.invalid", parsed.String())
		require.NoError(t, err)
		assert.NotSame(t, providers[index], otherCredentials.collateralProvider)
	}
	assert.NotSame(t, providers[0], providers[1])
	var wg sync.WaitGroup
	for _, provider := range providers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var first *Collateral
			for i := 0; i < 2; i++ {
				result, err := provider.GetCollateral(quote)
				if assert.NoError(t, err) {
					assert.Equal(t, collateral.TcbInfo, result.TcbInfo)
					assert.Equal(t, collateral.QeIdentity, result.QeIdentity)
					if i == 0 {
						first = result
					} else {
						assert.Same(t, first, result)
					}
				}
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(4), proxyCounts[0].Load())
	assert.Equal(t, int32(4), proxyCounts[1].Load())
	assert.Equal(t, int32(8), originCount.Load())
	_, err = NewQuoteVerifierWithProxy("http://pccs.invalid", "http://user:secret@%zz")
	require.ErrorContains(t, err, "ProxyURL")
	assert.NotContains(t, err.Error(), "secret")
}

func newCollateralTestServer(collateral *Collateral, requestCount *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		requestCount.Add(1)
		writeCollateralTestResponse(w, request, collateral)
	}))
}

func writeCollateralTestResponse(w http.ResponseWriter, request *http.Request, collateral *Collateral) {
	switch request.URL.Path {
	case "/sgx/certification/v4/pckcrl":
		w.Header().Set("SGX-PCK-CRL-Issuer-Chain", url.QueryEscape(string(collateral.PckCrlIssuerChain)))
		_, _ = w.Write(collateral.PckCrl)
	case "/sgx/certification/v4/rootcacrl":
		_, _ = w.Write(collateral.RootCaCrl)
	case "/tdx/certification/v4/tcb":
		w.Header().Set("TCB-Info-Issuer-Chain", url.QueryEscape(string(collateral.TcbInfoIssuerChain)))
		_, _ = w.Write(collateral.TcbInfo)
	case "/tdx/certification/v4/qe/identity":
		w.Header().Set("SGX-Enclave-Identity-Issuer-Chain", url.QueryEscape(string(collateral.QeIdentityIssuerChain)))
		_, _ = w.Write(collateral.QeIdentity)
	default:
		http.NotFound(w, request)
	}
}

type synchronizedBuffer struct {
	mutex sync.Mutex
	bytes.Buffer
}

func (buffer *synchronizedBuffer) Write(data []byte) (int, error) {
	buffer.mutex.Lock()
	defer buffer.mutex.Unlock()
	return buffer.Buffer.Write(data)
}

func (buffer *synchronizedBuffer) String() string {
	buffer.mutex.Lock()
	defer buffer.mutex.Unlock()
	return buffer.Buffer.String()
}

// TestCollateralProviderDefaults verifies the default cache and retry settings.
func TestCollateralProviderDefaults(t *testing.T) {
	provider := NewCollateralProvider("")
	assert.Equal(t, 3*24*time.Hour, provider.cacheTTL)
	assert.Equal(t, 2, provider.retryTimes)
	assert.Equal(t, 500*time.Millisecond, provider.retryDelay)
}

// TestCollateralProviderUsesPCCSExtraHeaders verifies process-level PCCS headers are parsed and sent.
func TestCollateralProviderUsesPCCSExtraHeaders(t *testing.T) {
	t.Setenv(pccsExtraHeadersEnv, "Authorization=Bearer pccs-token,X-Scope=read%2Cwrite")
	requestHeaders := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestHeaders <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	provider := NewCollateralProvider(server.URL)
	t.Setenv(pccsExtraHeadersEnv, "Authorization=Bearer changed-token")
	response, err := provider.httpGetWithRetry(server.URL)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	headers := <-requestHeaders
	assert.Equal(t, "Bearer pccs-token", headers.Get("Authorization"))
	assert.Equal(t, "read,write", headers.Get("X-Scope"))
}

// TestCollateralProviderRejectsInvalidPCCSExtraHeaders verifies malformed credentials are not ignored or logged in errors.
func TestCollateralProviderRejectsInvalidPCCSExtraHeaders(t *testing.T) {
	t.Setenv(pccsExtraHeadersEnv, "Authorization=top-secret%zz")
	provider := NewCollateralProvider("https://example.com")

	response, err := provider.httpGetWithRetry("https://example.com")
	require.Error(t, err)
	assert.Nil(t, response)
	assert.ErrorContains(t, err, pccsExtraHeadersEnv)
	assert.NotContains(t, err.Error(), "top-secret")
}

// TestCollateralProviderRejectsInvalidRequestURL verifies malformed PCCS request URLs fail before network access.
func TestCollateralProviderRejectsInvalidRequestURL(t *testing.T) {
	t.Setenv(pccsExtraHeadersEnv, "")
	provider := NewCollateralProvider("https://example.com")

	response, err := provider.httpGetWithRetry("://invalid")
	require.Error(t, err)
	assert.Nil(t, response)
	assert.ErrorContains(t, err, "failed to create PCCS request")
}

// TestCollateralProviderURLSelection verifies explicit, environment, and Intel PCS URL handling.
func TestCollateralProviderURLSelection(t *testing.T) {
	t.Run("EnvironmentURL", func(t *testing.T) {
		t.Setenv(pccsURLEnv, "https://example.com/")

		provider := NewCollateralProvider("")

		assert.Equal(t, "https://example.com/sgx/certification/v4/", provider.pccsURL)
	})

	t.Run("ExplicitURLOverridesEnvironment", func(t *testing.T) {
		t.Setenv(pccsURLEnv, "https://environment.example.com")

		provider := NewCollateralProvider("https://explicit.example.com")

		assert.Equal(t, "https://explicit.example.com/sgx/certification/v4/", provider.pccsURL)
	})

	t.Run("CompleteV4URLIsNotDuplicated", func(t *testing.T) {
		provider := NewCollateralProvider("https://example.com/sgx/certification/v4/")

		assert.Equal(t, "https://example.com/sgx/certification/v4/", provider.pccsURL)
	})

	t.Run("IntelPCSURL", func(t *testing.T) {
		provider := NewCollateralProvider("https://api.trustedservices.intel.com")

		assert.Equal(t, "https://api.trustedservices.intel.com/sgx/certification/v4/", provider.pccsURL)
	})

	t.Run("WhitespaceOnlyExplicitURLUsesEnvironment", func(t *testing.T) {
		t.Setenv(pccsURLEnv, " https://environment.example.com/ ")

		provider := NewCollateralProvider("   ")

		assert.Equal(t, "https://environment.example.com/sgx/certification/v4/", provider.pccsURL)
	})

	t.Run("QCNLConfigURL", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "sgx_default_qcnl.conf")
		require.NoError(t, os.WriteFile(configPath, []byte("USE_SECURE_CERT=TRUE\nPCCS_URL= https://qcnl.example.com/sgx/certification/v4/ \n"), 0o600))
		previousConfigPath := qcnlConfigPath
		qcnlConfigPath = configPath
		t.Cleanup(func() { qcnlConfigPath = previousConfigPath })
		t.Setenv(pccsURLEnv, "")

		provider := NewCollateralProvider("")

		assert.Equal(t, "https://qcnl.example.com/sgx/certification/v4/", provider.pccsURL)
	})

	t.Run("DefaultURL", func(t *testing.T) {
		previousConfigPath := qcnlConfigPath
		qcnlConfigPath = filepath.Join(t.TempDir(), "missing-qcnl.conf")
		t.Cleanup(func() { qcnlConfigPath = previousConfigPath })
		t.Setenv(pccsURLEnv, "")

		provider := NewCollateralProvider("")

		assert.Equal(t, defaultPCCSURL, provider.pccsURL)
	})

	t.Run("IntelPCSRootCACRLDistributionPoint", func(t *testing.T) {
		issuerChain, err := os.ReadFile("testdata/collateral/pck_crl_issuer_chain.pem")
		require.NoError(t, err)

		chain, err := ParseCertChain(issuerChain)
		require.NoError(t, err)
		require.NotNil(t, chain.RootCA)
		assert.Equal(t, []string{"https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"}, chain.RootCA.CRLDistributionPoints)
	})

	t.Run("IntelPCSInvalidIssuerChain", func(t *testing.T) {
		provider := NewCollateralProvider("https://api.trustedservices.intel.com")

		_, err := provider.getRootCaCrl("invalid issuer chain")

		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse PCK CRL issuer chain")
	})

	t.Run("PCCSRootCACRL", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			assert.Equal(t, "/sgx/certification/v4/rootcacrl", request.URL.Path)
			_, err := w.Write([]byte("root-ca-crl"))
			assert.NoError(t, err)
		}))
		defer server.Close()

		provider := NewCollateralProvider(server.URL)

		rootCACRL, err := provider.getRootCaCrl("")

		require.NoError(t, err)
		assert.Equal(t, "root-ca-crl", rootCACRL)
	})
}

// TestQuoteVerifiersShareProviders verifies process-wide sharing is scoped by normalized PCCS URL.
func TestQuoteVerifiersShareProviders(t *testing.T) {
	first := NewQuoteVerifier("https://shared.example.com")
	second := NewQuoteVerifier("https://shared.example.com/sgx/certification/v4/")
	other := NewQuoteVerifier("https://other.example.com")
	defaultProxy, err := NewQuoteVerifierWithProxy("https://shared.example.com/sgx/certification/v4/", "")
	require.NoError(t, err)

	firstProvider, ok := first.collateralProvider.(*CollateralProvider)
	require.True(t, ok)
	secondProvider, ok := second.collateralProvider.(*CollateralProvider)
	require.True(t, ok)
	otherProvider, ok := other.collateralProvider.(*CollateralProvider)
	require.True(t, ok)

	assert.Same(t, firstProvider, secondProvider)
	assert.Same(t, firstProvider, defaultProxy.collateralProvider)
	assert.Nil(t, firstProvider.httpClient.Transport)
	assert.NotSame(t, firstProvider, otherProvider)
	assert.NotSame(t, NewCollateralProvider("https://shared.example.com"), NewCollateralProvider("https://shared.example.com"))
}

// TestCollateralFreshCacheHitDoesNotFetch verifies a fresh cache entry avoids every PCCS request.
func TestCollateralFreshCacheHitDoesNotFetch(t *testing.T) {
	_, quote := loadTestQuote(t, "tdx_quote_4.dat")
	servedCollateral := loadTestCollateral(t, quote, true)
	var requestCount atomic.Int32

	server := newCollateralTestServer(servedCollateral, &requestCount)
	defer server.Close()

	provider := NewCollateralProvider(server.URL)
	provider.SetRetryPolicy(0, 0)
	first, err := provider.GetCollateral(quote)
	require.NoError(t, err)
	second, err := provider.GetCollateral(quote)
	require.NoError(t, err)

	assert.Same(t, first, second)
	assert.Equal(t, int32(4), requestCount.Load())
}

// TestCollateralCacheConcurrentRefresh verifies one fetch per key on concurrent cache misses and expiry.
func TestCollateralCacheConcurrentRefresh(t *testing.T) {
	_, quote := loadTestQuote(t, "tdx_quote_4.dat")
	servedCollateral := loadTestCollateral(t, quote, true)
	var requestCount atomic.Int32

	server := newCollateralTestServer(servedCollateral, &requestCount)
	defer server.Close()

	provider := NewCollateralProvider(server.URL)
	provider.SetRetryPolicy(0, 0)

	getConcurrently := func() ([]*Collateral, []error) {
		const callers = 16
		collaterals := make([]*Collateral, callers)
		errors := make([]error, callers)
		start := make(chan struct{})
		var waitGroup sync.WaitGroup
		waitGroup.Add(callers)
		for index := 0; index < callers; index++ {
			go func() {
				defer waitGroup.Done()
				<-start
				collaterals[index], errors[index] = provider.GetCollateral(quote)
			}()
		}
		close(start)
		waitGroup.Wait()
		return collaterals, errors
	}

	firstResults, firstErrors := getConcurrently()
	for index := range firstResults {
		require.NoError(t, firstErrors[index])
		assert.Same(t, firstResults[0], firstResults[index])
	}
	assert.Equal(t, int32(4), requestCount.Load())

	cacheKey, err := provider.generateCacheKey(quote)
	require.NoError(t, err)
	provider.mutex.Lock()
	entry, exists := provider.cache.Peek(cacheKey)
	require.True(t, exists)
	entry.ExpiresAt = time.Now().Add(-time.Second)
	provider.mutex.Unlock()
	staleResults, staleErrors := getConcurrently()
	for index := range staleResults {
		require.NoError(t, staleErrors[index])
		assert.Same(t, firstResults[0], staleResults[index])
	}
	require.Eventually(t, func() bool {
		provider.mutex.Lock()
		defer provider.mutex.Unlock()
		_, refreshing := provider.inflight[cacheKey]
		return !refreshing && requestCount.Load() == 8
	}, time.Second, 10*time.Millisecond)

	provider.mutex.Lock()
	entry, exists = provider.cache.Peek(cacheKey)
	require.True(t, exists)
	refreshed := entry.Collateral
	nextRefresh := entry.ExpiresAt
	provider.mutex.Unlock()
	assert.NotSame(t, firstResults[0], refreshed)
	assert.WithinDuration(t, time.Now().Add(provider.cacheTTL), nextRefresh, time.Second)
}

// TestCollateralStaleHitDoesNotWaitForRefresh verifies slow refreshes do not delay cache hits.
func TestCollateralStaleHitDoesNotWaitForRefresh(t *testing.T) {
	_, quote := loadTestQuote(t, "tdx_quote_4.dat")
	servedCollateral := loadTestCollateral(t, quote, true)
	var requestCount atomic.Int32
	var blockRefresh atomic.Bool
	refreshStarted := make(chan struct{})
	releaseRefresh := make(chan struct{})
	var startOnce sync.Once

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		requestCount.Add(1)
		if blockRefresh.Load() && request.URL.Path == "/sgx/certification/v4/pckcrl" {
			startOnce.Do(func() { close(refreshStarted) })
			<-releaseRefresh
		}
		writeCollateralTestResponse(w, request, servedCollateral)
	}))
	defer server.Close()

	provider := NewCollateralProvider(server.URL)
	provider.SetRetryPolicy(0, 0)
	first, err := provider.GetCollateral(quote)
	require.NoError(t, err)
	cacheKey, err := provider.generateCacheKey(quote)
	require.NoError(t, err)
	provider.mutex.Lock()
	entry, exists := provider.cache.Peek(cacheKey)
	require.True(t, exists)
	entry.ExpiresAt = time.Now().Add(-time.Second)
	provider.mutex.Unlock()
	blockRefresh.Store(true)

	startedAt := time.Now()
	stale, err := provider.GetCollateral(quote)
	require.NoError(t, err)
	assert.Same(t, first, stale)
	assert.Less(t, time.Since(startedAt), 100*time.Millisecond)

	select {
	case <-refreshStarted:
	case <-time.After(time.Second):
		require.Fail(t, "background refresh did not start")
	}
	for index := 0; index < 8; index++ {
		cached, getErr := provider.GetCollateral(quote)
		require.NoError(t, getErr)
		assert.Same(t, first, cached)
	}
	assert.Equal(t, int32(5), requestCount.Load())

	close(releaseRefresh)
	require.Eventually(t, func() bool {
		provider.mutex.Lock()
		defer provider.mutex.Unlock()
		_, refreshing := provider.inflight[cacheKey]
		return !refreshing && requestCount.Load() == 8
	}, time.Second, 10*time.Millisecond)
}

// TestCollateralBackgroundRefreshUsesQuoteSnapshot verifies refresh does not retain caller-owned quote data.
func TestCollateralBackgroundRefreshUsesQuoteSnapshot(t *testing.T) {
	_, quote := loadTestQuote(t, "tdx_quote_4.dat")
	servedCollateral := loadTestCollateral(t, quote, true)
	var blockRefresh atomic.Bool
	refreshStarted := make(chan struct{})
	releaseRefresh := make(chan struct{})
	var startOnce sync.Once
	var pathsMutex sync.Mutex
	var paths []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		pathsMutex.Lock()
		paths = append(paths, request.URL.Path)
		pathsMutex.Unlock()
		if blockRefresh.Load() && request.URL.Path == "/sgx/certification/v4/pckcrl" {
			startOnce.Do(func() { close(refreshStarted) })
			<-releaseRefresh
		}
		writeCollateralTestResponse(w, request, servedCollateral)
	}))
	defer server.Close()

	provider := NewCollateralProvider(server.URL)
	provider.SetRetryPolicy(0, 0)
	_, err := provider.GetCollateral(quote)
	require.NoError(t, err)
	cacheKey, err := provider.generateCacheKey(quote)
	require.NoError(t, err)
	provider.mutex.Lock()
	entry, exists := provider.cache.Peek(cacheKey)
	require.True(t, exists)
	entry.ExpiresAt = time.Now().Add(-time.Second)
	provider.mutex.Unlock()
	blockRefresh.Store(true)

	_, err = provider.GetCollateral(quote)
	require.NoError(t, err)
	select {
	case <-refreshStarted:
	case <-time.After(time.Second):
		require.Fail(t, "background refresh did not start")
	}

	quote.Header.TeeType = TEE_TYPE_SGX
	close(releaseRefresh)
	require.Eventually(t, func() bool {
		provider.mutex.Lock()
		defer provider.mutex.Unlock()
		_, refreshing := provider.inflight[cacheKey]
		return !refreshing
	}, time.Second, 10*time.Millisecond)

	pathsMutex.Lock()
	defer pathsMutex.Unlock()
	assert.Contains(t, paths, "/tdx/certification/v4/tcb")
	assert.Contains(t, paths, "/tdx/certification/v4/qe/identity")
	assert.NotContains(t, paths, "/sgx/certification/v4/tcb")
	assert.NotContains(t, paths, "/sgx/certification/v4/qe/identity")
}

// TestCollateralRefreshFailureUsesCooldown verifies stale collateral survives refresh failure without request storms.
func TestCollateralRefreshFailureUsesCooldown(t *testing.T) {
	_, quote := loadTestQuote(t, "tdx_quote_4.dat")
	servedCollateral := loadTestCollateral(t, quote, true)
	var requestCount atomic.Int32
	var failRequests atomic.Bool
	var logs synchronizedBuffer
	previousLogOutput := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previousLogOutput) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		requestCount.Add(1)
		if failRequests.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		writeCollateralTestResponse(w, request, servedCollateral)
	}))
	defer server.Close()

	provider := NewCollateralProvider(server.URL)
	provider.SetRetryPolicy(0, 0)
	first, err := provider.GetCollateral(quote)
	require.NoError(t, err)
	cacheKey, err := provider.generateCacheKey(quote)
	require.NoError(t, err)
	provider.mutex.Lock()
	entry, exists := provider.cache.Peek(cacheKey)
	require.True(t, exists)
	entry.ExpiresAt = time.Now().Add(-time.Second)
	provider.mutex.Unlock()
	failRequests.Store(true)

	stale, err := provider.GetCollateral(quote)
	require.NoError(t, err)
	assert.Same(t, first, stale)
	require.Eventually(t, func() bool {
		provider.mutex.Lock()
		defer provider.mutex.Unlock()
		_, refreshing := provider.inflight[cacheKey]
		return !refreshing && requestCount.Load() == 5
	}, time.Second, 10*time.Millisecond)

	provider.mutex.Lock()
	entry, exists = provider.cache.Peek(cacheKey)
	require.True(t, exists)
	nextRefresh := entry.ExpiresAt
	provider.mutex.Unlock()
	assert.WithinDuration(t, time.Now().Add(refreshFailureRetryDelay), nextRefresh, time.Second)

	stale, err = provider.GetCollateral(quote)
	require.NoError(t, err)
	assert.Same(t, first, stale)
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, int32(5), requestCount.Load())
	require.Eventually(t, func() bool {
		return strings.Count(logs.String(), "collateral refresh failed") == 1
	}, time.Second, 10*time.Millisecond)
	assert.NotContains(t, logs.String(), server.URL)
	assert.NotContains(t, strings.ToLower(logs.String()), "fmspc")
}

// TestCollateralColdMissFailure verifies PCCS failure still fails when no cached collateral exists.
func TestCollateralColdMissFailure(t *testing.T) {
	_, quote := loadTestQuote(t, "tdx_quote_4.dat")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	provider := NewCollateralProvider(server.URL)
	provider.SetRetryPolicy(0, 0)
	collateral, err := provider.GetCollateral(quote)

	require.Error(t, err)
	assert.Nil(t, collateral)
}

// TestCollateralDifferentKeysFetchConcurrently verifies one slow key does not serialize another key.
func TestCollateralDifferentKeysFetchConcurrently(t *testing.T) {
	_, firstQuote := loadTestQuote(t, "tdx_quote_4.dat")
	_, secondQuote := loadTestQuote(t, "tdx_quote_5.dat")
	servedCollateral := loadTestCollateral(t, firstQuote, true)
	providerForKeys := NewCollateralProvider("https://keys.example.com")
	firstKey, err := providerForKeys.generateCacheKey(firstQuote)
	require.NoError(t, err)
	secondKey, err := providerForKeys.generateCacheKey(secondQuote)
	require.NoError(t, err)
	require.NotEqual(t, firstKey, secondKey)

	var pckRequests atomic.Int32
	bothPCKRequestsStarted := make(chan struct{})
	releaseRequests := make(chan struct{})
	var startOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/sgx/certification/v4/pckcrl" {
			if pckRequests.Add(1) == 2 {
				startOnce.Do(func() { close(bothPCKRequestsStarted) })
			}
			<-releaseRequests
		}
		writeCollateralTestResponse(w, request, servedCollateral)
	}))
	defer server.Close()

	provider := NewCollateralProvider(server.URL)
	provider.SetRetryPolicy(0, 0)
	errors := make(chan error, 2)
	go func() {
		_, getErr := provider.GetCollateral(firstQuote)
		errors <- getErr
	}()
	go func() {
		_, getErr := provider.GetCollateral(secondQuote)
		errors <- getErr
	}()

	select {
	case <-bothPCKRequestsStarted:
		close(releaseRequests)
	case <-time.After(time.Second):
		close(releaseRequests)
		require.Fail(t, "different cache keys were fetched serially")
	}
	require.NoError(t, <-errors)
	require.NoError(t, <-errors)
}

// TestCollateralDifferentKeysRefreshConcurrently verifies background refreshes for distinct keys do not serialize.
func TestCollateralDifferentKeysRefreshConcurrently(t *testing.T) {
	_, firstQuote := loadTestQuote(t, "tdx_quote_4.dat")
	_, secondQuote := loadTestQuote(t, "tdx_quote_5.dat")
	servedCollateral := loadTestCollateral(t, firstQuote, true)
	var blockRefresh atomic.Bool
	var refreshPCKRequests atomic.Int32
	bothRefreshesStarted := make(chan struct{})
	releaseRefreshes := make(chan struct{})
	var startOnce sync.Once

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if blockRefresh.Load() && request.URL.Path == "/sgx/certification/v4/pckcrl" {
			if refreshPCKRequests.Add(1) == 2 {
				startOnce.Do(func() { close(bothRefreshesStarted) })
			}
			<-releaseRefreshes
		}
		writeCollateralTestResponse(w, request, servedCollateral)
	}))
	defer server.Close()

	provider := NewCollateralProvider(server.URL)
	provider.SetRetryPolicy(0, 0)
	firstCollateral, err := provider.GetCollateral(firstQuote)
	require.NoError(t, err)
	secondCollateral, err := provider.GetCollateral(secondQuote)
	require.NoError(t, err)
	firstKey, err := provider.generateCacheKey(firstQuote)
	require.NoError(t, err)
	secondKey, err := provider.generateCacheKey(secondQuote)
	require.NoError(t, err)
	provider.mutex.Lock()
	firstEntry, exists := provider.cache.Peek(firstKey)
	require.True(t, exists)
	secondEntry, exists := provider.cache.Peek(secondKey)
	require.True(t, exists)
	firstEntry.ExpiresAt = time.Now().Add(-time.Second)
	secondEntry.ExpiresAt = time.Now().Add(-time.Second)
	provider.mutex.Unlock()
	blockRefresh.Store(true)

	staleFirst, err := provider.GetCollateral(firstQuote)
	require.NoError(t, err)
	staleSecond, err := provider.GetCollateral(secondQuote)
	require.NoError(t, err)
	assert.Same(t, firstCollateral, staleFirst)
	assert.Same(t, secondCollateral, staleSecond)

	select {
	case <-bothRefreshesStarted:
		close(releaseRefreshes)
	case <-time.After(time.Second):
		close(releaseRefreshes)
		require.Fail(t, "different cache keys were refreshed serially")
	}
	require.Eventually(t, func() bool {
		provider.mutex.Lock()
		defer provider.mutex.Unlock()
		return len(provider.inflight) == 0
	}, time.Second, 10*time.Millisecond)
}

// ============================================================================
// Integration Tests - Real PCCS interaction
// ============================================================================

func TestGetCollateral(t *testing.T) {
	t.Run("GetCollateralFromPCCSForV4Quote", func(t *testing.T) {
		_, quote := loadTestQuote(t, "tdx_quote_4.dat")

		provider := NewCollateralProvider("https://sgx-dcap-server.cn-hangzhou.aliyuncs.com")
		collateral, err := provider.GetCollateral(quote)

		if err != nil {
			t.Fatalf("Failed to get collateral: %v", err)
		}

		// Verify all required components are present
		if len(collateral.PckCrl) == 0 {
			t.Error("PCK CRL is empty")
		}
		if len(collateral.RootCaCrl) == 0 {
			t.Error("Root CA CRL is empty")
		}
		if len(collateral.TcbInfo) == 0 {
			t.Error("TCB Info is empty")
		}
		if len(collateral.QeIdentity) == 0 {
			t.Error("QE Identity is empty")
		}
		if len(collateral.PckCrlIssuerChain) == 0 {
			t.Error("PCK CRL Issuer Chain is empty")
		}
		if len(collateral.TcbInfoIssuerChain) == 0 {
			t.Error("TCB Info Issuer Chain is empty")
		}
		if len(collateral.QeIdentityIssuerChain) == 0 {
			t.Error("QE Identity Issuer Chain is empty")
		}
	})

	t.Run("GetCollateralFromPCCSForV5Quote", func(t *testing.T) {
		_, quote := loadTestQuote(t, "tdx_quote_5.dat")

		provider := NewCollateralProvider("https://sgx-dcap-server.cn-hangzhou.aliyuncs.com")
		collateral, err := provider.GetCollateral(quote)

		if err != nil {
			t.Fatalf("Failed to get collateral: %v", err)
		}

		// Verify all required components are present
		if len(collateral.PckCrl) == 0 {
			t.Error("PCK CRL is empty")
		}
		if len(collateral.RootCaCrl) == 0 {
			t.Error("Root CA CRL is empty")
		}
		if len(collateral.TcbInfo) == 0 {
			t.Error("TCB Info is empty")
		}
		if len(collateral.QeIdentity) == 0 {
			t.Error("QE Identity is empty")
		}
		if len(collateral.PckCrlIssuerChain) == 0 {
			t.Error("PCK CRL Issuer Chain is empty")
		}
		if len(collateral.TcbInfoIssuerChain) == 0 {
			t.Error("TCB Info Issuer Chain is empty")
		}
		if len(collateral.QeIdentityIssuerChain) == 0 {
			t.Error("QE Identity Issuer Chain is empty")
		}
	})

	t.Run("CachingBehavior", func(t *testing.T) {
		_, quote := loadTestQuote(t, "tdx_quote_4.dat")

		provider := NewCollateralProvider("https://sgx-dcap-server.cn-hangzhou.aliyuncs.com")

		// First fetch - should hit PCCS
		start1 := time.Now()
		_, err := provider.GetCollateral(quote)
		duration1 := time.Since(start1)
		if err != nil {
			t.Fatalf("First fetch failed: %v", err)
		}

		// Second fetch - should hit cache (much faster)
		start2 := time.Now()
		_, err = provider.GetCollateral(quote)
		duration2 := time.Since(start2)
		if err != nil {
			t.Fatalf("Second fetch failed: %v", err)
		}

		// Cache hit should be at least 10x faster
		if duration2 > duration1/10 {
			t.Logf("Warning: Second fetch (%v) not significantly faster than first (%v)", duration2, duration1)
			t.Logf("This might indicate cache is not working properly")
		} else {
			t.Logf("Cache performance: first=%v, second=%v (%.0fx faster)",
				duration1, duration2, float64(duration1)/float64(duration2))
		}
	})
}

// TestGetCollateralFromIntelPCS verifies an explicitly configured Intel PCS can supply all quote collateral.
func TestGetCollateralFromIntelPCS(t *testing.T) {
	if os.Getenv("CMAAS_RUN_INTEL_PCS_INTEGRATION") != "1" {
		t.Skip("set CMAAS_RUN_INTEL_PCS_INTEGRATION=1 to run the live Intel PCS integration test")
	}

	_, quote := loadTestQuote(t, "tdx_quote_4.dat")
	provider := NewCollateralProvider("https://api.trustedservices.intel.com")

	collateral, err := provider.GetCollateral(quote)

	require.NoError(t, err)
	assert.NotEmpty(t, collateral.PckCrl)
	assert.NotEmpty(t, collateral.RootCaCrl)
	assert.NotEmpty(t, collateral.TcbInfo)
	assert.NotEmpty(t, collateral.QeIdentity)
	assert.NotEmpty(t, collateral.PckCrlIssuerChain)
	assert.NotEmpty(t, collateral.TcbInfoIssuerChain)
	assert.NotEmpty(t, collateral.QeIdentityIssuerChain)
}

// ============================================================================
// HTTP Retry Mechanism Tests
// ============================================================================

func TestHTTPRetryMechanism(t *testing.T) {
	t.Run("HTTPRetryWorksOnTransientFailures", func(t *testing.T) {
		attemptCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attemptCount++
			if attemptCount < 3 {
				// First 2 attempts fail with 503
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			// 3rd attempt succeeds
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("success"))
		}))
		defer server.Close()

		provider := NewCollateralProvider("")
		provider.SetRetryPolicy(3, 10*time.Millisecond) // Fast retry for testing

		resp, err := provider.httpGetWithRetry(server.URL)
		if err != nil {
			t.Fatalf("Expected success after retries, got error: %v", err)
		}
		defer resp.Body.Close()

		if attemptCount != 3 {
			t.Errorf("Expected 3 attempts, got %d", attemptCount)
		}

		if resp.StatusCode != http.StatusOK {
			t.Errorf("Expected status 200, got %d", resp.StatusCode)
		}
	})

	t.Run("HTTPRetryExhaustsAndReturnsLastResponse", func(t *testing.T) {
		attemptCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attemptCount++
			// Always return 5xx error (retryable)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()

		provider := NewCollateralProvider("")
		provider.SetRetryPolicy(2, 10*time.Millisecond) // 2 retries for testing

		resp, err := provider.httpGetWithRetry(server.URL)
		if err != nil {
			t.Fatalf("Expected response after retries, got error: %v", err)
		}
		defer resp.Body.Close()

		// Should attempt 1 initial + 2 retries = 3 total
		if attemptCount != 3 {
			t.Errorf("Expected 3 attempts (1 initial + 2 retries), got %d", attemptCount)
		}

		// Should return last response with 500 status
		if resp.StatusCode != http.StatusInternalServerError {
			t.Errorf("Expected status 500, got %d", resp.StatusCode)
		}
	})

	t.Run("HTTPRetryWithZeroRetriesMeansNoRetry", func(t *testing.T) {
		attemptCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attemptCount++
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer server.Close()

		provider := NewCollateralProvider("")
		provider.SetRetryPolicy(0, 10*time.Millisecond) // No retries

		resp, err := provider.httpGetWithRetry(server.URL)
		if err != nil {
			t.Fatalf("Expected response, got error: %v", err)
		}
		defer resp.Body.Close()

		// Should only attempt once (no retries)
		if attemptCount != 1 {
			t.Errorf("Expected 1 attempt with no retries, got %d", attemptCount)
		}

		// Should return response with 503 status
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("Expected status 503, got %d", resp.StatusCode)
		}
	})

	t.Run("HTTPRetryDoesNotRetry4xxErrors", func(t *testing.T) {
		attemptCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attemptCount++
			// 4xx errors should not be retried
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer server.Close()

		provider := NewCollateralProvider("")
		provider.SetRetryPolicy(3, 10*time.Millisecond)

		resp, err := provider.httpGetWithRetry(server.URL)
		if err != nil {
			t.Fatalf("Expected response, got error: %v", err)
		}
		defer resp.Body.Close()

		// Should only attempt once (4xx errors are not retried)
		if attemptCount != 1 {
			t.Errorf("Expected 1 attempt (no retry for 4xx), got %d", attemptCount)
		}

		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("Expected status 400, got %d", resp.StatusCode)
		}
	})
}

// ============================================================================
// LRU Cache Eviction Tests
// ============================================================================

// TestCollateralLRUEvictionIgnoresRefreshDeadline verifies LRU order, not refresh age, controls eviction.
func TestCollateralLRUEvictionIgnoresRefreshDeadline(t *testing.T) {
	now := time.Now()
	testCases := []struct {
		name         string
		oldestExpiry time.Time
		newerExpiry  time.Time
	}{
		{
			name:         "StaleOldest",
			oldestExpiry: now.Add(-time.Hour),
			newerExpiry:  now.Add(time.Hour),
		},
		{
			name:         "FreshOldest",
			oldestExpiry: now.Add(time.Hour),
			newerExpiry:  now.Add(-time.Hour),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			provider := NewCollateralProvider("https://cache.example.com")
			provider.SetMaxCacheSize(2)
			provider.cache.Add("oldest", &CollateralCacheEntry{
				Collateral: &Collateral{},
				ExpiresAt:  testCase.oldestExpiry,
			})
			provider.cache.Add("newer", &CollateralCacheEntry{
				Collateral: &Collateral{},
				ExpiresAt:  testCase.newerExpiry,
			})

			provider.mutex.Lock()
			provider.setCachedCollateral("incoming", &Collateral{RetrievedAt: now})
			provider.mutex.Unlock()

			assert.False(t, provider.cache.Contains("oldest"))
			assert.True(t, provider.cache.Contains("newer"))
			assert.True(t, provider.cache.Contains("incoming"))
		})
	}
}

func TestLRUCacheEviction(t *testing.T) {
	t.Run("LRUEvictsOldestEntryWhenCacheFull", func(t *testing.T) {
		_, quote1 := loadTestQuote(t, "tdx_quote_4.dat")
		_, quote2 := loadTestQuote(t, "tdx_quote_5.dat")

		provider := NewCollateralProvider("https://sgx-dcap-server.cn-hangzhou.aliyuncs.com")
		provider.SetMaxCacheSize(1)         // Very small cache
		provider.SetCacheTTL(1 * time.Hour) // Long TTL

		// Fill cache with quote1's collateral
		_, err := provider.GetCollateral(quote1)
		if err != nil {
			t.Fatalf("Failed to get collateral for quote1: %v", err)
		}

		// Add quote2's collateral - should evict quote1's
		_, err = provider.GetCollateral(quote2)
		if err != nil {
			t.Fatalf("Failed to get collateral for quote2: %v", err)
		}

		// Try to get quote1's collateral again - should need to fetch from PCCS
		// (We measure time to verify it's fetching, not cached)
		start := time.Now()
		_, err = provider.GetCollateral(quote1)
		duration := time.Since(start)
		if err != nil {
			t.Fatalf("Failed to get collateral for quote1 after eviction: %v", err)
		}

		// If it was cached, it should be very fast (<10ms)
		// If it was fetched, it should take longer (>100ms typically)
		if duration < 10*time.Millisecond {
			t.Error("Quote1 collateral appears to still be cached, LRU eviction may not be working")
		} else {
			t.Logf("LRU eviction verified: quote1 re-fetch took %v (expected >10ms)", duration)
		}
	})

	t.Run("AccessingEntryRefreshesItsLRUPosition", func(t *testing.T) {
		_, quote1 := loadTestQuote(t, "tdx_quote_4.dat")
		_, quote2 := loadTestQuote(t, "tdx_quote_5.dat")
		provider := NewCollateralProvider("https://cache.example.com")
		provider.SetMaxCacheSize(2)
		firstKey, err := provider.generateCacheKey(quote1)
		require.NoError(t, err)
		secondKey, err := provider.generateCacheKey(quote2)
		require.NoError(t, err)
		provider.cache.Add(firstKey, &CollateralCacheEntry{Collateral: &Collateral{}, ExpiresAt: time.Now().Add(time.Hour)})
		provider.cache.Add(secondKey, &CollateralCacheEntry{Collateral: &Collateral{}, ExpiresAt: time.Now().Add(time.Hour)})

		_, err = provider.GetCollateral(quote1)
		require.NoError(t, err)
		provider.cache.Add("incoming", &CollateralCacheEntry{Collateral: &Collateral{}, ExpiresAt: time.Now().Add(time.Hour)})

		assert.True(t, provider.cache.Contains(firstKey))
		assert.False(t, provider.cache.Contains(secondKey))
		assert.True(t, provider.cache.Contains("incoming"))
	})
}

// ============================================================================
// Error Handling Tests
// ============================================================================

func TestCollateralErrorHandling(t *testing.T) {
	t.Run("UnsupportedCertificationDataType", func(t *testing.T) {
		provider := NewCollateralProvider("https://sgx-dcap-server.cn-hangzhou.aliyuncs.com")

		invalidQuote := &TdxEcdsaQuote{
			Header: QuoteHeader{
				TeeType: TEE_TYPE_TDX,
			},
			QeCertificationData: QeCertificationData{
				CertificationDataType: 99, // Invalid type
			},
		}

		_, err := provider.GetCollateral(invalidQuote)
		if err == nil {
			t.Fatal("Expected error for unsupported certification data type")
		}

		// Check error contains the key information about the failure path
		errMsg := err.Error()
		if !strings.Contains(errMsg, "failed to generate cache key") {
			t.Errorf("Expected error to contain 'failed to generate cache key', got: %s", errMsg)
		}
		if !strings.Contains(errMsg, "unsupported certification data type") {
			t.Errorf("Expected error to contain 'unsupported certification data type', got: %s", errMsg)
		}
	})

	t.Run("WrongCertificationDataStructureType", func(t *testing.T) {
		provider := NewCollateralProvider("https://sgx-dcap-server.cn-hangzhou.aliyuncs.com")

		invalidQuote := &TdxEcdsaQuote{
			Header: QuoteHeader{
				TeeType: TEE_TYPE_TDX,
			},
			QeCertificationData: QeCertificationData{
				CertificationDataType: PCK_ID_QE_REPORT_CERTIFICATION_DATA,
				CertificationData:     []byte("wrong-type"), // Should be *QeReportCertificationData
			},
		}

		_, err := provider.GetCollateral(invalidQuote)
		if err == nil {
			t.Fatal("Expected error for wrong certification data structure")
		}

		errMsg := err.Error()
		if !strings.Contains(errMsg, "certification data is not QeReportCertificationData type") {
			t.Errorf("Expected error about wrong QeReportCertificationData type, got: %s", errMsg)
		}
		if !strings.Contains(errMsg, "got []uint8") {
			t.Errorf("Expected error to mention actual type '[]uint8', got: %s", errMsg)
		}
	})

	t.Run("InnerCertificationDataNotByteSlice", func(t *testing.T) {
		provider := NewCollateralProvider("https://sgx-dcap-server.cn-hangzhou.aliyuncs.com")

		invalidQuote := &TdxEcdsaQuote{
			Header: QuoteHeader{
				TeeType: TEE_TYPE_TDX,
			},
			QeCertificationData: QeCertificationData{
				CertificationDataType: PCK_ID_QE_REPORT_CERTIFICATION_DATA,
				CertificationData: &QeReportCertificationData{
					QeCertificationData: QeCertificationData{
						CertificationDataType: PCK_ID_PCK_CERT_CHAIN,
						CertificationData:     "not-a-byte-slice", // Should be []byte
					},
				},
			},
		}

		_, err := provider.GetCollateral(invalidQuote)
		if err == nil {
			t.Fatal("Expected error for inner certification data not being byte slice")
		}

		errMsg := err.Error()
		if !strings.Contains(errMsg, "inner certification data is not []byte type") {
			t.Errorf("Expected error about inner data not being []byte, got: %s", errMsg)
		}
		if !strings.Contains(errMsg, "got string") {
			t.Errorf("Expected error to mention actual type 'string', got: %s", errMsg)
		}
	})

	t.Run("EmptyCertificationData", func(t *testing.T) {
		provider := NewCollateralProvider("https://sgx-dcap-server.cn-hangzhou.aliyuncs.com")

		invalidQuote := &TdxEcdsaQuote{
			Header: QuoteHeader{
				TeeType: TEE_TYPE_TDX,
			},
			QeCertificationData: QeCertificationData{
				CertificationDataType: PCK_ID_QE_REPORT_CERTIFICATION_DATA,
				CertificationData: &QeReportCertificationData{
					QeCertificationData: QeCertificationData{
						CertificationDataType: PCK_ID_PCK_CERT_CHAIN,
						CertificationData:     []byte{}, // Empty
					},
				},
			},
		}

		_, err := provider.GetCollateral(invalidQuote)
		if err == nil {
			t.Fatal("Expected error for empty certification data")
		}

		errMsg := err.Error()
		if !strings.Contains(errMsg, "certification data is empty") {
			t.Errorf("Expected error 'certification data is empty', got: %s", errMsg)
		}
	})

	t.Run("InvalidCertificateDataFailsToParse", func(t *testing.T) {
		provider := NewCollateralProvider("https://sgx-dcap-server.cn-hangzhou.aliyuncs.com")

		invalidQuote := &TdxEcdsaQuote{
			Header: QuoteHeader{
				TeeType: TEE_TYPE_TDX,
			},
			QeCertificationData: QeCertificationData{
				CertificationDataType: PCK_ID_QE_REPORT_CERTIFICATION_DATA,
				CertificationData: &QeReportCertificationData{
					QeCertificationData: QeCertificationData{
						CertificationDataType: PCK_ID_PCK_CERT_CHAIN,
						CertificationData:     []byte("invalid-certificate-data-xxx"),
					},
				},
			},
		}

		_, err := provider.GetCollateral(invalidQuote)
		if err == nil {
			t.Fatal("Expected error for invalid certificate data")
		}

		errMsg := err.Error()
		if !strings.Contains(errMsg, "failed to parse certificate") {
			t.Errorf("Expected error about certificate parse failure, got: %s", errMsg)
		}
		if !strings.Contains(errMsg, "x509") {
			t.Errorf("Expected x509-related error, got: %s", errMsg)
		}
	})

	t.Run("MissingPCKCertificateFailsClosed", func(t *testing.T) {
		_, quote := loadTestQuote(t, "tdx_quote_4.dat")
		certChain, err := ParseCertificateChainFromQuote(quote)
		if err != nil {
			t.Fatalf("failed to parse test quote certificate chain: %v", err)
		}

		var caChain []byte
		for _, cert := range certChain.Certificates {
			if cert == certChain.PCKCert {
				continue
			}
			caChain = append(caChain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		}
		qeReportCertData := quote.QeCertificationData.CertificationData.(*QeReportCertificationData)
		qeReportCertData.QeCertificationData.CertificationData = caChain

		provider := NewCollateralProvider("https://sgx-dcap-server.cn-hangzhou.aliyuncs.com")
		_, err = provider.GetCollateral(quote)
		if err == nil {
			t.Fatal("expected quote without a PCK certificate to be rejected")
		}
		if !strings.Contains(err.Error(), "PCK certificate is missing from quote certificate chain") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("NetworkErrorWithInvalidHost", func(t *testing.T) {
		_, quote := loadTestQuote(t, "tdx_quote_4.dat")

		// Use definitely invalid hostname
		provider := NewCollateralProvider("https://this-host-definitely-does-not-exist-12345.invalid")
		provider.SetRetryPolicy(0, 0) // No retries for faster test

		_, err := provider.GetCollateral(quote)
		if err == nil {
			t.Fatal("Expected network error for invalid hostname")
		}

		errMsg := err.Error()

		// Should indicate which collateral component failed
		hasComponentError := strings.Contains(errMsg, "failed to get PCK CRL") ||
			strings.Contains(errMsg, "failed to get root CA CRL") ||
			strings.Contains(errMsg, "failed to get TCB info") ||
			strings.Contains(errMsg, "failed to get QE identity")

		if !hasComponentError {
			t.Errorf("Expected error to indicate which collateral component failed, got: %s", errMsg)
		}

		// Should contain network error details
		hasNetworkError := strings.Contains(errMsg, "dial") ||
			strings.Contains(errMsg, "no such host") ||
			strings.Contains(errMsg, "lookup")

		if !hasNetworkError {
			t.Errorf("Expected network-related error (dial/lookup/no such host), got: %s", errMsg)
		}
	})
}
