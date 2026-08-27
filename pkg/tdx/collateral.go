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
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"

	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	defaultCollateralCacheTTL = 3 * 24 * time.Hour
	refreshFailureRetryDelay  = 5 * time.Minute
	defaultPCCSURL            = "https://sgx-dcap-server.cn-hangzhou.aliyuncs.com/sgx/certification/v4/"
	pccsURLEnv                = "PCCS_URL"
	pccsExtraHeadersEnv       = "PCCS_EXTRA_HEADERS"
)

var qcnlConfigPath = "/etc/sgx_default_qcnl.conf"

// CollateralProviderInterface defines the interface for providing collateral data
type CollateralProviderInterface interface {
	GetCollateral(quote *TdxEcdsaQuote) (*Collateral, error)
}

// CollateralCacheEntry represents a cached collateral entry with metadata
type CollateralCacheEntry struct {
	Collateral *Collateral
	ExpiresAt  time.Time // Next refresh time; cached collateral remains usable after this time
}

type collateralFetch struct {
	done       chan struct{}
	collateral *Collateral
	err        error
}

// CollateralProvider provides collateral data for quote verification
// Integrates DCAP client functionality with caching and retry mechanisms
type CollateralProvider struct {
	pccsURL            string
	httpClient         *http.Client
	extraHeadersConfig string
	mutex              sync.RWMutex
	inflight           map[string]*collateralFetch

	// Caching mechanism
	cache    *lru.Cache[string, *CollateralCacheEntry] // Key: cache key hash
	cacheTTL time.Duration                             // Default cache TTL

	// Retry mechanism
	// Reference: Intel DCAP QVL QCNL qcnl_config.h retry_times/retry_delay
	retryTimes int           // Maximum retry attempts for HTTP requests
	retryDelay time.Duration // Delay between retries
}

// NewCollateralProvider creates a new CollateralProvider instance
func NewCollateralProvider(pccsURL string) *CollateralProvider {
	cache, err := lru.New[string, *CollateralCacheEntry](100)
	if err != nil {
		panic(fmt.Sprintf("failed to create collateral cache: %v", err))
	}

	return &CollateralProvider{
		pccsURL:            resolvePCCSURL(pccsURL),
		httpClient:         &http.Client{Timeout: 30 * time.Second},
		extraHeadersConfig: os.Getenv(pccsExtraHeadersEnv),
		cache:              cache,
		inflight:           make(map[string]*collateralFetch),
		cacheTTL:           defaultCollateralCacheTTL,
		retryTimes:         2, // Default 2 retry attempts
		retryDelay:         500 * time.Millisecond,
	}
}

func resolvePCCSURL(configuredURL string) string {
	configuredURL = strings.TrimSpace(configuredURL)
	if configuredURL == "" {
		configuredURL = strings.TrimSpace(os.Getenv(pccsURLEnv))
	}
	if configuredURL == "" {
		qcnlConf, err := os.Open(qcnlConfigPath)
		if err == nil {
			defer qcnlConf.Close()
			scanner := bufio.NewScanner(qcnlConf)
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if strings.HasPrefix(line, "PCCS_URL=") {
					configuredURL = strings.TrimSpace(strings.TrimPrefix(line, "PCCS_URL="))
					break
				}
			}
		}
	}
	if configuredURL == "" {
		return defaultPCCSURL
	}

	baseURL := strings.TrimRight(configuredURL, "/")
	if strings.HasSuffix(baseURL, "/sgx/certification/v4") {
		return baseURL + "/"
	}
	return baseURL + "/sgx/certification/v4/"
}

// SetRetryPolicy sets the retry policy for HTTP requests
func (cp *CollateralProvider) SetRetryPolicy(retryTimes int, retryDelay time.Duration) {
	cp.mutex.Lock()
	defer cp.mutex.Unlock()
	cp.retryTimes = retryTimes
	cp.retryDelay = retryDelay
}

// SetCacheTTL sets the cache TTL for collateral entries
func (cp *CollateralProvider) SetCacheTTL(ttl time.Duration) {
	cp.mutex.Lock()
	defer cp.mutex.Unlock()
	cp.cacheTTL = ttl
}

// SetMaxCacheSize sets the maximum number of cache entries
func (cp *CollateralProvider) SetMaxCacheSize(maxSize int) {
	cp.mutex.Lock()
	defer cp.mutex.Unlock()
	cp.cache.Resize(maxSize)
}

// httpGetWithRetry performs HTTP GET request with retry mechanism
// Retries on network errors and 5xx server errors
func (cp *CollateralProvider) httpGetWithRetry(url string) (*http.Response, error) {
	extraHeaders, err := utils.ParseExtraHeaders(cp.extraHeadersConfig)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", pccsExtraHeadersEnv, err)
	}

	var lastErr error
	var lastResp *http.Response

	// Get retry configuration (read-lock)
	cp.mutex.RLock()
	retryTimes := cp.retryTimes
	retryDelay := cp.retryDelay
	cp.mutex.RUnlock()

	// Attempt request with retries
	for attempt := 0; attempt <= retryTimes; attempt++ {
		if attempt > 0 {
			// Wait before retry (except first attempt)
			time.Sleep(retryDelay)
		}

		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return nil, fmt.Errorf("failed to create PCCS request: %w", err)
		}
		for name, values := range extraHeaders {
			for _, value := range values {
				req.Header.Add(name, value)
			}
		}
		resp, err := cp.httpClient.Do(req)
		if err != nil {
			// Network error - store and retry
			lastErr = err
			if attempt == retryTimes {
				break
			}
			continue
		}

		// Check if response is successful (2xx) or should be retried (5xx)
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			// Success - return immediately
			return resp, nil
		}

		// Store response for potential return
		if lastResp != nil {
			lastResp.Body.Close()
		}
		lastResp = resp

		// Retry on 5xx server errors, don't retry on 4xx client errors
		if resp.StatusCode >= 500 && resp.StatusCode < 600 {
			lastErr = fmt.Errorf("server error: status %d", resp.StatusCode)
			if attempt == retryTimes {
				break
			}
			continue
		}

		// 4xx or other non-5xx error - don't retry, return immediately
		return resp, nil
	}

	// All retries failed
	if lastResp != nil {
		// Return last response if we have one
		return lastResp, nil
	}
	return nil, fmt.Errorf("HTTP request failed after %d retries: %w", retryTimes, lastErr)
}

// generateCacheKey generates a cache key for collateral based on FMSPC, TEE type, and PCK CA.
// Unlike QVL QCNL which caches each HTTP request independently (sha256(URL)),
// we cache the entire collateral bundle per FMSPC+TEEType+PCK CA combination.
// This is more suitable for our use case where a complete collateral set is always needed together.
// Reference: QVL QCNL certification_provider.cpp:114,191 uses sha256(URL) per request
func (cp *CollateralProvider) generateCacheKey(quote *TdxEcdsaQuote) (string, error) {
	// Extract certificate chain to get PCK cert using utility function
	certChain, err := ParseCertificateChainFromQuote(quote)
	if err != nil {
		return "", fmt.Errorf("failed to parse certificate chain: %w", err)
	}

	// Extract FMSPC from PCK certificate
	fmspc, _, err := ExtractSgxExtensions(certChain.PCKCert)
	if err != nil {
		return "", fmt.Errorf("failed to extract FMSPC: %w", err)
	}

	keyStr := fmt.Sprintf("fmspc:%s|tee:%d|issuer:%s", hex.EncodeToString(fmspc), quote.Header.TeeType, certChain.PCKCert.Issuer.CommonName)

	return keyStr, nil
}

// setCachedCollateral stores collateral in cache. The caller must hold cp.mutex.
func (cp *CollateralProvider) setCachedCollateral(cacheKey string, collateral *Collateral) {
	// ExpiresAt is a refresh deadline, not a hard usability deadline.
	now := time.Now()

	cp.cache.Add(cacheKey, &CollateralCacheEntry{
		Collateral: collateral,
		ExpiresAt:  now.Add(cp.cacheTTL),
	})
}

// GetCollateral retrieves verification collateral for the given quote
func (cp *CollateralProvider) GetCollateral(quote *TdxEcdsaQuote) (*Collateral, error) {
	// Generate cache key based on quote characteristics
	cacheKey, err := cp.generateCacheKey(quote)
	if err != nil {
		return nil, fmt.Errorf("failed to generate cache key: %w", err)
	}

	now := time.Now()
	cp.mutex.Lock()
	if entry, exists := cp.cache.Get(cacheKey); exists {
		cached := entry.Collateral
		if !now.Before(entry.ExpiresAt) {
			if _, refreshing := cp.inflight[cacheKey]; !refreshing {
				cp.inflight[cacheKey] = &collateralFetch{done: make(chan struct{})}

				// The refresh outlives this call, so detach the fields it reads from
				// the caller-owned quote before returning the stale cache entry.
				refreshQuote := TdxEcdsaQuote{
					Header:              quote.Header,
					QeCertificationData: quote.QeCertificationData,
				}
				qeReport := quote.QeCertificationData.CertificationData.(*QeReportCertificationData)
				qeReportCopy := *qeReport
				qeReportCopy.QeCertificationData = qeReport.QeCertificationData
				certData := qeReport.QeCertificationData.CertificationData.([]byte)
				qeReportCopy.QeCertificationData.CertificationData = append([]byte(nil), certData...)
				refreshQuote.QeCertificationData.CertificationData = &qeReportCopy

				go func() {
					if _, refreshErr := cp.fetchAndCache(cacheKey, &refreshQuote); refreshErr != nil {
						log.Printf("[WARN][TDX] collateral refresh failed; cached collateral remains in use")
					}
				}()
			}
		}
		cp.mutex.Unlock()
		return cached, nil
	}

	if currentFetch, fetching := cp.inflight[cacheKey]; fetching {
		done := currentFetch.done
		cp.mutex.Unlock()
		<-done
		return currentFetch.collateral, currentFetch.err
	}

	cp.inflight[cacheKey] = &collateralFetch{done: make(chan struct{})}
	cp.mutex.Unlock()
	return cp.fetchAndCache(cacheKey, quote)
}

func (cp *CollateralProvider) fetchAndCache(cacheKey string, quote *TdxEcdsaQuote) (*Collateral, error) {
	collateral, err := cp.fetchFreshCollateral(quote)

	cp.mutex.Lock()
	currentFetch := cp.inflight[cacheKey]
	if err == nil {
		cp.setCachedCollateral(cacheKey, collateral)
	} else if entry, exists := cp.cache.Peek(cacheKey); exists {
		entry.ExpiresAt = time.Now().Add(refreshFailureRetryDelay)
	}
	if currentFetch != nil {
		currentFetch.collateral = collateral
		currentFetch.err = err
		delete(cp.inflight, cacheKey)
		close(currentFetch.done)
	}
	cp.mutex.Unlock()

	return collateral, err
}

// fetchFreshCollateral retrieves fresh collateral from PCCS server
func (cp *CollateralProvider) fetchFreshCollateral(quote *TdxEcdsaQuote) (*Collateral, error) {
	// Extract FMSPC from PCK certificate in quote using utility function
	certChain, err := ParseCertificateChainFromQuote(quote)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate chain from quote: %w", err)
	}

	fmspc, _, err := ExtractSgxExtensions(certChain.PCKCert)
	if err != nil {
		return nil, fmt.Errorf("failed to extract FMSPC from PCK certificate: %w", err)
	}

	// Get all collateral components directly
	collateral := &Collateral{
		TeeType:     quote.Header.TeeType,
		RetrievedAt: time.Now(),
	}

	// Get QCNL version
	version, err := cp.getQcnlVersion()
	if err != nil {
		return nil, fmt.Errorf("failed to get QCNL version: %w", err)
	}
	collateral.Version = uint32(version)

	// Get PCK CRL - extract CA from certificate chain
	// Based on Intel DCAP QVL: AttestationLibrary/src/AttestationParsers/src/ParserUtils.cpp
	var ca []byte
	if certChain.TopMostCert == nil {
		return nil, fmt.Errorf("no top-most certificate found in chain")
	}

	// Determine CA from top-most certificate issuer CommonName
	issuerCN := certChain.TopMostCert.Issuer.CommonName
	if strings.Contains(issuerCN, "Processor") {
		ca = []byte("processor")
	} else if strings.Contains(issuerCN, "Platform") {
		ca = []byte("platform")
	} else {
		return nil, fmt.Errorf("invalid ca name in certificate: %s", issuerCN)
	}

	pckCrl, pckCrlChain, err := cp.getPckCrl(ca)
	if err != nil {
		return nil, fmt.Errorf("failed to get PCK CRL: %w", err)
	}
	collateral.PckCrl = []byte(pckCrl)
	collateral.PckCrlIssuerChain = []byte(pckCrlChain)

	// Get Root CA CRL
	rootCaCrl, err := cp.getRootCaCrl(pckCrlChain)
	if err != nil {
		return nil, fmt.Errorf("failed to get root CA CRL: %w", err)
	}
	collateral.RootCaCrl = []byte(rootCaCrl)

	// Get TCB info
	tcbInfo, tcbInfoChain, err := cp.getTcbInfo(fmspc, quote.Header.TeeType)
	if err != nil {
		return nil, fmt.Errorf("failed to get TCB info: %w", err)
	}
	collateral.TcbInfo = []byte(tcbInfo)
	collateral.TcbInfoIssuerChain = []byte(tcbInfoChain)

	// Get QE identity
	qeIdentity, qeIdentityChain, err := cp.getQeIdentity(quote.Header.TeeType)
	if err != nil {
		return nil, fmt.Errorf("failed to get QE identity: %w", err)
	}
	collateral.QeIdentity = []byte(qeIdentity)
	collateral.QeIdentityIssuerChain = []byte(qeIdentityChain)

	return collateral, nil
}

// getPckCrl fetches PCK CRL from PCCS server
func (cp *CollateralProvider) getPckCrl(ca []byte) (string, string, error) {

	requestURL := cp.pccsURL + fmt.Sprintf("pckcrl?ca=%s", strings.TrimRight(string(ca), "\x00"))

	resp, err := cp.httpGetWithRetry(requestURL)
	if err != nil {
		return "", "", fmt.Errorf("failed to fetch PCK CRL: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("PCCS server returned status %d for PCK CRL", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("failed to read PCK CRL response: %w", err)
	}

	// Get issuer chain from header
	chain, err := url.QueryUnescape(resp.Header.Get("SGX-PCK-CRL-Issuer-Chain"))
	if err != nil {
		return "", "", fmt.Errorf("failed to decode issuer chain: %w", err)
	}

	if len(chain) == 0 {
		return "", "", fmt.Errorf("not found SGX-PCK-CRL-Issuer-Chain")
	}

	return string(body), chain, nil
}

// getRootCaCrl fetches the Root CA CRL from the configured collateral service.
func (cp *CollateralProvider) getRootCaCrl(pckCrlIssuerChain string) (string, error) {
	baseURL := cp.pccsURL
	requestURL := baseURL + "rootcacrl"
	if parsedURL, err := url.Parse(baseURL); err == nil && strings.EqualFold(parsedURL.Hostname(), "api.trustedservices.intel.com") {
		issuerChain, err := ParseCertChain([]byte(pckCrlIssuerChain))
		if err != nil {
			return "", fmt.Errorf("failed to parse PCK CRL issuer chain: %w", err)
		}
		if issuerChain.RootCA == nil || len(issuerChain.RootCA.CRLDistributionPoints) == 0 {
			return "", fmt.Errorf("root CA certificate has no CRL distribution point")
		}
		crlURL, err := url.Parse(issuerChain.RootCA.CRLDistributionPoints[0])
		if err != nil || !strings.EqualFold(crlURL.Scheme, "https") || crlURL.Host == "" {
			return "", fmt.Errorf("root CA certificate has invalid CRL distribution point")
		}
		requestURL = crlURL.String()
	}
	resp, err := cp.httpGetWithRetry(requestURL)
	if err != nil {
		return "", fmt.Errorf("failed to fetch root CA CRL: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("collateral server returned status %d for root CA CRL", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read root CA CRL response: %w", err)
	}

	return string(body), nil
}

// getTcbInfo fetches TCB info from PCCS server
func (cp *CollateralProvider) getTcbInfo(fmspc []byte, teeType uint32) (string, string, error) {
	baseURL := cp.pccsURL

	// Determine sub URL and cert chain header name based on TEE type
	var subURL, certChainName string
	switch teeType {
	case TEE_TYPE_SGX:
		subURL = "/sgx/"
		certChainName = "SGX-TCB-Info-Issuer-Chain"
	case TEE_TYPE_TDX:
		subURL = "/tdx/"
		certChainName = "TCB-Info-Issuer-Chain"
	default:
		return "", "", fmt.Errorf("unknown TEE type: %d", teeType)
	}

	requestURL := strings.ReplaceAll(baseURL, "/sgx/", subURL) + fmt.Sprintf("tcb?fmspc=%s", hex.EncodeToString(fmspc))

	resp, err := cp.httpGetWithRetry(requestURL)
	if err != nil {
		return "", "", fmt.Errorf("failed to fetch TCB info: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("PCCS server returned status %d for TCB info", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("failed to read TCB info response: %w", err)
	}

	chain, err := url.QueryUnescape(resp.Header.Get(certChainName))
	if err != nil {
		return "", "", fmt.Errorf("failed to decode TCB info issuer chain: %w", err)
	}

	if len(chain) == 0 {
		return "", "", fmt.Errorf("missing %s header", certChainName)
	}

	return string(body), chain, nil
}

// getQeIdentity fetches QE identity from PCCS server
func (cp *CollateralProvider) getQeIdentity(teeType uint32) (string, string, error) {
	baseURL := cp.pccsURL

	// Determine sub URL based on TEE type
	var subURL string
	switch teeType {
	case TEE_TYPE_SGX:
		subURL = "/sgx/"
	case TEE_TYPE_TDX:
		subURL = "/tdx/"
	default:
		return "", "", fmt.Errorf("unknown TEE type: %d", teeType)
	}

	requestURL := strings.ReplaceAll(baseURL, "/sgx/", subURL) + "qe/identity"

	resp, err := cp.httpGetWithRetry(requestURL)
	if err != nil {
		return "", "", fmt.Errorf("failed to fetch QE identity: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("PCCS server returned status %d for QE identity", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("failed to read QE identity response: %w", err)
	}

	chain, err := url.QueryUnescape(resp.Header.Get("SGX-Enclave-Identity-Issuer-Chain"))
	if err != nil {
		return "", "", fmt.Errorf("failed to decode QE identity issuer chain: %w", err)
	}

	if len(chain) == 0 {
		return "", "", fmt.Errorf("not found SGX-Enclave-Identity-Issuer-Chain")
	}

	return string(body), chain, nil
}

// getQcnlVersion extracts the QCNL version from PCCS server URL
func (cp *CollateralProvider) getQcnlVersion() (uint, error) {
	url := cp.pccsURL
	r := regexp.MustCompile("/v[0-9]+/")
	ver, err := strconv.Atoi(strings.Trim(r.FindString(url), "/")[1:])
	return uint(ver), err
}
