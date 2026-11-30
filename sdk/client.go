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
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/pkg/tdx"
	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"

	"github.com/patrickmn/go-cache"
)

const gatewayExtraHeadersEnv = "CMAAS_GATEWAY_EXTRA_HEADERS"

var debugEnabled = os.Getenv("CMAAS_DEBUG") == "true"

func debugf(format string, args ...any) {
	if debugEnabled {
		log.Printf("[DEBUG][SDK] "+format, args...)
	}
}

// verifiedPubKeyCacheEntry stores verification timestamp for a server public key.
type verifiedPubKeyCacheEntry struct {
	verifiedAt time.Time
}

type clientTransport interface {
	Chat(ctx context.Context, req *ChatCompletionRequest) (*ChatCompletion, error)
	Close() error
}

type transparencyServiceID struct {
	logType transparency.LogType
	url     string
}

// Client is the Model Studio CMaaS client for confidential inference.
type Client struct {
	endpoint             string
	apiKey               string
	model                string
	route                modelRoute
	reuseSession         bool
	gatewayExtraHeaders  http.Header
	multimodalEncryption multimodalEncryptionMode

	allowAttestationFallback     bool
	noPromptInTransparencyReport bool
	reportWriter                 *reportWriter
	reportWG                     sync.WaitGroup
	transparencyServices         map[transparencyServiceID]transparency.TranslogService
	teeVerifiers                 map[string]teeVerifier
	pubKeyCache                  *cache.Cache

	// Chat calls share the read lock and remain concurrent. Close takes the
	// write lock so request setup cannot race with transport cleanup.
	closeMu sync.RWMutex
	// streamShutdown is canceled when Close begins so active streams can release
	// channel sends and network reads before their transports wait for them.
	streamShutdown context.Context
	cancelStreams  context.CancelFunc

	transport clientTransport
}

// resolveGatewayExtraHeaders merges the CMAAS_GATEWAY_EXTRA_HEADERS
// environment variable with optionHeaders, with option entries overriding
// environment entries of the same canonical name. Malformed environment
// values and invalid headers fail fast. Shared by NewClient and NewSessionManager
// so both construction paths honor identical semantics.
func resolveGatewayExtraHeaders(optionHeaders http.Header) (http.Header, error) {
	merged, err := utils.ParseExtraHeaders(os.Getenv(gatewayExtraHeadersEnv))
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", gatewayExtraHeadersEnv, err)
	}
	seen := make(map[string]struct{}, len(optionHeaders))
	for name, values := range optionHeaders {
		canonicalName := http.CanonicalHeaderKey(name)
		if _, exists := seen[canonicalName]; exists {
			return nil, fmt.Errorf("invalid GatewayExtraHeaders: duplicate HTTP header name %q", canonicalName)
		}
		seen[canonicalName] = struct{}{}
		merged.Del(canonicalName)
		merged[canonicalName] = append([]string(nil), values...)
	}
	if err := utils.ValidateExtraHeaders(merged); err != nil {
		return nil, fmt.Errorf("invalid GatewayExtraHeaders: %w", err)
	}
	return merged, nil
}

// NewClient creates a new CMaaS client for the Model Studio gateway.
func NewClient(opts *Options) (*Client, error) {
	if opts == nil {
		return nil, fmt.Errorf("options are required")
	}
	if opts.Endpoint == "" {
		return nil, fmt.Errorf("endpoint is required")
	}
	if opts.APIKey == "" {
		return nil, fmt.Errorf("API key is required")
	}
	if opts.Model == "" {
		return nil, fmt.Errorf("model is required")
	}

	gatewayExtraHeaders, err := resolveGatewayExtraHeaders(opts.GatewayExtraHeaders)
	if err != nil {
		return nil, err
	}

	httpEndpoint := isHTTPEndpoint(opts.Endpoint)
	route := routeForModel(opts.Model)
	endpoint := opts.Endpoint
	if httpEndpoint {
		var err error
		endpoint, err = httpEndpointForRoute(opts.Endpoint, route)
		if err != nil {
			return nil, fmt.Errorf("invalid HTTP endpoint: %w", err)
		}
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

	transparencyServices, err := newTransparencyServices(opts)
	if err != nil {
		return nil, err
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
	client := &Client{
		endpoint:                     endpoint,
		apiKey:                       opts.APIKey,
		model:                        opts.Model,
		route:                        route,
		reuseSession:                 opts.ReuseSession,
		gatewayExtraHeaders:          gatewayExtraHeaders,
		multimodalEncryption:         multimodalEncryption,
		allowAttestationFallback:     opts.AllowAttestationFallback,
		noPromptInTransparencyReport: opts.NoPromptInTransparencyReport,
		pubKeyCache:                  pubKeyCache,
		streamShutdown:               streamShutdown,
		cancelStreams:                cancelStreams,
		reportWriter:                 rw,
		transparencyServices:         transparencyServices,
		teeVerifiers: map[string]teeVerifier{
			"TDX": &tdxVerifier{quoteVerifier: quoteVerifier},
		},
	}
	if httpEndpoint {
		client.transport = newHTTPTransport(client, httpClient)
	} else {
		proxyTransport, _ := httpClient.Transport.(*http.Transport)
		client.transport = newWebSocketTransport(client, proxyTransport)
	}
	return client, nil
}

func applyExtraHeaders(destination, extra http.Header) {
	for name, values := range extra {
		destination.Del(name)
		for _, value := range values {
			destination.Add(name, value)
		}
	}
}

// streamContext links a stream to both its caller and the client lifetime.
// The returned cleanup must be called when the stream goroutine exits.
func (c *Client) streamContext(parent context.Context) (context.Context, func()) {
	streamCtx, cancel := context.WithCancel(parent)
	if c.streamShutdown == nil {
		return streamCtx, cancel
	}
	stopShutdown := context.AfterFunc(c.streamShutdown, cancel)
	return streamCtx, func() {
		stopShutdown()
		cancel()
	}
}

func newTransparencyServices(opts *Options) (map[transparencyServiceID]transparency.TranslogService, error) {
	configs := opts.TransparencyLogs
	if len(configs) == 0 {
		configs = []TransparencyLogConfig{
			{
				Type: transparency.LogTypeRekorV1,
				Config: &transparency.RekorV1ServiceConfig{
					LogURL: transparency.SigstoreRekorV1LogURL,
				},
			},
			{
				Type: transparency.LogTypeRekorV1,
				Config: &transparency.RekorV1ServiceConfig{
					LogURL:           transparency.OpenAnolisRekorV1LogURL,
					RekorV1PubKeyPEM: transparency.OpenAnolisRekorV1PubKeyPEM,
				},
			},
		}
	}

	services := make(map[transparencyServiceID]transparency.TranslogService, len(configs))
	for i := range configs {
		config := configs[i]
		if config.Type == "" {
			return nil, fmt.Errorf("transparency log[%d]: Type is required", i)
		}
		verifier, err := transparency.NewTranslogService(config.Type, config.Config)
		if err != nil {
			return nil, fmt.Errorf("transparency log[%d] %s: %w", i, config.Type, err)
		}
		if verifier.URL() == "" {
			return nil, fmt.Errorf("transparency log[%d] %s: URL is required", i, config.Type)
		}
		id := transparencyServiceID{logType: verifier.Type(), url: strings.TrimRight(verifier.URL(), "/")}
		if _, exists := services[id]; exists {
			return nil, fmt.Errorf("transparency log[%d]: duplicate type %q and URL %q", i, id.logType, id.url)
		}
		services[id] = verifier
	}
	return services, nil
}

// Chat performs inference request and returns ChatCompletion.
func (c *Client) Chat(ctx context.Context, req *ChatCompletionRequest) (*ChatCompletion, error) {
	if req == nil {
		return nil, &ValidationError{Message: "request is required"}
	}
	if len(req.Messages) == 0 {
		return nil, &ValidationError{Message: "messages are required"}
	}

	c.closeMu.RLock()
	defer c.closeMu.RUnlock()

	completion, chatErr := c.transport.Chat(ctx, req)
	if c.reportWriter != nil {
		if chatErr == nil && completion != nil && completion.streamDone != nil {
			c.reportWG.Add(1)
			go func() {
				defer c.reportWG.Done()
				<-completion.streamDone
				_ = c.saveTransparencyReport(req, completion, completion.Error)
			}()
		} else {
			_ = c.saveTransparencyReport(req, completion, chatErr)
		}
	}
	if chatErr != nil {
		return nil, chatErr
	}
	return completion, nil
}

func cloneMessages(messages []Message) []Message {
	clone := append([]Message(nil), messages...)
	for i := range clone {
		clone[i].ContentParts = append([]ContentPart(nil), messages[i].ContentParts...)
		for j := range clone[i].ContentParts {
			if imageURL := clone[i].ContentParts[j].ImageURL; imageURL != nil {
				imageURLCopy := *imageURL
				clone[i].ContentParts[j].ImageURL = &imageURLCopy
			}
		}
		clone[i].ToolCalls = append([]ToolCall(nil), messages[i].ToolCalls...)
		for j := range clone[i].ToolCalls {
			if index := clone[i].ToolCalls[j].Index; index != nil {
				indexCopy := *index
				clone[i].ToolCalls[j].Index = &indexCopy
			}
		}
	}
	return clone
}

// Close closes the client connection.
func (c *Client) Close() error {
	if c.cancelStreams != nil {
		c.cancelStreams()
	}

	c.closeMu.Lock()
	defer c.closeMu.Unlock()

	var err error
	if c.transport != nil {
		err = c.transport.Close()
	}
	c.reportWG.Wait()
	if c.reportWriter != nil {
		if cerr := c.reportWriter.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	return err
}

func (c *Client) findPubKeyCache(pubKey string) *verifiedPubKeyCacheEntry {
	if c.pubKeyCache == nil {
		return nil
	}
	if val, found := c.pubKeyCache.Get(pubKey); found {
		entry := val.(*verifiedPubKeyCacheEntry)
		return &verifiedPubKeyCacheEntry{
			verifiedAt: entry.verifiedAt,
		}
	}
	return nil
}

func (c *Client) addPubKeyCache(pubKey string, result *AttestationResult) {
	if c.pubKeyCache == nil {
		return
	}
	c.pubKeyCache.Set(pubKey, &verifiedPubKeyCacheEntry{
		verifiedAt: result.VerifiedAt,
	}, cache.DefaultExpiration)
}
