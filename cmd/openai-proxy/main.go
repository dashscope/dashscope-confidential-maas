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

// openai-proxy exposes an OpenAI-compatible HTTP server backed by the CMaaS SDK.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

const (
	attestationFallbackEnv = "CMAAS_ALLOW_ATTESTATION_FALLBACK"
	debugEnv               = "CMAAS_DEBUG"
)

var debugEnabled = os.Getenv(debugEnv) == "true"

func main() {
	endpoint := flag.String("endpoint", "", "Model Studio gateway endpoint (required)")
	model := flag.String("model", "", "Model name (required)")
	servedModelName := flag.String("served-model-name", "", "Served model name exposed to API clients (defaults to --model)")
	listen := flag.String("listen", "127.0.0.1:8080", "HTTP listen address (use a non-loopback address explicitly for remote access)")
	workers := flag.Int("workers", 32, "Number of CMaaS clients and sticky backend paths")
	maxConcurrency := flag.Int("max-concurrency", 0, "Maximum concurrent HTTP-backend requests (0 = unlimited)")
	cacheTTL := flag.Duration("cache-ttl", 12*time.Hour, "Public key cache TTL (set 0 to disable)")
	transparencyReportDir := flag.String("transparency-report-dir", "", "Directory for local transparency reports (default: OS-specific)")
	noPromptInTransparencyReport := flag.Bool("no-prompt-in-transparency-report", false, "Exclude prompts from local transparency reports")
	flag.Parse()

	if *endpoint == "" {
		log.Fatal("endpoint flag is required")
	}
	if *model == "" {
		log.Fatal("model flag is required")
	}
	if *maxConcurrency < 0 {
		log.Fatal("max-concurrency must not be negative")
	}

	apiKey := os.Getenv("DASHSCOPE_API_KEY")
	if apiKey == "" {
		log.Fatal("DASHSCOPE_API_KEY environment variable is required")
	}
	if debugEnabled {
		log.Printf("[SECURITY][WARN] %s is enabled; plaintext requests and responses may be written to logs", debugEnv)
	}
	allowAttestationFallback := os.Getenv(attestationFallbackEnv) == "true"
	if allowAttestationFallback {
		log.Printf("[SECURITY][WARN] attestation fallback is enabled through %s; inference may continue without a verified TEE", attestationFallbackEnv)
	}

	ttl := *cacheTTL
	if ttl == 0 {
		ttl = -1 // disable cache
	}

	opts := &sdk.Options{
		Endpoint:                     *endpoint,
		APIKey:                       apiKey,
		Model:                        *model,
		PubKeyCacheTTL:               ttl,
		TransparencyReportDir:        *transparencyReportDir,
		NoPromptInTransparencyReport: *noPromptInTransparencyReport,
		AllowAttestationFallback:     allowAttestationFallback,
	}

	log.Printf("Creating pool of %d CMaaS client sessions...", *workers)
	p, err := newPool(*workers, opts)
	if err != nil {
		log.Fatalf("Failed to create client pool: %v", err)
	}
	defer p.close()

	httpBackend := strings.HasPrefix(*endpoint, "http://") || strings.HasPrefix(*endpoint, "https://")
	h := &handler{
		pool:            p,
		model:           *model,
		servedModelName: *servedModelName,
		httpBackend:     httpBackend,
	}
	if httpBackend && *maxConcurrency > 0 {
		h.inferenceSlots = make(chan struct{}, *maxConcurrency)
	}

	srv := &http.Server{
		Addr:         *listen,
		Handler:      h,
		ReadTimeout:  5 * time.Minute,
		WriteTimeout: 0, // SSE streams may legitimately run longer than a fixed write deadline.
		IdleTimeout:  2 * time.Minute,
	}

	log.Printf("OpenAI-compatible proxy listening on %s (workers=%d, max_concurrency=%d)", *listen, *workers, cap(h.inferenceSlots))
	log.Printf("CMaaS backend endpoint=%s model=%q served_model_name=%q transport_http=%t", *endpoint, *model, h.effectiveServedModelName(), httpBackend)
	log.Printf("  POST /v1/chat/completions (for --backend openai-chat)")
	log.Printf("  POST /v1/completions      (for --backend vllm / openai)")
	log.Printf("  GET  /v1/models")

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}

	// Graceful shutdown
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
}
