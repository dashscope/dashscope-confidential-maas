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
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

const (
	attestationFallbackEnv = "CMAAS_ALLOW_ATTESTATION_FALLBACK"
	debugEnv               = "CMAAS_DEBUG"
)

var debugEnabled = os.Getenv(debugEnv) == "true"

// parseModelNames parses the deprecated static list; it never restricts request models.
func parseModelNames(value string) ([]string, error) {
	var models []string
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("--model must not contain empty model IDs")
		}
		if !slices.Contains(models, name) {
			models = append(models, name)
		}
	}
	return models, nil
}

func main() {
	endpoint := flag.String("endpoint", "", "Model Studio gateway endpoint (required)")
	var models []string
	modelSpecified := false
	flag.Func("model", "Deprecated: removed in v0.4.0. Optional comma-separated model IDs for the static model list; does not restrict requests. Specify only once.", func(value string) error {
		if modelSpecified {
			return fmt.Errorf("--model may only be specified once; separate model IDs with commas")
		}
		modelSpecified = true
		var err error
		models, err = parseModelNames(value)
		return err
	})
	servedModelName := flag.String("served-model-name", "", "Deprecated: removed in v0.4.0. Legacy alias for exactly one --model; other request model IDs pass through unchanged.")
	listen := flag.String("listen", "127.0.0.1:8080", "HTTP listen address (use a non-loopback address explicitly for remote access)")
	apiKeyPassthrough := flag.Bool("api-key-passthrough", false, "Require each inference request's Authorization Bearer API key for gateway authentication; ignore DASHSCOPE_API_KEY")
	sessionsPerModel := flag.Int("sessions-per-model", 8192, "Maximum cached sessions per model (LRU eviction)")
	sessionTTL := flag.Duration("session-ttl", 480*time.Second, "Idle session TTL (should be lower than the server-side session-key idle TTL)")
	flag.Int("workers", 0, "Deprecated: ignored; removed in v0.4.0. Session management is automatic.")
	maxConcurrency := flag.Int("max-concurrency", 0, "Maximum concurrent HTTP-backend requests (0 = unlimited)")
	cacheTTL := flag.Duration("cache-ttl", 12*time.Hour, "Public key cache TTL (set 0 to disable)")
	transparencyReportDir := flag.String("transparency-report-dir", "", "Directory for local transparency reports (default: OS-specific)")
	noPromptInTransparencyReport := flag.Bool("no-prompt-in-transparency-report", false, "Exclude prompts from local transparency reports")
	flag.Parse()

	if *endpoint == "" {
		log.Fatal("endpoint flag is required")
	}
	if *servedModelName != "" {
		if strings.TrimSpace(*servedModelName) == "" {
			log.Fatal("--served-model-name must not be blank")
		}
		if len(models) != 1 {
			log.Fatal("--served-model-name requires exactly one model ID in --model")
		}
	}
	if *maxConcurrency < 0 {
		log.Fatal("max-concurrency must not be negative")
	}
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "model":
			log.Print("[WARN] --model is deprecated and will be removed in v0.4.0; it only configures the static model list and legacy alias target, not model admission. Requests may use other real CMaaS model IDs.")
		case "served-model-name":
			log.Print("[WARN] --served-model-name is deprecated and will be removed in v0.4.0; move alias mapping to the caller or AI gateway before upgrading.")
		case "workers":
			log.Print("[WARN] --workers is deprecated, ignored, and will be removed in v0.4.0. Session management is automatic; --sessions-per-model controls cached session capacity and --max-concurrency controls request concurrency, neither is an equivalent replacement.")
		}
	})

	apiKey := os.Getenv("DASHSCOPE_API_KEY")
	if apiKey == "" && !*apiKeyPassthrough {
		log.Fatal("missing API key: set DASHSCOPE_API_KEY or enable --api-key-passthrough")
	}
	if apiKey != "" && *apiKeyPassthrough {
		log.Print("[WARN] --api-key-passthrough ignores DASHSCOPE_API_KEY; no fixed-key fallback")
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
		ttl = -1
	}

	mgr, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
		Options: sdk.Options{
			Endpoint:                     *endpoint,
			APIKey:                       apiKey,
			PubKeyCacheTTL:               ttl,
			TransparencyReportDir:        *transparencyReportDir,
			NoPromptInTransparencyReport: *noPromptInTransparencyReport,
			AllowAttestationFallback:     allowAttestationFallback,
		},
		APIKeyPassthrough: *apiKeyPassthrough,
		SessionsPerModel:  *sessionsPerModel,
		SessionTTL:        *sessionTTL,
	})
	if err != nil {
		log.Fatalf("Failed to create session manager: %v", err)
	}
	defer mgr.Close()

	h := &handler{
		manager:         mgr,
		models:          models,
		servedModelName: *servedModelName,
	}
	if *maxConcurrency > 0 {
		h.inferenceSlots = make(chan struct{}, *maxConcurrency)
	}

	srv := &http.Server{
		Addr:         *listen,
		Handler:      h,
		ReadTimeout:  5 * time.Minute,
		WriteTimeout: 0,
		IdleTimeout:  2 * time.Minute,
	}

	log.Printf("OpenAI-compatible proxy listening on %s (dynamic models, sessions_per_model=%d, session_ttl=%s, max_concurrency=%d)", *listen, *sessionsPerModel, *sessionTTL, cap(h.inferenceSlots))
	log.Printf("CMaaS backend endpoint=%s", *endpoint)
	log.Printf("  POST /v1/chat/completions")
	log.Printf("  POST /v1/completions")
	log.Printf("  POST /v1/responses        (OpenAI Responses API)")
	log.Printf("  GET  /v1/models (deprecated; removed in v0.4.0; static configured list only)")

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
}
