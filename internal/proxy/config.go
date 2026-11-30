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

package proxy

import (
	"errors"
	"flag"
	"fmt"
	"log"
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

// ErrInvalidFlags marks a parse error already printed by flag, for CLI exit status 2.
var ErrInvalidFlags = errors.New("invalid command-line flags")

type config struct {
	manager         sdk.SessionManagerOptions
	listen          string
	models          []string
	servedModelName string
	maxConcurrency  int
	debug           bool
}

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

func parseConfig(mode Mode, args []string) (config, error) {
	var c config
	name := mode.command()
	if mode != Combined {
		name = os.Args[0]
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&c.manager.Endpoint, "endpoint", "", "Model Studio gateway endpoint (required)")
	if mode != Combined {
		modelSpecified := false
		fs.Func("model", "Deprecated: removed in v0.4.0. Optional comma-separated model IDs for the static model list; does not restrict requests. Specify only once.", func(value string) error {
			if modelSpecified {
				return fmt.Errorf("--model may only be specified once; separate model IDs with commas")
			}
			modelSpecified = true
			var err error
			c.models, err = parseModelNames(value)
			return err
		})
		fs.StringVar(&c.servedModelName, "served-model-name", "", "Deprecated: removed in v0.4.0. Legacy alias for exactly one --model; other request model IDs pass through unchanged.")
		fs.Int("workers", 0, "Deprecated: ignored; removed in v0.4.0. Session management is automatic.")
	}
	fs.StringVar(&c.listen, "listen", "127.0.0.1:8080", "HTTP listen address (use a non-loopback address explicitly for remote access)")
	keyHelp := "Require each inference request's Authorization Bearer API key for gateway authentication; ignore DASHSCOPE_API_KEY"
	if mode == Anthropic {
		keyHelp = "Require each inference request's x-api-key or Authorization Bearer API key for gateway authentication; ignore DASHSCOPE_API_KEY"
	} else if mode == Combined {
		keyHelp = "Require Authorization Bearer API keys (or x-api-key on Anthropic routes) for gateway authentication; ignore DASHSCOPE_API_KEY"
	}
	fs.BoolVar(&c.manager.APIKeyPassthrough, "api-key-passthrough", false, keyHelp)
	fs.IntVar(&c.manager.SessionsPerModel, "sessions-per-model", 8192, "Maximum cached sessions per model (LRU eviction)")
	ttlHelp := "Idle session TTL (should be lower than the server-side session-key idle TTL)"
	if mode == Anthropic {
		ttlHelp = "Idle session TTL"
	}
	fs.DurationVar(&c.manager.SessionTTL, "session-ttl", 480*time.Second, ttlHelp)
	concurrencyHelp := "Maximum concurrent HTTP-backend requests (0 = unlimited)"
	if mode == Combined {
		concurrencyHelp = "Maximum concurrent inference requests across all enabled routes (0 = unlimited)"
	}
	fs.IntVar(&c.maxConcurrency, "max-concurrency", 0, concurrencyHelp)
	fs.DurationVar(&c.manager.PubKeyCacheTTL, "cache-ttl", 12*time.Hour, "Public key cache TTL (set 0 to disable)")
	fs.StringVar(&c.manager.TransparencyReportDir, "transparency-report-dir", "", "Directory for local transparency reports (default: OS-specific)")
	fs.BoolVar(&c.manager.NoPromptInTransparencyReport, "no-prompt-in-transparency-report", false, "Exclude prompts from local transparency reports")
	fs.BoolVar(&c.manager.UseLegacyMultimodalEncryption, "use-legacy-multimodal-encryption", false, "Use legacy multimodal encryption for HTTP image input")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return c, err
		}
		return c, fmt.Errorf("%w: %w", ErrInvalidFlags, err)
	}
	if c.manager.Endpoint == "" {
		return c, fmt.Errorf("endpoint flag is required")
	}
	if c.servedModelName != "" {
		if strings.TrimSpace(c.servedModelName) == "" {
			return c, fmt.Errorf("--served-model-name must not be blank")
		}
		if len(c.models) != 1 {
			return c, fmt.Errorf("--served-model-name requires exactly one model ID in --model")
		}
	}
	if c.maxConcurrency < 0 {
		return c, fmt.Errorf("max-concurrency must not be negative")
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "model":
			log.Print("[WARN] --model is deprecated and will be removed in v0.4.0; it only configures the static model list and legacy alias target, not model admission. Requests may use other real CMaaS model IDs.")
		case "served-model-name":
			log.Print("[WARN] --served-model-name is deprecated and will be removed in v0.4.0; move alias mapping to the caller or AI gateway before upgrading.")
		case "workers":
			log.Print("[WARN] --workers is deprecated, ignored, and will be removed in v0.4.0. Session management is automatic; --sessions-per-model controls cached session capacity and --max-concurrency controls request concurrency, neither is an equivalent replacement.")
		}
	})
	c.manager.APIKey = os.Getenv("DASHSCOPE_API_KEY")
	if c.manager.APIKey == "" && !c.manager.APIKeyPassthrough {
		return c, fmt.Errorf("missing API key: set DASHSCOPE_API_KEY or enable --api-key-passthrough")
	}
	if c.manager.APIKey != "" && c.manager.APIKeyPassthrough {
		log.Print("[WARN] --api-key-passthrough ignores DASHSCOPE_API_KEY; no fixed-key fallback")
	}
	c.debug = os.Getenv(debugEnv) == "true"
	if c.debug {
		log.Printf("[SECURITY][WARN] %s is enabled; plaintext requests and responses may be written to logs", debugEnv)
	}
	c.manager.AllowAttestationFallback = os.Getenv(attestationFallbackEnv) == "true"
	if c.manager.AllowAttestationFallback {
		log.Printf("[SECURITY][WARN] attestation fallback is enabled through %s; inference may continue without a verified TEE", attestationFallbackEnv)
	}
	if c.manager.PubKeyCacheTTL == 0 {
		c.manager.PubKeyCacheTTL = -1
	}
	return c, nil
}
