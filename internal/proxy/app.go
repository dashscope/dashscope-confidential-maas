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
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

const shutdownTimeout = 30 * time.Second

// Run starts a proxy and drains requests on SIGINT/SIGTERM within a fixed exit budget.
func Run(mode Mode, args []string) error {
	if mode > Combined {
		return fmt.Errorf("invalid proxy mode: %d", mode)
	}
	c, err := parseConfig(mode, args)
	if err != nil {
		return err
	}
	manager, err := sdk.NewSessionManager(&c.manager)
	if err != nil {
		return fmt.Errorf("Failed to create session manager: %w", err)
	}
	closeManager := true
	defer func() {
		if closeManager {
			_ = manager.Close()
		}
	}()
	server := &http.Server{
		Addr: c.listen, Handler: newRouter(mode, manager, c),
		ReadTimeout: 5 * time.Minute, WriteTimeout: 0, IdleTimeout: 2 * time.Minute,
	}
	switch mode {
	case OpenAI:
		log.Printf("OpenAI-compatible proxy listening on %s (dynamic models, sessions_per_model=%d, session_ttl=%s, max_concurrency=%d)", c.listen, c.manager.SessionsPerModel, c.manager.SessionTTL, c.maxConcurrency)
		log.Printf("CMaaS backend endpoint=%s", c.manager.Endpoint)
		log.Printf("  POST /v1/chat/completions (OpenAI Chat API)")
		log.Printf("  POST /v1/responses        (OpenAI Responses API)")
		log.Printf("  GET  /v1/models (deprecated; removed in v0.4.0; static configured list only)")
	case Anthropic:
		log.Printf("Anthropic-compatible proxy listening on %s (dynamic models, sessions_per_model=%d, session_ttl=%s, max_concurrency=%d)", c.listen, c.manager.SessionsPerModel, c.manager.SessionTTL, c.maxConcurrency)
		log.Printf("CMaaS backend endpoint=%s", c.manager.Endpoint)
		log.Printf("  POST /v1/messages         (Anthropic Messages API)")
		log.Printf("  GET  /v1/models (deprecated; removed in v0.4.0; static configured list only)")
		log.Printf("")
		log.Printf("Example (Anthropic Python SDK):")
		exampleAPIKey := "ignored"
		if c.manager.APIKeyPassthrough {
			exampleAPIKey = "<Model Studio API key>"
		}
		log.Printf("  client = anthropic.Anthropic(base_url=\"http://%s\", api_key=\"%s\")", c.listen, exampleAPIKey)
		log.Printf("  client.messages.create(model=\"<real-cmaas-model-id>\", max_tokens=64,")
		log.Printf("      messages=[{\"role\":\"user\",\"content\":\"hello\"}])")
		log.Printf("")
	case Combined:
		log.Printf("%s listening on %s (dynamic models, sessions_per_model=%d, session_ttl=%s, max_concurrency=%d)", mode.command(), c.listen, c.manager.SessionsPerModel, c.manager.SessionTTL, c.maxConcurrency)
		log.Printf("CMaaS backend endpoint=%s", c.manager.Endpoint)
		log.Print("  POST /v1/chat/completions (OpenAI Chat API)")
		log.Print("  POST /v1/responses        (OpenAI Responses API)")
		log.Print("  POST /v1/messages         (Anthropic Messages API)")
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	serveDone := make(chan struct{})
	defer close(serveDone)
	shutdownDone := make(chan error, 1)
	go func() {
		select {
		case <-serveDone:
			return
		case <-signals:
			// Restore default handling so a second signal terminates immediately.
			signal.Stop(signals)
			err := shutdownServer(server, manager.Close, shutdownTimeout)
			if err != nil {
				// Shutdown logging has already used its budget. Do not return the
				// error to main, where another synchronous log write could block.
				os.Exit(1)
			}
			shutdownDone <- nil
		}
	}()
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		// Legacy log.Fatal skipped deferred cleanup on server errors; preserve that
		// immediate exit while still closing the manager if this goroutine panics.
		closeManager = false
		return fmt.Errorf("Server error: %w", err)
	}
	// ListenAndServe returns as soon as Shutdown closes the listener, before
	// requests finish. Cleanup now belongs to shutdownServer; a deferred Close
	// here could wait indefinitely after its deadline expires.
	closeManager = false
	return <-shutdownDone
}

// shutdownServer bounds draining, cleanup, and logging with one deadline.
// Logging cannot change the cleanup result. The command must exit after this
// returns, even if timed-out cleanup or logging is still running.
func shutdownServer(server *http.Server, closeManager func() error, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		err := server.Shutdown(ctx)
		if err != nil {
			// Shutdown alone does not close active connections on timeout.
			// Closing them cancels request contexts and unblocks slow readers/writers.
			err = errors.Join(err, server.Close())
		}
		done <- errors.Join(err, closeManager())
	}()
	logResult := make(chan error, 1)
	logDone := make(chan struct{})
	go func() {
		defer close(logDone)
		log.Printf("Shutting down; waiting up to %s for active requests, cleanup, and logs; unfinished responses or audit writes may be interrupted at the deadline", timeout)
		if err := <-logResult; err != nil {
			log.Print(err)
		}
	}()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		// Prefer a published cleanup result when both channels are ready.
		select {
		case err = <-done:
		default:
			err = fmt.Errorf("timed out after %s; unfinished requests or cleanup may be interrupted: %w", timeout, ctx.Err())
		}
	}
	if err != nil {
		err = fmt.Errorf("Shutdown failed: %w", err)
	}
	logResult <- err
	select {
	case <-logDone:
	case <-ctx.Done():
	}
	return err
}
