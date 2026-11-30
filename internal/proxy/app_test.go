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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// TestProxyCommandsCompatibility checks help, startup errors, and signal shutdown in actual binaries.
func TestProxyCommandsCompatibility(t *testing.T) {
	t.Setenv("DASHSCOPE_API_KEY", "fixture-key")
	t.Setenv("CMAAS_DEBUG", "")
	t.Setenv("CMAAS_ALLOW_ATTESTATION_FALLBACK", "")
	t.Setenv("CMAAS_GATEWAY_EXTRA_HEADERS", "")
	binaries := t.TempDir()
	build := exec.Command("go", "build", "-o", binaries+string(os.PathSeparator), "./cmd/openai-proxy", "./cmd/anthropic-proxy", "./cmd/cmaas-api-proxy")
	build.Dir = "../.."
	output, err := build.CombinedOutput()
	require.NoError(t, err, "%s", output)
	for _, name := range []string{"openai-proxy", "anthropic-proxy", "cmaas-api-proxy"} {
		binary := filepath.Join(binaries, name)
		if runtime.GOOS == "windows" {
			binary += ".exe"
		}
		t.Run(name+"/help", func(t *testing.T) {
			output, err := exec.Command(binary, "--help").CombinedOutput()
			require.NoError(t, err, "%s", output)
			text := string(output)
			if name == "cmaas-api-proxy" {
				assert.Contains(t, text, "Usage of cmaas-api-proxy:")
				assert.Contains(t, text, "Maximum concurrent inference requests across all enabled routes (0 = unlimited)")
			} else {
				assert.Contains(t, text, "Usage of "+binary+":")
				assert.Contains(t, text, "Maximum concurrent HTTP-backend requests (0 = unlimited)")
			}
			if name == "anthropic-proxy" {
				assert.Contains(t, text, "Require each inference request's x-api-key or Authorization Bearer API key for gateway authentication; ignore DASHSCOPE_API_KEY")
				assert.Contains(t, text, "Idle session TTL (default 8m0s)")
			}
		})
		t.Run(name+"/startupFailure", func(t *testing.T) {
			occupied, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer occupied.Close()
			address := occupied.Addr().String()
			for _, passthrough := range []bool{false, true} {
				args := []string{"--endpoint", "http://127.0.0.1:1/api/v1/services", "--listen", address, "--transparency-report-dir", t.TempDir()}
				if passthrough {
					args = append(args, "--api-key-passthrough")
				}
				output, err := exec.Command(binary, args...).CombinedOutput()
				var exitError *exec.ExitError
				require.ErrorAs(t, err, &exitError)
				assert.Equal(t, 1, exitError.ExitCode())
				text := string(output)
				assert.Contains(t, text, "Server error: listen tcp "+address)
				assert.Contains(t, text, "listening on "+address)
				assert.Less(t, strings.Index(text, "listening on "+address), strings.Index(text, "Server error:"))
				if name == "openai-proxy" {
					assert.Contains(t, text, "OpenAI-compatible proxy listening on "+address+" (dynamic models,")
					assert.Contains(t, text, "POST /v1/chat/completions (OpenAI Chat API)")
					assert.Contains(t, text, "POST /v1/responses")
					assert.Less(t, strings.Index(text, "POST /v1/chat/completions"), strings.Index(text, "POST /v1/responses"))
				} else if name == "anthropic-proxy" {
					assert.Contains(t, text, "Anthropic-compatible proxy listening on "+address+" (dynamic models, sessions_per_model=")
					assert.Contains(t, text, "CMaaS backend endpoint=http://127.0.0.1:1/api/v1/services\n")
					assert.Contains(t, text, "POST /v1/messages         (Anthropic Messages API)")
					assert.Contains(t, text, "Example (Anthropic Python SDK):")
					key := "ignored"
					if passthrough {
						key = "<Model Studio API key>"
					}
					assert.Contains(t, text, fmt.Sprintf("client = anthropic.Anthropic(base_url=\"http://%s\", api_key=\"%s\")", address, key))
				}
			}
		})
		if name == "cmaas-api-proxy" {
			// All commands share Run; completed cleanup must succeed even with a full pipe.
			t.Run(name+"/blockedStderr", func(t *testing.T) {
				if runtime.GOOS == "windows" {
					t.Skip("POSIX signals are not available on Windows")
				}
				reserved, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				address := reserved.Addr().String()
				require.NoError(t, reserved.Close())
				reader, writer, err := os.Pipe()
				require.NoError(t, err)
				defer reader.Close()
				defer writer.Close()
				command := exec.Command(binary, "--endpoint", "http://127.0.0.1:1/api/v1/services", "--listen", address, "--transparency-report-dir", t.TempDir())
				command.Stderr = writer
				require.NoError(t, command.Start())
				done := make(chan error, 1)
				go func() { done <- command.Wait() }()
				t.Cleanup(func() { _ = command.Process.Kill() })
				require.Eventually(t, func() bool {
					conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
					if err != nil {
						return false
					}
					_ = conn.Close()
					return true
				}, 5*time.Second, 10*time.Millisecond)
				// exec makes the inherited pipe blocking, so File write deadlines do
				// not apply. Fill one byte at a time until writes stop progressing.
				progress, filled := make(chan struct{}, 1), make(chan struct{})
				go func() {
					defer close(filled)
					for {
						if _, err := writer.Write([]byte("x")); err != nil {
							return
						}
						select {
						case progress <- struct{}{}:
						default:
						}
					}
				}()
				defer func() { _ = reader.Close(); <-filled }()
				select {
				case <-progress:
				case <-time.After(time.Second):
					require.FailNow(t, "stderr pipe filler did not start")
				}
			fillPipe:
				for {
					select {
					case <-progress:
					case <-time.After(100 * time.Millisecond):
						break fillPipe
					case <-filled:
						require.FailNow(t, "stderr pipe closed before it filled")
					}
				}
				started := time.Now()
				require.NoError(t, command.Process.Signal(syscall.SIGTERM))
				require.Eventually(t, func() bool {
					conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
					if err == nil {
						_ = conn.Close()
					}
					return err != nil
				}, time.Second, 10*time.Millisecond, "blocked logs must not delay closing the listener")
				select {
				case err := <-done:
					require.NoError(t, err, "blocked logs must not turn successful cleanup into exit status 1")
					assert.GreaterOrEqual(t, time.Since(started), shutdownTimeout)
				case <-time.After(shutdownTimeout + 5*time.Second):
					require.FailNow(t, "blocked logs prevented exit at the deadline")
				}
			})
		}
		for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
			for _, action := range []string{"drain", "secondSignal", "timeout"} {
				// Check the real 30-second deadline once; all commands share Run.
				if action == "timeout" && (name != "cmaas-api-proxy" || sig != syscall.SIGTERM) {
					continue
				}
				t.Run(fmt.Sprintf("%s/%s/%s", name, sig, action), func(t *testing.T) {
					if runtime.GOOS == "windows" {
						t.Skip("POSIX signals are not available on Windows")
					}
					reserved, err := net.Listen("tcp", "127.0.0.1:0")
					require.NoError(t, err)
					address := reserved.Addr().String()
					require.NoError(t, reserved.Close())
					command := exec.Command(binary, "--endpoint", "http://127.0.0.1:1/api/v1/services", "--listen", address, "--transparency-report-dir", t.TempDir())
					stderr, err := command.StderrPipe()
					require.NoError(t, err)
					require.NoError(t, command.Start())
					ready := make(chan string, 1)
					scanned := make(chan struct{})
					var logs strings.Builder
					go func() {
						defer close(scanned)
						defer close(ready)
						scanner := bufio.NewScanner(stderr)
						for scanner.Scan() {
							line := scanner.Text()
							logs.WriteString(line + "\n")
							if _, rest, ok := strings.Cut(line, "listening on "); ok {
								ready <- strings.Fields(rest)[0]
							}
						}
					}()
					// Drain stderr before Wait closes the pipe; read logs only after done.
					done := make(chan error, 1)
					go func() { <-scanned; done <- command.Wait() }()
					t.Cleanup(func() { _ = command.Process.Kill() })
					select {
					case loggedAddress := <-ready:
						require.Equal(t, address, loggedAddress, "proxy exited before logging startup")
					case <-time.After(30 * time.Second):
						require.FailNow(t, "proxy did not start")
					}
					var conn net.Conn
					require.Eventually(t, func() bool {
						conn, err = net.DialTimeout("tcp", address, 100*time.Millisecond)
						return err == nil
					}, 5*time.Second, 10*time.Millisecond)
					defer conn.Close()
					require.NoError(t, conn.SetDeadline(time.Now().Add(shutdownTimeout+5*time.Second)))
					path := "/v1/chat/completions"
					if name == "anthropic-proxy" {
						path = "/v1/messages"
					}
					// Keep a real handler active until the two-byte request body arrives.
					_, err = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n", path)
					require.NoError(t, err)
					reader := bufio.NewReader(conn)
					response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
					require.NoError(t, err)
					require.Equal(t, http.StatusContinue, response.StatusCode)
					require.NoError(t, response.Body.Close())
					started := time.Now()
					require.NoError(t, command.Process.Signal(sig))
					require.Eventually(t, func() bool {
						probe, dialErr := net.DialTimeout("tcp", address, 100*time.Millisecond)
						if dialErr == nil {
							_ = probe.Close()
						}
						return dialErr != nil
					}, 5*time.Second, 10*time.Millisecond, "shutdown must close the listener")
					select {
					case err := <-done:
						require.FailNow(t, "proxy exited before its active request completed", "%v\n%s", err, logs.String())
					case <-time.After(50 * time.Millisecond):
					}
					switch action {
					case "drain":
						_, err = io.WriteString(conn, "{}")
						require.NoError(t, err)
						response, err = http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
						require.NoError(t, err)
						assert.Equal(t, http.StatusBadRequest, response.StatusCode)
						_, err = io.ReadAll(response.Body)
						require.NoError(t, err)
						require.NoError(t, response.Body.Close())
					case "secondSignal":
						require.NoError(t, command.Process.Signal(sig))
					}
					wait := 5 * time.Second
					if action == "timeout" {
						wait += shutdownTimeout
					}
					select {
					case err := <-done:
						switch action {
						case "drain":
							assert.NoError(t, err, "%s", logs.String())
						case "secondSignal":
							var exitError *exec.ExitError
							require.ErrorAs(t, err, &exitError)
							status, ok := exitError.Sys().(syscall.WaitStatus)
							require.True(t, ok)
							assert.True(t, status.Signaled())
							assert.Equal(t, sig, status.Signal())
						case "timeout":
							var exitError *exec.ExitError
							require.ErrorAs(t, err, &exitError)
							assert.Equal(t, 1, exitError.ExitCode(), "%s", logs.String())
							assert.GreaterOrEqual(t, time.Since(started), shutdownTimeout)
							// The deadline may leave no time for a final error log.
							assert.Contains(t, logs.String(), "unfinished responses or audit writes may be interrupted at the deadline")
						}
					case <-time.After(wait):
						require.FailNow(t, "proxy exceeded its exit budget")
					}
				})
			}
		}
	}
}

// TestShutdownServerDrainsInference preserves complete responses and report writes
// for combined routes and legacy Completions using the real SDK against a synthetic gateway.
func TestShutdownServerDrainsInference(t *testing.T) {
	t.Setenv("CMAAS_GATEWAY_EXTRA_HEADERS", "")
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages", "/v1/completions"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", path, stream), func(t *testing.T) {
				g := newGatewayFixture(t)
				release := sync.OnceFunc(func() { close(g.streamRelease) })
				defer release()
				started := g.streamStarted
				backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, err := io.ReadAll(r.Body)
					if !assert.NoError(t, err) {
						return
					}
					_ = r.Body.Close()
					r.Body = io.NopCloser(bytes.NewReader(body))
					var req struct {
						Input struct{ Action string } `json:"input"`
					}
					if !assert.NoError(t, json.Unmarshal(body, &req)) {
						return
					}
					if !stream && req.Input.Action == "inference" {
						started <- struct{}{}
						select {
						case <-g.streamRelease:
						case <-r.Context().Done():
							return
						}
					}
					g.ServeHTTP(w, r)
				}))
				defer backend.Close()
				reports := t.TempDir()
				manager, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{Options: sdk.Options{
					Endpoint: backend.URL + "/api/v1/services", APIKey: "fixture-key",
					AllowAttestationFallback: true, TransparencyReportDir: reports,
				}})
				require.NoError(t, err)
				defer manager.Close()
				mode := Combined
				if path == "/v1/completions" {
					mode = OpenAI
				}
				server := httptest.NewServer(newRouter(mode, manager, config{maxConcurrency: 1}))
				defer func() { release(); server.Close() }()
				request := fixtureRequest(path, "fixture-key", "test-model", stream)
				if path == "/v1/completions" {
					body := fmt.Sprintf(`{"model":"test-model","prompt":"hello","stream":%t}`, stream)
					request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
				}
				request.URL.Scheme = "http"
				request.URL.Host = server.Listener.Addr().String()
				request.RequestURI = ""
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				request = request.WithContext(ctx)
				type result struct {
					status int
					body   string
					err    error
				}
				responseDone := make(chan result, 1)
				go func() {
					response, err := server.Client().Do(request)
					if err != nil {
						responseDone <- result{err: err}
						return
					}
					defer response.Body.Close()
					body, err := io.ReadAll(response.Body)
					responseDone <- result{response.StatusCode, string(body), err}
				}()
				select {
				case <-started:
				case <-ctx.Done():
					require.FailNow(t, "inference did not start")
				}
				done := make(chan error, 1)
				go func() { done <- shutdownServer(server.Config, manager.Close, 5*time.Second) }()
				require.Eventually(t, func() bool {
					conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 100*time.Millisecond)
					if err == nil {
						_ = conn.Close()
					}
					return err != nil
				}, time.Second, 10*time.Millisecond)
				select {
				case err := <-done:
					require.FailNow(t, "shutdown interrupted an active inference", "%v", err)
				case <-time.After(50 * time.Millisecond):
				}
				release()
				select {
				case response := <-responseDone:
					require.NoError(t, response.err)
					assert.Equal(t, http.StatusOK, response.status)
					assert.Contains(t, response.body, "fixture answer")
					if stream {
						terminal := "[DONE]"
						if path == "/v1/responses" {
							terminal = "event: response.completed"
						} else if path == "/v1/messages" {
							terminal = "event: message_stop"
						}
						assert.Contains(t, response.body, terminal)
					}
				case <-ctx.Done():
					require.FailNow(t, "inference did not finish")
				}
				require.NoError(t, <-done)
				files, err := filepath.Glob(filepath.Join(reports, "reports-*.jsonl"))
				require.NoError(t, err)
				require.Len(t, files, 1, "shutdown must wait for the transparency report")
				data, err := os.ReadFile(files[0])
				require.NoError(t, err)
				assert.Contains(t, string(data), "fixture-request")
			})
		}
	}
}

// TestShutdownServerDeadline cancels stalled handlers, including blocked writes.
func TestShutdownServerDeadline(t *testing.T) {
	for _, slowReader := range []bool{false, true} {
		t.Run(fmt.Sprintf("slowReader=%t", slowReader), func(t *testing.T) {
			handlerDone := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(handlerDone)
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				if slowReader {
					block := make([]byte, 64*1024)
					for {
						if _, err := w.Write(block); err != nil {
							return
						}
					}
				}
				<-r.Context().Done()
			}))
			defer server.Close()
			response, err := server.Client().Get(server.URL)
			require.NoError(t, err)
			defer response.Body.Close()
			closed := make(chan struct{})
			started := time.Now()
			err = shutdownServer(server.Config, func() error { close(closed); return nil }, 100*time.Millisecond)
			assert.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Less(t, time.Since(started), time.Second)
			select {
			case <-handlerDone:
			case <-time.After(time.Second):
				require.FailNow(t, "active connection was not closed")
			}
			select {
			case <-closed:
			case <-time.After(time.Second):
				require.FailNow(t, "cleanup was not attempted")
			}
		})
	}
}

// TestShutdownServerBlockedLogs keeps the cleanup result even when logging
// consumes the remaining budget, including cleanup errors and actual timeouts.
func TestShutdownServerBlockedLogs(t *testing.T) {
	for _, outcome := range []string{"success", "failure", "timeout"} {
		t.Run(outcome, func(t *testing.T) {
			reader, writer := io.Pipe()
			previous := log.Writer()
			log.SetOutput(writer)
			defer func() {
				_ = reader.Close()
				_ = writer.Close()
				log.SetOutput(previous)
			}()
			server := httptest.NewServer(http.NotFoundHandler())
			defer server.Close()
			release, finished := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			cleanupErr := errors.New("report close failed")
			started := time.Now()
			err := shutdownServer(server.Config, func() error {
				defer close(finished)
				if outcome == "timeout" {
					<-release
				}
				if outcome == "failure" {
					return cleanupErr
				}
				return nil
			}, 100*time.Millisecond)
			assert.GreaterOrEqual(t, time.Since(started), 100*time.Millisecond)
			assert.Less(t, time.Since(started), time.Second)
			switch outcome {
			case "success":
				assert.NoError(t, err)
			case "failure":
				assert.ErrorIs(t, err, cleanupErr)
			case "timeout":
				assert.ErrorIs(t, err, context.DeadlineExceeded)
			}
			unblock()
			<-finished
			// Release the logger and read its expected lines before restoring it.
			// This also verifies that cleanup failures are still logged once.
			readDone := make(chan string, 1)
			go func() {
				scanner := bufio.NewScanner(reader)
				var lines []string
				count := 1
				if err != nil {
					count++
				}
				for len(lines) < count && scanner.Scan() {
					lines = append(lines, scanner.Text())
				}
				readDone <- strings.Join(lines, "\n")
			}()
			select {
			case logs := <-readDone:
				assert.Contains(t, logs, "Shutting down;")
				if err != nil {
					assert.Contains(t, logs, err.Error())
				}
			case <-time.After(time.Second):
				require.FailNow(t, "shutdown logger did not finish after unblocking")
			}
		})
	}
}

// TestShutdownServerCleanupBudget applies the same deadline after HTTP draining,
// waits for successful cleanup, and propagates cleanup failures without hiding them.
func TestShutdownServerCleanupBudget(t *testing.T) {
	for _, outcome := range []string{"success", "failure", "timeout"} {
		t.Run(outcome, func(t *testing.T) {
			server := httptest.NewServer(http.NotFoundHandler())
			defer server.Close()
			entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			cleanupErr := errors.New("report close failed")
			done := make(chan error, 1)
			go func() {
				done <- shutdownServer(server.Config, func() error {
					close(entered)
					defer close(finished)
					<-release
					if outcome == "failure" {
						return cleanupErr
					}
					return nil
				}, 200*time.Millisecond)
			}()
			select {
			case <-entered:
			case <-time.After(time.Second):
				require.FailNow(t, "cleanup did not start")
			}
			select {
			case err := <-done:
				require.FailNow(t, "shutdown returned before cleanup finished", "%v", err)
			case <-time.After(20 * time.Millisecond):
			}
			if outcome != "timeout" {
				unblock()
			}
			select {
			case err := <-done:
				switch outcome {
				case "success":
					assert.NoError(t, err)
				case "failure":
					assert.ErrorIs(t, err, cleanupErr)
				case "timeout":
					assert.ErrorIs(t, err, context.DeadlineExceeded)
				}
			case <-time.After(time.Second):
				require.FailNow(t, "cleanup exceeded the total shutdown budget")
			}
			unblock()
			<-finished
		})
	}
}
