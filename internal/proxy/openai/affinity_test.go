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

package openai

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

func TestPromptCacheKeyHint(t *testing.T) {
	assert.Equal(t, "", promptCacheKeyHint(""))
	assert.Equal(t, "", promptCacheKeyHint("   "))
	assert.Equal(t, "", promptCacheKeyHint("bad\r\nvalue"))
	assert.Equal(t, "", promptCacheKeyHint(strings.Repeat("x", maxAffinityHintBytes+1)))
	assert.Equal(t, "auto:pck:session-123", promptCacheKeyHint("session-123"))
}

func TestAffinityHeadersInjectsHintWhenNoSessionHeader(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/json")

	got := affinityHeaders(h, "auto:pck:session-123")

	assert.Equal(t, "auto:pck:session-123", got.Get(cmaasProxyAffinityHeader))
	assert.Empty(t, h.Get(cmaasProxyAffinityHeader), "the caller's headers must not be mutated")
}

func TestAffinityHeadersKeepsNativeSessionHeader(t *testing.T) {
	for _, name := range sdk.AffinityHeaders {
		h := http.Header{}
		h.Set(name, "native-session")

		got := affinityHeaders(h, "auto:pck:session-123")

		assert.NotEqual(t, "auto:pck:session-123", got.Get(cmaasProxyAffinityHeader), "hint must not override native header %s", name)
		assert.Equal(t, "native-session", got.Get(name))
	}
}

func TestAffinityHeadersEmptyHintPassthrough(t *testing.T) {
	h := http.Header{}
	assert.Equal(t, h, affinityHeaders(h, ""))
}

// TestPromptCacheKeySessionAffinity checks the gateway traffic from both OpenAI handlers.
func TestPromptCacheKeySessionAffinity(t *testing.T) {
	for _, endpoint := range []struct {
		path, input, done string
	}{
		{"/v1/chat/completions", `"messages":[{"role":"user","content":%q}]`, "[DONE]"},
		{"/v1/responses", `"input":%q`, "response.completed"},
	} {
		t.Run(endpoint.path, func(t *testing.T) {
			backend := newFakeBackend(t, "ok")
			var calls []string
			backend.inspectRequest = func(action string, headers http.Header, body []byte) {
				calls = append(calls, action+" "+headers.Get("X-DashScope-SessionId"))
				assert.Empty(t, headers.Get(cmaasProxyAffinityHeader))
				assert.NotContains(t, fmt.Sprint(headers), "local-key")
				assert.NotContains(t, string(body), "prompt_cache_key")
				assert.NotContains(t, string(body), "local-key")
			}
			h, cleanup := newSessionManagerHandler(t, backend)
			defer cleanup()

			send := func(message, keyField, header string, stream bool, status int) {
				t.Helper()
				body := fmt.Sprintf(`{"model":"test-model",%s,"stream":%t%s}`,
					fmt.Sprintf(endpoint.input, message), stream, keyField)
				req := httptest.NewRequest(http.MethodPost, endpoint.path, strings.NewReader(body))
				if header != "" {
					req.Header.Set("x-session-affinity", header)
				}
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, req)
				require.Equal(t, status, rr.Code, rr.Body.String())
				if stream {
					require.Contains(t, rr.Body.String(), endpoint.done)
				}
			}

			const key = `,"prompt_cache_key":"local-key"`
			send("hello", key, "", false, http.StatusOK)
			send("continue", key, "", true, http.StatusOK)
			send("hello", "", "native-session", false, http.StatusOK)
			send("continue", key, "native-session", true, http.StatusOK)
			send("invalid", `,"prompt_cache_key":17`, "native-session", false, http.StatusBadRequest)

			// One negotiation and two inferences per session. The single short-request
			// shard would also reuse a session if the handler silently dropped the key.
			sessionID := func(affinity string) string {
				sum := sha256.Sum256([]byte("test-model\x00" + affinity))
				return fmt.Sprintf("cmaas-%x", sum[:12])
			}
			bodyID, headerID := sessionID("auto:pck:local-key"), sessionID("native-session")
			assert.Equal(t, []string{
				"key_negotiation " + bodyID, "inference " + bodyID, "inference " + bodyID,
				"key_negotiation " + headerID, "inference " + headerID, "inference " + headerID,
			}, calls)
		})
	}
}
