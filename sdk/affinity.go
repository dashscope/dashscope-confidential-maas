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
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AffinityHeaders enumerates the request headers consulted for session
// affinity, in priority order. First non-empty value wins.
//
//   - X-DashScope-CMaaS-Proxy-Affinity: explicit proxy contract (highest).
//   - X-Claude-Code-Session-Id: Claude Code native session header.
//   - x-opencode-session: OpenCode native session header (variant provider path).
//   - x-session-affinity: OpenCode native session header (standard AI SDK path).
//   - x-deepseek-harness-session-id: DeepSeek harness session header.
//
// When every listed header is absent the resolver falls back to the
// content-based strategy documented on ResolveAffinity.
var AffinityHeaders = []string{
	"X-DashScope-CMaaS-Proxy-Affinity",
	"X-Claude-Code-Session-Id",
	"x-opencode-session",
	"x-session-affinity",
	"x-deepseek-harness-session-id",
}

// AffinityFromHeaders returns the first non-empty value among the recognized
// session headers (AffinityHeaders, in priority order), or "" when the client
// supplied none. ResolveAffinity uses it for its header pass; proxies also
// use it to decide whether a protocol-level session hint (for example
// OpenAI's prompt_cache_key) may be injected without overriding a native
// header.
func AffinityFromHeaders(h http.Header) string {
	for _, name := range AffinityHeaders {
		if v := h.Get(name); v != "" {
			return v
		}
	}
	return ""
}

// DefaultAffinityLongRequestTokens is the estimated-token threshold for
// content-based affinity. Without a session header, requests below this
// threshold use randomly selected sessions.
const DefaultAffinityLongRequestTokens = 8192

// DefaultAffinityHashWindowTokens is the estimated-token budget shared by
// tools and leading messages for content-based affinity. Complete tools
// and messages through the first non-system message are always included,
// even when they exceed this budget.
const DefaultAffinityHashWindowTokens = 8192

// randomAffinityPrefix is the sentinel affinity ResolveAffinity returns for
// short requests; the SessionManager remaps it onto a pooled short-session
// shard (randomShortShardAffinity) before deriving the session ID.
const randomAffinityPrefix = "auto:rand:"

// shortShardAffinityPrefix marks the pooled shard keys that short header-less
// requests are spread across, so they reuse cached sessions instead of
// negotiating a fresh one per call.
const shortShardAffinityPrefix = "auto:shard:"

func isRandomAffinity(affinity string, headers http.Header) bool {
	return strings.HasPrefix(affinity, randomAffinityPrefix) && AffinityFromHeaders(headers) == ""
}

func randomShortShardAffinity(shards int) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return shortShardAffinityPrefix + "0"
	}
	return shortShardAffinityPrefix + strconv.Itoa(int(binary.BigEndian.Uint32(b[:])%uint32(shards)))
}

// ResolveAffinity selects an affinity key from session headers or request content.
//
// Resolution order (first non-empty wins):
//  1. Known session headers (AffinityHeaders, in priority order)
//  2. "auto:empty" when no messages are available
//  3. Short requests (estimated tokens below longRequestTokens): the random
//     sentinel, which the SessionManager remaps onto a pooled short-session
//     shard, spreading load across a bounded set of sessions
//  4. Long requests: deterministic hash of the leading messages and tools
//
// Tools and leading whole messages share the windowTokens budget. All tools
// and messages through the first non-system message are included, even if
// they exceed the budget. Affinity may change while the window is filling
// or when its content changes. Sampling parameters are excluded.
// Non-positive thresholds use their corresponding defaults.
func ResolveAffinity(h http.Header, messages []Message, tools []Tool, longRequestTokens, windowTokens int) string {
	if v := AffinityFromHeaders(h); v != "" {
		return v
	}

	if len(messages) == 0 {
		return "auto:empty"
	}

	if longRequestTokens <= 0 {
		longRequestTokens = DefaultAffinityLongRequestTokens
	}

	longRequest, toolsJSON := tokensExceedThreshold(messages, tools, longRequestTokens)
	if !longRequest {
		return randomAffinityPrefix
	}

	messages = leadingWindowMessages(messages, tools, toolsJSON, windowTokens)
	payload := struct {
		Messages []Message `json:"messages"`
		Tools    []Tool    `json:"tools,omitempty"`
	}{Messages: messages, Tools: tools}
	raw, err := json.Marshal(payload)
	if err != nil {
		return randomAffinityPrefix
	}
	sum := sha256.Sum256(raw)
	return "auto:hash:" + hex.EncodeToString(sum[:])[:16]
}

// tokensExceedThreshold stops counting at threshold and returns any tools JSON
// already encoded, for reuse when selecting the hash window.
func tokensExceedThreshold(messages []Message, tools []Tool, threshold int) (bool, []byte) {
	c := tokenCounter{threshold: threshold}
	for _, m := range messages {
		if c.add(m.Role) || c.add(m.Content) {
			return true, nil
		}
		for _, part := range m.ContentParts {
			if c.add(part.Text) {
				return true, nil
			}
		}
		if c.add(m.ReasoningContent) {
			return true, nil
		}
		for _, tc := range m.ToolCalls {
			if c.add(tc.Function.Name) || c.add(tc.Function.Arguments) {
				return true, nil
			}
		}
	}
	if len(tools) > 0 {
		if raw, err := json.Marshal(tools); err == nil {
			return c.addBytes(raw), raw
		}
	}
	return false, nil
}

// leadingWindowMessages shares the budget between tools and whole messages,
// always including the first non-system message.
func leadingWindowMessages(messages []Message, tools []Tool, toolsJSON []byte, windowTokens int) []Message {
	if windowTokens <= 0 {
		windowTokens = DefaultAffinityHashWindowTokens
	}
	c := tokenCounter{threshold: windowTokens}
	n := 0
	anchored := false
	for _, m := range messages {
		n++
		c.add(m.Role)
		c.add(m.Content)
		for _, part := range m.ContentParts {
			c.add(part.Text)
		}
		c.add(m.ReasoningContent)
		for _, tc := range m.ToolCalls {
			if c.add(tc.Function.Name) || c.add(tc.Function.Arguments) {
				break
			}
		}
		if !anchored && m.Role != "system" {
			anchored = true
			if !c.crossed && toolsJSON == nil && len(tools) > 0 {
				if raw, err := json.Marshal(tools); err == nil {
					toolsJSON = raw
				}
			}
			c.addBytes(toolsJSON)
		}
		if anchored && c.crossed {
			break
		}
	}
	return messages[:n]
}

// tokenCounter estimates each Han rune as 3/5 of a token and every other
// byte as 1/4 of a token. Counting stops at threshold when it is positive.
type tokenCounter struct {
	hanRunes   int
	otherBytes int
	threshold  int
	crossed    bool
}

// add feeds s into the counter. It returns true once the running estimate
// has crossed the configured threshold (and is a no-op afterwards), letting
// callers bail out of further scanning immediately.
func (c *tokenCounter) add(s string) bool {
	if c.crossed {
		return true
	}
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if unicode.Is(unicode.Han, r) {
			c.hanRunes++
		} else {
			c.otherBytes += size
		}
		s = s[size:]
		if c.threshold > 0 && c.hanRunes*3/5+c.otherBytes/4 >= c.threshold {
			c.crossed = true
			return true
		}
	}
	return false
}

// addBytes counts encoded tools without copying them into a string.
func (c *tokenCounter) addBytes(b []byte) bool {
	if c.crossed {
		return true
	}
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if unicode.Is(unicode.Han, r) {
			c.hanRunes++
		} else {
			c.otherBytes += size
		}
		b = b[size:]
		if c.threshold > 0 && c.hanRunes*3/5+c.otherBytes/4 >= c.threshold {
			c.crossed = true
			return true
		}
	}
	return false
}

// tokens returns the current exact estimate. It is meaningful only when the
// counter has not short-circuited (threshold == 0 or the threshold was never
// reached); once crossed, callers should consult crossed, not this value.
func (c *tokenCounter) tokens() int {
	return c.hanRunes*3/5 + c.otherBytes/4
}

// estimateTokens approximates the prompt token count of messages + tools by
// walking the whole input. It is retained for calibration and tests; the
// hot affinity paths use the short-circuiting tokenCounter instead.
func estimateTokens(messages []Message, tools []Tool) int {
	c := tokenCounter{}
	for _, m := range messages {
		c.add(m.Role)
		c.add(m.Content)
		for _, part := range m.ContentParts {
			c.add(part.Text)
		}
		c.add(m.ReasoningContent)
		for _, tc := range m.ToolCalls {
			c.add(tc.Function.Name)
			c.add(tc.Function.Arguments)
		}
	}
	if len(tools) > 0 {
		if raw, err := json.Marshal(tools); err == nil {
			c.add(string(raw))
		}
	}
	return c.tokens()
}
