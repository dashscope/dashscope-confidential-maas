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
	"crypto/sha256"
	"encoding/hex"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveAffinityProxyHeaderWins(t *testing.T) {
	h := http.Header{}
	h.Set("X-DashScope-CMaaS-Proxy-Affinity", "my-affinity")
	h.Set("X-Claude-Code-Session-Id", "claude-session")

	got := ResolveAffinity(h, []Message{{Role: "user", Content: "hello"}}, nil, 0, 0)

	assert.Equal(t, "my-affinity", got)
}

func TestResolveAffinityProxyHeaderIsCanonicalized(t *testing.T) {
	h := http.Header{}
	h.Set("x-dashscope-cmaas-proxy-affinity", "canonical")

	got := ResolveAffinity(h, nil, nil, 0, 0)

	assert.Equal(t, "canonical", got)
}

func TestResolveAffinityClaudeCodeSession(t *testing.T) {
	h := http.Header{}
	h.Set("X-Claude-Code-Session-Id", "claude-abc")

	got := ResolveAffinity(h, nil, nil, 0, 0)
	assert.Equal(t, "claude-abc", got)
}

func TestResolveAffinityOpenCodeSession(t *testing.T) {
	h := http.Header{}
	h.Set("x-opencode-session", "opencode-xyz")

	got := ResolveAffinity(h, nil, nil, 0, 0)
	assert.Equal(t, "opencode-xyz", got)
}

func TestResolveAffinityOpenCodeStandardSessionAffinity(t *testing.T) {
	h := http.Header{}
	h.Set("x-session-affinity", "ses_standard-path")

	got := ResolveAffinity(h, nil, nil, 0, 0)
	assert.Equal(t, "ses_standard-path", got)
}

func TestResolveAffinityDeepSeekHarnessSession(t *testing.T) {
	h := http.Header{}
	h.Set("x-deepseek-harness-session-id", "deepseek-session")

	got := ResolveAffinity(h, nil, nil, 0, 0)
	assert.Equal(t, "deepseek-session", got)
}

func TestResolveAffinityProxyHeaderBeatsClaudeSession(t *testing.T) {
	h := http.Header{}
	h.Set("X-DashScope-CMaaS-Proxy-Affinity", "proxy-wins")
	h.Set("X-Claude-Code-Session-Id", "claude-loses")

	got := ResolveAffinity(h, nil, nil, 0, 0)
	assert.Equal(t, "proxy-wins", got)
}

func TestResolveAffinityIgnoresEmptyHeaderValues(t *testing.T) {
	h := http.Header{}
	h.Set("X-DashScope-CMaaS-Proxy-Affinity", "")

	got := ResolveAffinity(h, []Message{{Role: "user", Content: strings.Repeat("hello ", 2000)}}, nil, 0, 0)

	assert.Contains(t, got, "auto:", "empty header values should fall through to the content strategy")
}

func TestResolveAffinityEmptyMessagesFallback(t *testing.T) {
	got := ResolveAffinity(http.Header{}, nil, nil, 0, 0)
	assert.Equal(t, "auto:empty", got)
}

func TestResolveAffinityShortRequestGetsRandomSentinel(t *testing.T) {
	msgs := []Message{{Role: "user", Content: "single short prompt"}}

	got := ResolveAffinity(http.Header{}, msgs, nil, 0, 0)

	assert.Equal(t, randomAffinityPrefix, got, "short requests return the random sentinel for the manager to shard")
	assert.True(t, isRandomAffinity(got, nil))
}

func TestIsRandomAffinityExplicitHeaders(t *testing.T) {
	// Explicit session headers must not be interpreted as the random sentinel.
	for _, name := range AffinityHeaders {
		for _, value := range []string{randomAffinityPrefix, randomAffinityPrefix + "customer-session"} {
			h := http.Header{}
			h.Set(name, value)
			assert.False(t, isRandomAffinity(value, h), "header=%s value=%s", name, value)
		}
	}
}

func TestResolveAffinityLongRequestIsStable(t *testing.T) {
	msgs := []Message{
		{Role: "system", Content: "You are a helpful assistant."},
		{Role: "user", Content: strings.Repeat("The quick brown fox jumps over the lazy dog. ", 800)},
	}

	id1 := ResolveAffinity(http.Header{}, msgs, nil, 0, 0)
	id2 := ResolveAffinity(http.Header{}, msgs, nil, 0, 0)

	assert.True(t, strings.HasPrefix(id1, "auto:hash:"))
	assert.Equal(t, id1, id2, "long requests must route deterministically")
}

func TestResolveAffinityLongRequestStableAcrossTurns(t *testing.T) {
	head := []Message{
		{Role: "system", Content: "You are a helpful assistant."},
		{Role: "user", Content: strings.Repeat("Write about the sea. ", 1700)},
	}
	later := append([]Message{}, head...)
	later = append(later,
		Message{Role: "assistant", Content: "The waves crash upon the shore."},
		Message{Role: "user", Content: "Make it longer"},
	)

	id1 := ResolveAffinity(http.Header{}, head, nil, 0, 0)
	id2 := ResolveAffinity(http.Header{}, later, nil, 0, 0)

	assert.True(t, strings.HasPrefix(id1, "auto:hash:"))
	assert.Equal(t, id1, id2, "tail growth must not change the hash window")
}

// TestResolveAffinitySharedSystemPrefixDoesNotCollide reproduces the coding-
// harness case: every conversation opens with the same large system prompt
// (bigger than the old 8KB byte window, so the previous scheme hashed identical
// content for all of them). The anchored token window extends through the
// first non-system message, so different tasks must get different affinities.
func TestResolveAffinitySharedSystemPrefixDoesNotCollide(t *testing.T) {
	system := strings.Repeat("You are a coding assistant. Follow these rules. ", 800) // ~38KB, ~9.6K est. tokens

	idA := ResolveAffinity(http.Header{}, []Message{
		{Role: "system", Content: system},
		{Role: "user", Content: "implement feature A"},
	}, nil, 0, 0)
	idB := ResolveAffinity(http.Header{}, []Message{
		{Role: "system", Content: system},
		{Role: "user", Content: "implement feature B"},
	}, nil, 0, 0)

	assert.True(t, strings.HasPrefix(idA, "auto:hash:"))
	assert.True(t, strings.HasPrefix(idB, "auto:hash:"))
	assert.NotEqual(t, idA, idB, "shared system prefix must not collapse conversations onto one session")
}

// TestResolveAffinityAnchoredWindowStableAcrossTurns verifies the anchored
// window stays identical as the conversation grows past the first exchange.
func TestResolveAffinityAnchoredWindowStableAcrossTurns(t *testing.T) {
	system := strings.Repeat("You are a coding assistant. Follow these rules. ", 800)
	turn1 := []Message{
		{Role: "system", Content: system},
		{Role: "user", Content: "implement feature A"},
	}
	turn2 := append(append([]Message{}, turn1...),
		Message{Role: "assistant", Content: "done"},
		Message{Role: "user", Content: "now add tests"},
	)

	id1 := ResolveAffinity(http.Header{}, turn1, nil, 0, 0)
	id2 := ResolveAffinity(http.Header{}, turn2, nil, 0, 0)

	assert.Equal(t, id1, id2, "anchored window must be stable across turns")
}

// TestResolveAffinityWindowRespectsTokenBudget verifies the window cuts at the
// token budget once the anchor is passed: content beyond the window does not
// affect the hash, content inside it does.
func TestResolveAffinityWindowRespectsTokenBudget(t *testing.T) {
	filler := strings.Repeat("f", 400) // ~101 est. tokens incl. role
	prefix := []Message{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "anchor"},
		{Role: "assistant", Content: filler},
		{Role: "user", Content: filler},
		{Role: "assistant", Content: filler},
	}
	// windowTokens=250: anchor at message 1, budget crossed inside message 4,
	// so the window covers the first five messages.
	msgsA := append(append([]Message{}, prefix...), Message{Role: "user", Content: "tail A"})
	msgsB := append(append([]Message{}, prefix...), Message{Role: "user", Content: "tail B"})
	inside := append([]Message{}, prefix...)
	inside[2] = Message{Role: "assistant", Content: strings.Repeat("g", 400)}

	idA := ResolveAffinity(http.Header{}, msgsA, nil, 10, 250)
	idB := ResolveAffinity(http.Header{}, msgsB, nil, 10, 250)
	idInside := ResolveAffinity(http.Header{}, inside, nil, 10, 250)

	assert.Equal(t, idA, idB, "content beyond the window must not affect the hash")
	assert.NotEqual(t, idA, idInside, "content inside the window must affect the hash")
}

func TestResolveAffinityDifferentLongContentDifferentHash(t *testing.T) {
	msgsA := []Message{{Role: "user", Content: strings.Repeat("cats ", 7000)}}
	msgsB := []Message{{Role: "user", Content: strings.Repeat("dogs ", 7000)}}

	idA := ResolveAffinity(http.Header{}, msgsA, nil, 0, 0)
	idB := ResolveAffinity(http.Header{}, msgsB, nil, 0, 0)

	assert.NotEqual(t, idA, idB)
}

func TestResolveAffinityToolsShiftShortToLong(t *testing.T) {
	msgs := []Message{{Role: "user", Content: strings.Repeat("x", 2000)}}
	tools := []Tool{{
		Type: "function",
		Function: FunctionSchema{
			Name:        "read_file",
			Description: strings.Repeat("read a file from the workspace ", 300),
			Parameters:  map[string]interface{}{"type": "object"},
		},
	}}

	with := ResolveAffinity(http.Header{}, msgs, tools, 1000, 0)

	withoutThreshold := ResolveAffinity(http.Header{}, msgs, nil, 1000, 0)
	assert.True(t, strings.HasPrefix(withoutThreshold, "auto:rand:"), "without tools the request stays short")
	assert.True(t, strings.HasPrefix(with, "auto:hash:"), "tools participate in the size estimate")
}

func TestResolveAffinityToolsCountTowardWindow(t *testing.T) {
	// Count tools without dropping the first non-system message from the hash.
	for _, tt := range []struct {
		name        string
		systemBytes int
		toolBytes   int
	}{
		{name: "ToolsFillWindow", systemBytes: 100, toolBytes: 36000},
		{name: "ToolsAndMessagesFillWindow", systemBytes: 24000, toolBytes: 12000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			head := []Message{
				{Role: "system", Content: strings.Repeat("s", tt.systemBytes)},
				{Role: "user", Content: "implement feature A"},
			}
			tools := []Tool{{Type: "function", Function: FunctionSchema{
				Name: "read_file", Description: strings.Repeat("t", tt.toolBytes) + " <path> & 中文",
				Parameters: map[string]interface{}{"type": "object"},
			}}}
			affinity := ResolveAffinity(nil, head, tools, 0, 0)
			raw, err := json.Marshal(struct {
				Messages []Message `json:"messages"`
				Tools    []Tool    `json:"tools,omitempty"`
			}{Messages: head, Tools: tools})
			require.NoError(t, err)
			sum := sha256.Sum256(raw)
			assert.Equal(t, "auto:hash:"+hex.EncodeToString(sum[:])[:16], affinity, "reusing tools JSON must preserve the hash payload")
			for _, replySize := range []int{100, 40000} {
				later := append(append([]Message{}, head...),
					Message{Role: "assistant", Content: strings.Repeat("r", replySize)},
					Message{Role: "user", Content: "now add tests"},
				)
				assert.Equal(t, affinity, ResolveAffinity(nil, later, tools, 0, 0), "tail growth must not change the window, even after messages alone exceed the threshold")
			}
			head[1].Content = "implement feature B"
			assert.NotEqual(t, affinity, ResolveAffinity(nil, head, tools, 0, 0), "tools must not crowd out the conversation anchor")
			head[1].Content = "implement feature A"
			tools[0].Function.Description += "different tool behavior"
			assert.NotEqual(t, affinity, ResolveAffinity(nil, head, tools, 0, 0), "tools must still participate in full")
		})
	}
}

func TestResolveAffinityToolCallsCountTowardWindow(t *testing.T) {
	// Historical tool calls share the message budget and keep later turns outside a full window.
	arguments := `{"content":"` + strings.Repeat("code", 5000) + `"}`
	head := []Message{
		{Role: "user", Content: "write two files"},
		{Role: "assistant", ToolCalls: []ToolCall{
			{ID: "call-1", Type: "function", Function: FunctionCall{Name: "write_file", Arguments: arguments}},
			{ID: "call-2", Type: "function", Function: FunctionCall{Name: "write_file", Arguments: arguments}},
		}},
	}
	expectedTokens := (len("userwrite two filesassistant") + 2*(len("write_file")+len(arguments))) / 4
	assert.Equal(t, expectedTokens, estimateTokens(head, nil))
	affinity := ResolveAffinity(nil, head, nil, 0, 0)
	assert.True(t, strings.HasPrefix(affinity, "auto:hash:"))
	for _, replySize := range []int{2, 40000} {
		later := append(append([]Message{}, head...),
			Message{Role: "tool", ToolCallID: "call-1", Content: strings.Repeat("r", replySize)},
			Message{Role: "tool", ToolCallID: "call-2", Content: "ok"},
			Message{Role: "user", Content: "now add tests"},
		)
		assert.Equal(t, len(head), len(leadingWindowMessages(later, nil, nil, 0)))
		assert.Equal(t, affinity, ResolveAffinity(nil, later, nil, 0, 0))
	}
	assert.Equal(t, "explicit", ResolveAffinity(http.Header{"X-Session-Affinity": {"explicit"}}, head, nil, 0, 0))
	head[1].ToolCalls[1].Function.Arguments += " "
	assert.NotEqual(t, affinity, ResolveAffinity(nil, head, nil, 0, 0))
}

func TestResolveAffinityToolCallsBeyondWindow(t *testing.T) {
	// Tool calls after an already full window must not change affinity.
	head := []Message{
		{Role: "system", Content: strings.Repeat("s", 34000)},
		{Role: "user", Content: "write a file"},
	}
	later := append(append([]Message{}, head...), Message{Role: "assistant", ToolCalls: []ToolCall{
		{ID: "call-1", Type: "function", Function: FunctionCall{Name: "write_file", Arguments: `{"content":"` + strings.Repeat("code", 10000) + `"}`}},
	}})
	assert.Equal(t, ResolveAffinity(nil, head, nil, 0, 0), ResolveAffinity(nil, later, nil, 0, 0))
}

func TestTokenCounterBytesMatchString(t *testing.T) {
	// Byte input must use the same weights and early stopping as message strings.
	for _, input := range []string{"", "ascii text", "中文🙂abc", "a\xff\xe4\xb8", strings.Repeat("工具 definition ", 300)} {
		for _, threshold := range []int{0, 1, 64, 8192} {
			textCounter := tokenCounter{threshold: threshold}
			byteCounter := tokenCounter{threshold: threshold}
			textCounter.add("prefix")
			byteCounter.add("prefix")
			assert.Equal(t, textCounter.add(input), byteCounter.addBytes([]byte(input)))
			assert.Equal(t, textCounter, byteCounter)
			assert.Equal(t, textCounter.add(input), byteCounter.addBytes([]byte(input)))
			assert.Equal(t, textCounter, byteCounter)
		}
	}
}

func TestResolveAffinityInvalidToolsFallback(t *testing.T) {
	// Failed tools encoding must still return the random sentinel.
	tools := []Tool{{Type: "function", Function: FunctionSchema{
		Name: "invalid", Parameters: map[string]interface{}{"unsupported": make(chan int)},
	}}}
	for _, size := range []int{100, 40000} {
		messages := []Message{{Role: "user", Content: strings.Repeat("x", size)}}
		assert.Equal(t, randomAffinityPrefix, ResolveAffinity(nil, messages, tools, 0, 0))
	}
}

func TestApproxContentTokensCalibration(t *testing.T) {
	chinese := Message{Role: "user", Content: strings.Repeat("汉字", 1000)}
	english := Message{Role: "user", Content: strings.Repeat("abcd", 1000)}

	zh := estimateTokens([]Message{chinese}, nil)
	en := estimateTokens([]Message{english}, nil)

	// +1 comes from the "user" role (4 ASCII bytes / 4).
	assert.Equal(t, 1201, zh, "2000 CJK chars -> 2000*3/5 + role")
	assert.Equal(t, 1001, en, "4000 ASCII bytes -> 4000/4 + role")
}

func TestReasoningHistoryAffinityAccountsForPromptSize(t *testing.T) {
	// Long reasoning-only history must use deterministic affinity instead of short-request shards.
	messages := []Message{{Role: "assistant", ReasoningContent: strings.Repeat("a", 4096)}}
	affinity := ResolveAffinity(nil, messages, nil, 100, 100)
	assert.True(t, strings.HasPrefix(affinity, "auto:hash:"))
	assert.Equal(t, affinity, ResolveAffinity(nil, messages, nil, 100, 100))
	assert.Equal(t, "explicit", ResolveAffinity(http.Header{"X-Session-Affinity": []string{"explicit"}}, messages, nil, 100, 100))
	messages[0].ReasoningContent = ""
	assert.Equal(t, randomAffinityPrefix, ResolveAffinity(nil, messages, nil, 100, 100))
}
