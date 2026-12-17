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
	"net/http"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// maxAffinityHintBytes bounds client-supplied affinity hints; they become
// in-memory session map keys, so unbounded values would waste memory.
const maxAffinityHintBytes = 512

// promptCacheKeyHint derives a session-affinity hint from the OpenAI
// prompt_cache_key request field. Coding agents (e.g. codex) set it to a
// stable conversation identifier so providers can route one conversation to
// the node holding its prefix cache. Returns "" when unusable.
func promptCacheKeyHint(key string) string {
	key = strings.TrimSpace(key)
	if key == "" || len(key) > maxAffinityHintBytes || strings.ContainsAny(key, "\r\n") {
		return ""
	}
	return "auto:pck:" + key
}

// affinityHeaders returns the request headers carrying the proxy affinity
// hint, unless the client already supplied a recognized session header.
// The hint is only consulted by the SDK's affinity resolution; it is never
// forwarded to the gateway.
func affinityHeaders(h http.Header, hint string) http.Header {
	if hint == "" || sdk.AffinityFromHeaders(h) != "" {
		return h
	}
	cloned := h.Clone()
	cloned.Set(cmaasProxyAffinityHeader, hint)
	return cloned
}
