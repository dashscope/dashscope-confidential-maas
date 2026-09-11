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

import "strconv"

// CachedTokensFromUsage extracts the prefix-cache hit count the gateway
// reports via prompt_tokens_details.cached_tokens.
func CachedTokensFromUsage(u TokenUsage) int {
	if u.PromptTokensDetails == nil {
		return 0
	}
	switch v := u.PromptTokensDetails["cached_tokens"].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	}
	return 0
}

// CacheHitPct renders the prefix-cache hit ratio as a percentage string;
// "-" when the prompt token count is unknown (e.g. the request failed
// before usage).
func CacheHitPct(cached, promptTokens int) string {
	if promptTokens <= 0 {
		return "-"
	}
	return strconv.FormatFloat(float64(cached)/float64(promptTokens)*100, 'f', 1, 64) + "%"
}
