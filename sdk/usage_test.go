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
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCacheHitPct(t *testing.T) {
	assert.Equal(t, "-", CacheHitPct(0, 0), "no usage data must not print a bogus ratio")
	assert.Equal(t, "-", CacheHitPct(10, 0))
	assert.Equal(t, "99.7%", CacheHitPct(8000, 8027))
	assert.Equal(t, "0.0%", CacheHitPct(0, 1000))
}

func TestCachedTokensFromUsage(t *testing.T) {
	assert.Equal(t, 0, CachedTokensFromUsage(TokenUsage{}))
	assert.Equal(t, 0, CachedTokensFromUsage(TokenUsage{PromptTokensDetails: map[string]interface{}{"other": 1}}))
	assert.Equal(t, 8000, CachedTokensFromUsage(TokenUsage{PromptTokensDetails: map[string]interface{}{"cached_tokens": float64(8000)}}))
}
