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
	"github.com/stretchr/testify/require"
)

// TestRouteForModel verifies model names resolve to the expected DashScope task tuple.
func TestRouteForModel(t *testing.T) {
	cases := []struct {
		name     string
		model    string
		wantTask string
	}{
		// Text generation
		{"qwen3-max", "qwen3-max", dashScopeTaskTextGeneration},
		{"qwen3-max suffix", "qwen3-max-001", dashScopeTaskTextGeneration},
		{"qwen3.7-max wins over qwen3.7", "qwen3.7-max-2026", dashScopeTaskTextGeneration},
		{"glm-5.1", "glm-5.1-chat", dashScopeTaskTextGeneration},
		{"glm-5.1 with deployment prefix", "cmaas-glm-5.1", dashScopeTaskTextGeneration},
		{"glm-5.2", "glm-5.2-chat", dashScopeTaskTextGeneration},
		{"glm-5.2 with deployment prefix", "cmaas-glm-5.2", dashScopeTaskTextGeneration},
		{"deepseek-v3", "deepseek-v3", dashScopeTaskTextGeneration},
		{"deepseek-v3.2 wins over deepseek-v3", "deepseek-v3.2-instruct", dashScopeTaskTextGeneration},
		{"deepseek-v4-pro", "deepseek-v4-pro-001", dashScopeTaskTextGeneration},
		{"deepseek-v4-flash", "deepseek-v4-flash", dashScopeTaskTextGeneration},

		// Multimodal generation
		{"qwen3.5 base", "qwen3.5-plus", dashScopeTaskMultimodalGeneration},
		{"qwen3.5 with deployment prefix", "cmaas-qwen3.5", dashScopeTaskMultimodalGeneration},
		{"qwen3.6 base", "qwen3.6-plus-397b", dashScopeTaskMultimodalGeneration},
		{"qwen3.7 base", "qwen3.7-plus", dashScopeTaskMultimodalGeneration},
		{"qwen3.7 with deployment prefix", "cmaas-qwen3.7", dashScopeTaskMultimodalGeneration},
		{"kimi-k2.6", "kimi-k2.6-vl", dashScopeTaskMultimodalGeneration},
		{"MiniMax-M2.5 case-insensitive", "MiniMax-M2.5-Vision", dashScopeTaskMultimodalGeneration},

		// Unknown → text-generation fallback
		{"unknown model", "some-future-model-xyz", dashScopeTaskTextGeneration},
		{"empty", "", dashScopeTaskTextGeneration},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := routeForModel(tc.model)
			assert.Equal(t, tc.wantTask, got.task)
			assert.Equal(t, dashScopeTaskGroupAIGC, got.taskGroup)
			assert.Equal(t, dashScopeFunctionGeneration, got.function)
		})
	}
}

// TestHTTPEndpointForRoute verifies DashScope HTTP endpoints are normalized from the model route.
func TestHTTPEndpointForRoute(t *testing.T) {
	textRoute := routeForModel("qwen3-max")
	multimodalRoute := routeForModel("qwen3.5-plus")

	cases := []struct {
		name     string
		endpoint string
		route    modelRoute
		want     string
		wantErr  bool
	}{
		{
			name:     "host root is rejected",
			endpoint: "https://dashscope.aliyuncs.com",
			route:    textRoute,
			wantErr:  true,
		},
		{
			name:     "services root",
			endpoint: "https://dashscope.aliyuncs.com/api/v1/services/",
			route:    multimodalRoute,
			want:     "https://dashscope.aliyuncs.com/api/v1/services/aigc/multimodal-generation/generation",
		},
		{
			name:     "full service path is rejected",
			endpoint: "https://dashscope.aliyuncs.com/api/v1/services/aigc/text-generation/generation",
			route:    multimodalRoute,
			wantErr:  true,
		},
		{
			name:     "custom path is rejected",
			endpoint: "https://example.com/custom/path",
			route:    textRoute,
			wantErr:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := httpEndpointForRoute(tc.endpoint, tc.route)

			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
