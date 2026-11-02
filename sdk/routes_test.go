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
		{"glm-5.3", "glm-5.3", dashScopeTaskTextGeneration},
		{"glm-5.3 with deployment prefix", "cmaas-glm-5.3", dashScopeTaskTextGeneration},
		{"deepseek-v3", "deepseek-v3", dashScopeTaskTextGeneration},
		{"deepseek-v3.2 wins over deepseek-v3", "deepseek-v3.2-instruct", dashScopeTaskTextGeneration},
		{"deepseek-v4-pro", "deepseek-v4-pro-001", dashScopeTaskTextGeneration},
		{"deepseek-v4-flash", "deepseek-v4-flash", dashScopeTaskTextGeneration},

		// Multimodal generation
		{"glm-5.3-flash wins over glm-5.3", "glm-5.3-flash", dashScopeTaskMultimodalGeneration},
		{"glm-5.3-flash with deployment prefix and suffix", "cmaas-glm-5.3-flash-001", dashScopeTaskMultimodalGeneration},
		{"glm-5.3-flash case-insensitive", "GLM-5.3-Flash", dashScopeTaskMultimodalGeneration},
		{"deepseek-v4.1-flash", "deepseek-v4.1-flash", dashScopeTaskMultimodalGeneration},
		{"deepseek-v4.1-flash with deployment prefix and suffix", "cmaas-deepseek-v4.1-flash-001", dashScopeTaskMultimodalGeneration},
		{"deepseek-v4.1-flash case-insensitive", "DeepSeek-V4.1-Flash", dashScopeTaskMultimodalGeneration},
		{"qwen3.5 base", "qwen3.5-plus", dashScopeTaskMultimodalGeneration},
		{"qwen3.5 with deployment prefix", "cmaas-qwen3.5", dashScopeTaskMultimodalGeneration},
		{"qwen3.6 base", "qwen3.6-plus-397b", dashScopeTaskMultimodalGeneration},
		{"qwen3.7 base", "qwen3.7-plus", dashScopeTaskMultimodalGeneration},
		{"qwen3.7 with deployment prefix", "cmaas-qwen3.7", dashScopeTaskMultimodalGeneration},
		{"kimi-k2.6", "kimi-k2.6-vl", dashScopeTaskMultimodalGeneration},
		{"MiniMax-M2.5 case-insensitive", "MiniMax-M2.5-Vision", dashScopeTaskMultimodalGeneration},

		// Unknown → text-generation fallback
		{"deepseek-v4.1 base", "deepseek-v4.1", dashScopeTaskTextGeneration},
		{"deepseek-v4.1-pro", "cmaas-deepseek-v4.1-pro", dashScopeTaskTextGeneration},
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

// TestHTTPEndpointForRoute verifies model routes are appended to valid HTTP endpoint paths.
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
			name:     "host root",
			endpoint: "https://dashscope.aliyuncs.com",
			route:    textRoute,
			want:     "https://dashscope.aliyuncs.com/aigc/text-generation/generation",
		},
		{
			name:     "services root",
			endpoint: "https://dashscope.aliyuncs.com/api/v1/services/",
			route:    multimodalRoute,
			want:     "https://dashscope.aliyuncs.com/api/v1/services/aigc/multimodal-generation/generation",
		},
		{
			name:     "deepseek-v4.1-flash services route",
			endpoint: "https://dashscope.aliyuncs.com/api/v1/services",
			route:    routeForModel("cmaas-deepseek-v4.1-flash"),
			want:     "https://dashscope.aliyuncs.com/api/v1/services/aigc/multimodal-generation/generation",
		},
		{
			name:     "glm-5.3 services route",
			endpoint: "https://dashscope.aliyuncs.com/api/v1/services",
			route:    routeForModel("cmaas-glm-5.3"),
			want:     "https://dashscope.aliyuncs.com/api/v1/services/aigc/text-generation/generation",
		},
		{
			name:     "glm-5.3-flash services route",
			endpoint: "https://dashscope.aliyuncs.com/api/v1/services",
			route:    routeForModel("cmaas-glm-5.3-flash"),
			want:     "https://dashscope.aliyuncs.com/api/v1/services/aigc/multimodal-generation/generation",
		},
		{
			name:     "custom path",
			endpoint: "https://example.com/custom/path",
			route:    textRoute,
			want:     "https://example.com/custom/path/aigc/text-generation/generation",
		},
		{
			name:     "custom path with trailing slashes and query",
			endpoint: "https://example.com/custom/path///?gateway=internal",
			route:    textRoute,
			want:     "https://example.com/custom/path/aigc/text-generation/generation?gateway=internal",
		},
		{
			name:     "escaped custom path",
			endpoint: "https://example.com/tenant%2Falpha",
			route:    textRoute,
			want:     "https://example.com/tenant%2Falpha/aigc/text-generation/generation",
		},
		{
			name:     "missing host",
			endpoint: "https:///custom/path",
			route:    textRoute,
			wantErr:  true,
		},
		{
			name:     "non HTTP scheme",
			endpoint: "ftp://example.com/custom/path",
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
