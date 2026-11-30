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

package anthropic

import (
	"net/http"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// requestAPIKeyHeaders adapts Anthropic API keys to Manager's Bearer contract.
// Reject ambiguous credentials rather than choosing an authentication identity.
func requestAPIKeyHeaders(headers http.Header) (http.Header, error) {
	var apiKeys []string
	var hasAPIKey, hasAuthorization bool
	for name, values := range headers {
		switch {
		case strings.EqualFold(name, "X-Api-Key"):
			hasAPIKey = true
			apiKeys = append(apiKeys, values...)
		case strings.EqualFold(name, "Authorization"):
			hasAuthorization = true
		}
	}
	if !hasAPIKey {
		return headers, nil
	}
	if hasAuthorization || len(apiKeys) != 1 || strings.Trim(apiKeys[0], " \t") != apiKeys[0] {
		return nil, &sdk.APIError{
			StatusCode: http.StatusUnauthorized,
			Code:       "invalid_api_key",
			Message:    "use one x-api-key or Authorization: Bearer <API_KEY> header, not both",
		}
	}
	// Preserve affinity headers without mutating the caller's request. Manager
	// validates the resulting Bearer token and forwards only its credential.
	normalized := headers.Clone()
	for name := range normalized {
		if strings.EqualFold(name, "X-Api-Key") {
			delete(normalized, name)
		}
	}
	normalized.Set("Authorization", "Bearer "+apiKeys[0])
	return normalized, nil
}
