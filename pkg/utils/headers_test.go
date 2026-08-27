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

package utils

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseExtraHeadersValid verifies common headers, duplicate values, and encoded delimiters.
func TestParseExtraHeadersValid(t *testing.T) {
	headers, err := ParseExtraHeaders("Authorization=Bearer gateway-token,X-Scope=read%2Cwrite,X-Signature=a=b,X-Scope=admin,X-Percent=100%25,X-Plus=a+b")
	require.NoError(t, err)
	assert.Equal(t, "Bearer gateway-token", headers.Get("Authorization"))
	assert.Equal(t, []string{"read,write", "admin"}, headers.Values("X-Scope"))
	assert.Equal(t, "a=b", headers.Get("X-Signature"))
	assert.Equal(t, "100%", headers.Get("X-Percent"))
	assert.Equal(t, "a+b", headers.Get("X-Plus"))
}

// TestParseExtraHeadersEmpty verifies an unset configuration produces no headers.
func TestParseExtraHeadersEmpty(t *testing.T) {
	headers, err := ParseExtraHeaders("  ")
	require.NoError(t, err)
	assert.Empty(t, headers)
}

// TestParseExtraHeadersInvalid verifies malformed or injectable configurations are rejected.
func TestParseExtraHeadersInvalid(t *testing.T) {
	tests := []string{
		"missing-separator",
		"=missing-name",
		"Bad Header=value",
		"X-Value=bad%zz",
		"X-Value=good%0D%0AX-Injected%3Ayes",
		"X-Value=value,",
	}
	for _, input := range tests {
		_, err := ParseExtraHeaders(input)
		assert.Error(t, err, input)
	}
}

// TestValidateExtraHeadersRejectsInvalidOption verifies programmatic headers receive the same validation.
func TestValidateExtraHeadersRejectsInvalidOption(t *testing.T) {
	assert.Error(t, ValidateExtraHeaders(http.Header{"": {"value"}}))
	assert.Error(t, ValidateExtraHeaders(http.Header{"Bad Header": {"value"}}))
	assert.Error(t, ValidateExtraHeaders(http.Header{"X-Test": {"good\nbad"}}))
	assert.NoError(t, ValidateExtraHeaders(http.Header{"Authorization": {"Bearer token"}}))
}
