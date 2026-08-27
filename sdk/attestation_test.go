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

	"github.com/dashscope/dashscope-confidential-maas/pkg/tdx"
)

// TestSupportedTDXVerifierDoesNotEagerlyCreateQuoteVerifier verifies package initialization does not bind PCCS configuration.
func TestSupportedTDXVerifierDoesNotEagerlyCreateQuoteVerifier(t *testing.T) {
	verifier, ok := supportedTEEVerifiers["TDX"].(*tdxVerifier)
	require.True(t, ok)
	assert.Nil(t, verifier.quoteVerifier)
}

// TestTDXVerifierLazilyCreatesQuoteVerifier verifies a details-only verifier fails safely when used for quote verification.
func TestTDXVerifierLazilyCreatesQuoteVerifier(t *testing.T) {
	_, err := (&tdxVerifier{}).verifyQuote(nil, nil, "")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "quote verification failed")
}

// TestTDXVerifierValidateDebugDisabledRejectsDebugMode verifies key negotiation rejects debug TDX quotes.
func TestTDXVerifierValidateDebugDisabledRejectsDebugMode(t *testing.T) {
	var report tdx.TdReport10
	report.TdAttributes[0] = 0x01
	parsedQuote := &tdx.TdxEcdsaQuote{Report: report}

	err := (&tdxVerifier{}).validateDebugDisabled(parsedQuote)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "debug mode is enabled")
}

// TestTDXVerifierValidateDebugDisabledAcceptsProductionMode verifies non-debug TDX quotes can proceed.
func TestTDXVerifierValidateDebugDisabledAcceptsProductionMode(t *testing.T) {
	var report tdx.TdReport10
	report.TdAttributes = [8]byte{0x00, 0x00, 0x00, 0x10}
	parsedQuote := &tdx.TdxEcdsaQuote{Report: report}

	err := (&tdxVerifier{}).validateDebugDisabled(parsedQuote)

	require.NoError(t, err)
}
