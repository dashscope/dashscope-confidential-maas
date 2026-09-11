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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/protocol"
	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
)

type stubTEEVerifier struct {
	verifyErr error
}

func (s *stubTEEVerifier) VerifyEvidence(json.RawMessage, string) error {
	return s.verifyErr
}

func (s *stubTEEVerifier) ExtractDetails(json.RawMessage) (json.RawMessage, error) {
	return nil, nil
}

// TestFinishKeyNegotiationRejectsAttestationFailureByDefault verifies fallback remains disabled by default.
func TestFinishKeyNegotiationRejectsAttestationFailureByDefault(t *testing.T) {
	clientPrivKey, clientPubKey, output, _ := signedKeyNegotiationOutput(t)
	client, err := NewClient(&Options{
		Endpoint:                  "https://example.com/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	defer client.Close()
	client.teeVerifiers = map[string]teeVerifier{
		"TEST": &stubTEEVerifier{verifyErr: assert.AnError},
	}

	sessionKey, result, _, err := client.finishKeyNegotiation(clientPrivKey, clientPubKey, output)

	require.Error(t, err)
	assert.False(t, client.allowAttestationFallback)
	assert.ErrorIs(t, err, assert.AnError)
	assert.Nil(t, sessionKey)
	assert.Nil(t, result)
}

// TestFinishKeyNegotiationAllowsAttestationFallback verifies an opted-in client derives a key without marking or caching the server as verified.
func TestFinishKeyNegotiationAllowsAttestationFallback(t *testing.T) {
	clientPrivKey, clientPubKey, output, serverPublicKey := signedKeyNegotiationOutput(t)
	client, err := NewClient(&Options{
		Endpoint:                  "https://example.com/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		PubKeyCacheTTL:            time.Hour,
		DisableTransparencyReport: true,
		AllowAttestationFallback:  true,
	})
	require.NoError(t, err)
	defer client.Close()
	client.teeVerifiers = map[string]teeVerifier{
		"TEST": &stubTEEVerifier{verifyErr: assert.AnError},
	}

	sessionKey, result, _, err := client.finishKeyNegotiation(clientPrivKey, clientPubKey, output)

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Len(t, sessionKey, 32)
	assert.True(t, result.VerifiedAt.IsZero())
	assert.ErrorIs(t, result.fallbackReason, assert.AnError)
	assert.Equal(t, serverPublicKey, result.Bundle.ServerPublicKey)
	assert.Equal(t, 0, client.pubKeyCache.ItemCount())
	clear(sessionKey)
}

// TestFinishKeyNegotiationFallbackStillRejectsInvalidSignature verifies fallback cannot bypass ephemeral key authentication.
func TestFinishKeyNegotiationFallbackStillRejectsInvalidSignature(t *testing.T) {
	clientPrivKey, clientPubKey, output, _ := signedKeyNegotiationOutput(t)
	var response KeyNegotiationOutput
	require.NoError(t, json.Unmarshal(output, &response))
	response.AttestationBundle.Signature = base64.StdEncoding.EncodeToString([]byte("invalid"))
	output, err := json.Marshal(response)
	require.NoError(t, err)

	client := &Client{
		allowAttestationFallback: true,
		teeVerifiers: map[string]teeVerifier{
			"TEST": &stubTEEVerifier{verifyErr: assert.AnError},
		},
	}

	sessionKey, result, _, err := client.finishKeyNegotiation(clientPrivKey, clientPubKey, output)

	require.Error(t, err)
	assert.ErrorContains(t, err, "ephemeral key share signature verification failed")
	assert.Nil(t, sessionKey)
	assert.Nil(t, result)
}

// TestFinishKeyNegotiationAllowsTransparencyFallback verifies a recognized log failure can use the explicit fallback.
func TestFinishKeyNegotiationAllowsTransparencyFallback(t *testing.T) {
	clientPrivKey, clientPubKey, output, _ := signedKeyNegotiationOutput(t)
	var response KeyNegotiationOutput
	require.NoError(t, json.Unmarshal(output, &response))
	const logURL = "https://rekor.test"
	response.AttestationBundle.Transparency = &attestation.TransparencyData{
		LogEntries: []transparency.LogEntry{{
			Type: string(transparency.LogTypeRekorV1),
			URL:  logURL,
		}},
	}
	output, err := json.Marshal(response)
	require.NoError(t, err)

	client, err := NewClient(&Options{
		Endpoint:                  "https://example.com/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		PubKeyCacheTTL:            time.Hour,
		DisableTransparencyReport: true,
		AllowAttestationFallback:  true,
	})
	require.NoError(t, err)
	defer client.Close()
	client.teeVerifiers = map[string]teeVerifier{"TEST": &stubTEEVerifier{}}
	client.transparencyServices = map[transparencyServiceID]transparency.TranslogService{
		{logType: transparency.LogTypeRekorV1, url: logURL}: &stubTransparencyVerifier{
			verifyErr: assert.AnError,
			url:       logURL,
		},
	}

	sessionKey, result, _, err := client.finishKeyNegotiation(clientPrivKey, clientPubKey, output)

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Len(t, sessionKey, 32)
	assert.True(t, result.VerifiedAt.IsZero())
	assert.Equal(t, 0, client.pubKeyCache.ItemCount())
	clear(sessionKey)
}

// TestFinishKeyNegotiationAllowsMeasurementFallback verifies cross-validation failure can use the explicit fallback.
func TestFinishKeyNegotiationAllowsMeasurementFallback(t *testing.T) {
	clientPrivKey, clientPubKey, output, _ := signedKeyNegotiationOutput(t)
	var response KeyNegotiationOutput
	require.NoError(t, json.Unmarshal(output, &response))
	const logURL = "https://rekor.test"
	response.AttestationBundle.Transparency = &attestation.TransparencyData{
		ReleaseManifest: transparency.ReleaseManifest{
			SchemaVersion: transparency.ReleaseManifestSchemaVersion,
			Measurements: []transparency.Measurement{
				transparency.NewStringMeasurement("future.measurement", "opaque"),
			},
		},
		LogEntries: []transparency.LogEntry{{
			Type: string(transparency.LogTypeRekorV1),
			URL:  logURL,
		}},
	}
	output, err := json.Marshal(response)
	require.NoError(t, err)

	client, err := NewClient(&Options{
		Endpoint:                  "https://example.com/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		PubKeyCacheTTL:            time.Hour,
		DisableTransparencyReport: true,
		AllowAttestationFallback:  true,
	})
	require.NoError(t, err)
	defer client.Close()
	client.teeVerifiers = map[string]teeVerifier{"TEST": &stubTEEVerifier{}}
	client.transparencyServices = map[transparencyServiceID]transparency.TranslogService{
		{logType: transparency.LogTypeRekorV1, url: logURL}: &stubTransparencyVerifier{url: logURL},
	}

	sessionKey, result, _, err := client.finishKeyNegotiation(clientPrivKey, clientPubKey, output)

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Len(t, sessionKey, 32)
	assert.True(t, result.VerifiedAt.IsZero())
	assert.Equal(t, 0, client.pubKeyCache.ItemCount())
	clear(sessionKey)
}

// TestDeriveSessionKeyFromEphemeralRejectsNonP256 verifies unsupported server ECDH curves fail without panicking.
func TestDeriveSessionKeyFromEphemeralRejectsNonP256(t *testing.T) {
	clientPrivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	clientPublicKey, err := utils.MarshalECDHPublicKey(&clientPrivateKey.PublicKey)
	require.NoError(t, err)

	serverSigningKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serverPublicKeyPEM, err := utils.ConvertECDSAPubKeyToPEM(&serverSigningKey.PublicKey)
	require.NoError(t, err)

	ephemeralKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	ephemeralKeyPEM, err := utils.ConvertECDSAPubKeyToPEM(&ephemeralKey.PublicKey)
	require.NoError(t, err)
	signature, err := utils.SignECDSAPublicKey(&ephemeralKey.PublicKey, serverSigningKey)
	require.NoError(t, err)

	sessionKey, err := deriveSessionKeyFromEphemeral(
		clientPrivateKey,
		clientPublicKey,
		ephemeralKeyPEM,
		base64.StdEncoding.EncodeToString(signature),
		serverPublicKeyPEM,
	)

	assert.ErrorContains(t, err, "failed to compute ECDH shared secret")
	assert.Nil(t, sessionKey)
}

func signedKeyNegotiationOutput(t *testing.T) (*ecdsa.PrivateKey, []byte, json.RawMessage, string) {
	t.Helper()

	clientPrivKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	clientPubKey, err := utils.MarshalECDHPublicKey(&clientPrivKey.PublicKey)
	require.NoError(t, err)

	serverSigningKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serverPublicKey, err := utils.ConvertECDSAPubKeyToPEM(&serverSigningKey.PublicKey)
	require.NoError(t, err)

	ephemeralKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ephemeralKeyPEM, err := utils.ConvertECDSAPubKeyToPEM(&ephemeralKey.PublicKey)
	require.NoError(t, err)
	signature, err := utils.SignECDSAPublicKey(&ephemeralKey.PublicKey, serverSigningKey)
	require.NoError(t, err)

	output, err := json.Marshal(KeyNegotiationOutput{
		ProtocolVersion: protocol.CurrentProtocolVersion,
		AttestationBundle: attestation.AttestationBundle{
			TEEType:           "TEST",
			ServerPublicKey:   serverPublicKey,
			EphemeralKeyShare: ephemeralKeyPEM,
			Signature:         base64.StdEncoding.EncodeToString(signature),
			Evidence:          json.RawMessage(`{}`),
		},
	})
	require.NoError(t, err)
	return clientPrivKey, clientPubKey, output, serverPublicKey
}
