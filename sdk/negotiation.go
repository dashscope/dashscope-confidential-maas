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
	"errors"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"log"
	"strings"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/pkg/protocol"
	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"

	"github.com/patrickmn/go-cache"
)

func buildKeyNegotiationRequest(route modelRoute, model string, padToBytes *int) (*DashScopeMessage, *ecdsa.PrivateKey, []byte, error) {
	clientPrivKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to generate client ECDH key pair: %w", err)
	}

	clientPubKeyPEM, err := utils.ConvertECDSAPubKeyToPEM(&clientPrivKey.PublicKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to convert client public key to PEM: %w", err)
	}

	clientPubKey, err := utils.MarshalECDHPublicKey(&clientPrivKey.PublicKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to marshal client ECDH public key: %w", err)
	}

	keyNegReq := &DashScopeMessage{
		Payload: DashScopePayload{
			TaskGroup: route.taskGroup,
			Task:      route.task,
			Function:  route.function,
			Model:     model,
			Input: map[string]interface{}{
				"client_public_key": clientPubKeyPEM,
				"action":            "key_negotiation",
				"protocol_version":  protocol.CurrentProtocolVersion,
			},
		},
	}
	if padToBytes != nil && *padToBytes > 0 {
		// Measure the HTTP body with an empty field to include its JSON overhead.
		input := keyNegReq.Payload.Input
		input["padding"] = ""
		body, err := json.Marshal(dashScopeGatewayRequestFromMessage(keyNegReq))
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed to marshal key negotiation: %w", err)
		}
		if n := *padToBytes - len(body); n > 0 {
			input["padding"] = strings.Repeat("B", n)
			*padToBytes = 0 // Later negotiations for this recovery use the normal request size.
		} else {
			delete(input, "padding")
		}
	}
	return keyNegReq, clientPrivKey, clientPubKey, nil
}

func (c *Client) buildKeyNegotiationRequest() (*DashScopeMessage, *ecdsa.PrivateKey, []byte, error) {
	return buildKeyNegotiationRequest(c.route, c.model, nil)
}

// keyNegotiationVerifier bundles the verification dependencies shared by the
// Client and SessionManager key-negotiation paths.
type keyNegotiationVerifier struct {
	pubKeyCache          *cache.Cache
	teeVerifiers         map[string]teeVerifier
	transparencyServices map[transparencyServiceID]transparency.TranslogService
	allowFallback        bool
}

func (c *Client) keyVerifier() *keyNegotiationVerifier {
	return &keyNegotiationVerifier{
		pubKeyCache:          c.pubKeyCache,
		teeVerifiers:         c.teeVerifiers,
		transparencyServices: c.transparencyServices,
		allowFallback:        c.allowAttestationFallback,
	}
}

func (c *Client) finishKeyNegotiation(clientPrivKey *ecdsa.PrivateKey, clientPubKey []byte, output json.RawMessage) ([]byte, *AttestationResult, KeyNegotiationOutput, error) {
	return c.keyVerifier().finishKeyNegotiation(clientPrivKey, clientPubKey, output)
}

func (c *Client) verifyTransparencyLogEntries(manifest *transparency.ReleaseManifest, entries []transparency.LogEntry) error {
	return c.keyVerifier().verifyTransparencyLogEntries(manifest, entries)
}

func (v *keyNegotiationVerifier) finishKeyNegotiation(clientPrivKey *ecdsa.PrivateKey, clientPubKey []byte, output json.RawMessage) ([]byte, *AttestationResult, KeyNegotiationOutput, error) {
	var keyNegOutput KeyNegotiationOutput
	if err := json.Unmarshal(output, &keyNegOutput); err != nil {
		return nil, nil, KeyNegotiationOutput{}, fmt.Errorf("failed to parse key negotiation output: %w", err)
	}
	if keyNegOutput.ProtocolVersion != 0 && keyNegOutput.ProtocolVersion != protocol.CurrentProtocolVersion {
		return nil, nil, KeyNegotiationOutput{}, fmt.Errorf("unsupported protocol_version in key negotiation response: %d", keyNegOutput.ProtocolVersion)
	}

	bundle := keyNegOutput.AttestationBundle
	if bundle.ServerPublicKey == "" {
		return nil, nil, KeyNegotiationOutput{}, fmt.Errorf("missing server_public_key in attestation bundle")
	}
	if bundle.EphemeralKeyShare == "" {
		return nil, nil, KeyNegotiationOutput{}, fmt.Errorf("missing ephemeral_key_share in attestation bundle")
	}
	if bundle.Signature == "" {
		return nil, nil, KeyNegotiationOutput{}, fmt.Errorf("missing signature in attestation bundle")
	}

	serverPubKeyPEM := bundle.ServerPublicKey

	// Cache hit: reuse previously verified result, derive new session key
	if cached := v.findPubKeyCache(serverPubKeyPEM); cached != nil {
		sessionKey, err := deriveSessionKeyFromEphemeral(
			clientPrivKey, clientPubKey,
			bundle.EphemeralKeyShare, bundle.Signature, serverPubKeyPEM,
		)
		if err != nil {
			return nil, nil, KeyNegotiationOutput{}, err
		}

		result := &AttestationResult{
			VerifiedAt: cached.verifiedAt,
			Bundle:     bundle,
		}
		return sessionKey, result, keyNegOutput, nil
	}

	var verificationErr error
	if len(bundle.Evidence) == 0 {
		verificationErr = fmt.Errorf("missing evidence in attestation bundle")
	} else if verifier, ok := v.teeVerifiers[bundle.TEEType]; !ok {
		verificationErr = fmt.Errorf("unsupported TEE type: %s", bundle.TEEType)
	} else if err := verifier.VerifyEvidence(bundle.Evidence, serverPubKeyPEM); err != nil {
		verificationErr = fmt.Errorf("TEE verification failed: %w", err)
	}

	if verificationErr == nil && bundle.Transparency == nil {
		verificationErr = fmt.Errorf("missing transparency data in attestation bundle")
	}
	if verificationErr == nil && len(bundle.Transparency.LogEntries) == 0 {
		verificationErr = fmt.Errorf("no transparency log entries in attestation bundle")
	}
	if verificationErr == nil {
		if err := v.verifyTransparencyLogEntries(
			&bundle.Transparency.ReleaseManifest,
			bundle.Transparency.LogEntries,
		); err != nil {
			verificationErr = fmt.Errorf("transparency log verification failed: %w", err)
		}
	}
	if verificationErr == nil {
		if err := transparency.VerifyTEEMeasurements(
			&bundle.Transparency.ReleaseManifest,
			bundle.Evidence,
			bundle.TEEType,
		); err != nil {
			verificationErr = fmt.Errorf("TEE measurement cross-validation failed: %w", err)
		}
	}
	if verificationErr != nil && !v.allowFallback {
		return nil, nil, KeyNegotiationOutput{}, verificationErr
	}

	// Derive session key. These checks cannot be bypassed by attestation fallback.
	sessionKey, err := deriveSessionKeyFromEphemeral(
		clientPrivKey, clientPubKey,
		bundle.EphemeralKeyShare, bundle.Signature, serverPubKeyPEM,
	)
	if err != nil {
		return nil, nil, KeyNegotiationOutput{}, err
	}

	result := &AttestationResult{Bundle: bundle}
	if verificationErr != nil {
		result.fallbackReason = verificationErr
		log.Printf(
			"[SECURITY][WARN] attestation verification failed; continuing with an unverified server because AllowAttestationFallback is enabled: %v",
			verificationErr,
		)
		return sessionKey, result, keyNegOutput, nil
	}

	result.VerifiedAt = time.Now()
	v.addPubKeyCache(serverPubKeyPEM, result)

	return sessionKey, result, keyNegOutput, nil
}

func (v *keyNegotiationVerifier) verifyTransparencyLogEntries(manifest *transparency.ReleaseManifest, entries []transparency.LogEntry) error {
	verified := 0
	var verificationErrors []error

	for i := range entries {
		entry := &entries[i]
		service, ok := v.transparencyServices[transparencyServiceID{
			logType: transparency.LogType(entry.Type),
			url:     strings.TrimRight(entry.URL, "/"),
		}]
		if !ok {
			continue
		}
		if entry.EntryVerifier != nil &&
			entry.EntryVerifier.Type != transparency.VerificationMaterialTypePublicKey {
			continue
		}

		if err := service.VerifyLogEntry(manifest, entry); err != nil {
			verificationErrors = append(verificationErrors, fmt.Errorf(
				"log_entries[%d] %s %s: %w", i, entry.Type, entry.URL, err,
			))
			continue
		}
		verified++
	}

	if verified > 0 {
		for _, err := range verificationErrors {
			log.Printf("[WARN] transparency log entry verification failed but another entry succeeded: %v", err)
		}
		return nil
	}
	if len(verificationErrors) > 0 {
		return fmt.Errorf("no supported transparency log entries verified: %w", errors.Join(verificationErrors...))
	}
	return fmt.Errorf("no supported transparency log entries verified")
}

func (v *keyNegotiationVerifier) findPubKeyCache(pubKey string) *verifiedPubKeyCacheEntry {
	if v.pubKeyCache == nil {
		return nil
	}
	if val, found := v.pubKeyCache.Get(pubKey); found {
		entry := val.(*verifiedPubKeyCacheEntry)
		return &verifiedPubKeyCacheEntry{
			verifiedAt: entry.verifiedAt,
		}
	}
	return nil
}

func (v *keyNegotiationVerifier) addPubKeyCache(pubKey string, result *AttestationResult) {
	if v.pubKeyCache == nil {
		return
	}
	v.pubKeyCache.Set(pubKey, &verifiedPubKeyCacheEntry{
		verifiedAt: result.VerifiedAt,
	}, cache.DefaultExpiration)
}

// deriveSessionKeyFromEphemeral computes shared secret and derives session key
func deriveSessionKeyFromEphemeral(
	clientPrivKey *ecdsa.PrivateKey,
	clientPubKey []byte,
	ephemeralKeySharePEM string,
	signatureB64 string,
	serverPubKeyPEM string,
) ([]byte, error) {
	// Parse ephemeral key share
	ephemeralKey, err := utils.ParseECDSAPubKeyFromPEM(ephemeralKeySharePEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ephemeral key share: %w", err)
	}

	// Decode signature
	signature, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode signature: %w", err)
	}

	// Parse server public key
	serverPubKey, err := utils.ParseECDSAPubKeyFromPEM(serverPubKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse server public key: %w", err)
	}

	// Verify ephemeral key share signature
	if err := utils.VerifyECDSAPublicKeySignature(ephemeralKey, signature, serverPubKey); err != nil {
		return nil, fmt.Errorf("ephemeral key share signature verification failed: %w", err)
	}

	// Convert ephemeral ECDSA public key to raw format for ECDH
	ephemeralECDHPublic, err := utils.MarshalECDHPublicKey(ephemeralKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal ephemeral ECDH public key: %w", err)
	}

	// Compute ECDH shared secret
	sharedSecret, err := utils.ComputeECDHSharedSecret(clientPrivKey, ephemeralECDHPublic)
	if err != nil {
		return nil, fmt.Errorf("failed to compute ECDH shared secret: %w", err)
	}

	// Derive session key
	sessionKey, err := utils.DeriveSessionKey(sharedSecret, clientPubKey, ephemeralECDHPublic)
	// Zero shared secret after key derivation
	clear(sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to derive session key: %w", err)
	}

	return sessionKey, nil
}
