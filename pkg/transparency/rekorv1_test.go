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

package transparency

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/transparency-dev/merkle/rfc6962"

	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
)

func testPublicKeyPEM(t *testing.T, key *ecdsa.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func testLogEntry(t *testing.T, manifest *ReleaseManifest) (*LogEntry, *RekorV1ServiceConfig) {
	t.Helper()
	rekorKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	entryKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	payload, err := utils.JCSCanonicalize(manifest)
	require.NoError(t, err)
	payloadHash := sha256.Sum256(payload)
	paeHash := sha256.Sum256(utils.DSSEPAE(DSSEPayloadType, payload))
	signature, err := ecdsa.SignASN1(rand.Reader, entryKey, paeHash[:])
	require.NoError(t, err)
	body, err := json.Marshal(rekorBody{
		APIVersion: "0.0.1",
		Kind:       "dsse",
		Spec: rekorBodySpec{
			PayloadHash: rekorPayloadHash{Algorithm: "sha256", Value: hex.EncodeToString(payloadHash[:])},
			Signatures:  []rekorSignature{{Signature: base64.StdEncoding.EncodeToString(signature)}},
		},
	})
	require.NoError(t, err)

	logID, err := publicKeyID(&rekorKey.PublicKey)
	require.NoError(t, err)
	rekorEntry := &RekorEntry{
		Body:           base64.StdEncoding.EncodeToString(body),
		IntegratedTime: 1,
		LogID:          logID,
		LogIndex:       0,
	}
	root := rfc6962.DefaultHasher.HashLeaf(body)
	noteBody := fmt.Sprintf("rekor.test - 1\n1\n%s\n", base64.StdEncoding.EncodeToString(root))
	noteHash := sha256.Sum256([]byte(noteBody))
	noteSignature, err := ecdsa.SignASN1(rand.Reader, rekorKey, noteHash[:])
	require.NoError(t, err)
	keyID, err := hex.DecodeString(logID[:8])
	require.NoError(t, err)
	checkpointSignature := append(append([]byte(nil), keyID...), noteSignature...)

	setPayload, err := json.Marshal(struct {
		Body           string `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogID          string `json:"logID"`
		LogIndex       int64  `json:"logIndex"`
	}{rekorEntry.Body, rekorEntry.IntegratedTime, rekorEntry.LogID, rekorEntry.LogIndex})
	require.NoError(t, err)
	setHash := sha256.Sum256(setPayload)
	setSignature, err := ecdsa.SignASN1(rand.Reader, rekorKey, setHash[:])
	require.NoError(t, err)
	rekorEntry.Verification = &RekorVerification{
		InclusionProof: &InclusionProof{
			Checkpoint: noteBody + "\n— rekor.test " + base64.StdEncoding.EncodeToString(checkpointSignature) + "\n",
			LogIndex:   0,
			RootHash:   hex.EncodeToString(root),
			TreeSize:   1,
		},
		SignedEntryTimestamp: base64.StdEncoding.EncodeToString(setSignature),
	}
	raw, err := json.Marshal(rekorEntry)
	require.NoError(t, err)
	return &LogEntry{
			Type:  string(LogTypeRekorV1),
			URL:   "https://rekor.test",
			Entry: raw,
		}, &RekorV1ServiceConfig{
			LogURL:            "https://rekor.test",
			RekorV1PubKeyPEM:  testPublicKeyPEM(t, &rekorKey.PublicKey),
			LogEntryPubKeyPEM: testPublicKeyPEM(t, &entryKey.PublicKey),
		}
}

// TestVerifyLogEntry verifies a complete Rekor entry with local trust keys.
func TestVerifyLogEntry(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96))},
	}
	entry, config := testLogEntry(t, manifest)
	service, err := NewRekorV1Service(config)
	require.NoError(t, err)
	assert.NoError(t, service.VerifyLogEntry(manifest, entry))
}

// TestVerifyLogEntryUsesResponseKeys verifies Artifact Server keys are used and compared with the local baseline.
func TestVerifyLogEntryUsesResponseKeys(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96))},
	}
	entry, responseConfig := testLogEntry(t, manifest)
	entry.EntryVerifier = &VerificationMaterial{
		Type:    VerificationMaterialTypePublicKey,
		Content: responseConfig.LogEntryPubKeyPEM,
	}
	entry.LogVerifier = &LogVerifier{PublicKeyPEM: responseConfig.RekorV1PubKeyPEM}

	service, err := NewRekorV1Service(&RekorV1ServiceConfig{LogURL: entry.URL})
	require.NoError(t, err)
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })

	err = service.VerifyLogEntry(manifest, entry)
	require.NoError(t, err)
	assert.Contains(t, output.String(), "[WARN]")
	assert.Contains(t, output.String(), "upgrade the SDK")
}

// TestVerifyLogEntryRejectsResponseKeysFromUnexpectedURL verifies response keys cannot bypass the configured Rekor URL.
func TestVerifyLogEntryRejectsResponseKeysFromUnexpectedURL(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96))},
	}
	entry, responseConfig := testLogEntry(t, manifest)
	entry.EntryVerifier = &VerificationMaterial{
		Type:    VerificationMaterialTypePublicKey,
		Content: responseConfig.LogEntryPubKeyPEM,
	}
	entry.LogVerifier = &LogVerifier{PublicKeyPEM: responseConfig.RekorV1PubKeyPEM}

	service, err := NewRekorV1Service(&RekorV1ServiceConfig{LogURL: "https://other-rekor.test"})
	require.NoError(t, err)
	assert.ErrorContains(t, service.VerifyLogEntry(manifest, entry), `unexpected Rekor URL "https://rekor.test"`)
}

// TestVerifyLogEntryRejectsPartialVerifier verifies recognized response keys must be complete.
func TestVerifyLogEntryRejectsPartialVerifier(t *testing.T) {
	service, err := NewRekorV1Service(&RekorV1ServiceConfig{})
	require.NoError(t, err)

	err = service.VerifyLogEntry(&ReleaseManifest{}, &LogEntry{
		EntryVerifier: &VerificationMaterial{
			Type:    VerificationMaterialTypePublicKey,
			Content: "entry-key",
		},
	})
	assert.ErrorContains(t, err, "must be provided together")
}

// TestVerifyLogEntryRejectsLogIDMismatch verifies the entry is bound to the configured Rekor key.
func TestVerifyLogEntryRejectsLogIDMismatch(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96))},
	}
	entry, config := testLogEntry(t, manifest)
	var rekorEntry RekorEntry
	require.NoError(t, json.Unmarshal(entry.Entry, &rekorEntry))
	rekorEntry.LogID = hex.EncodeToString(make([]byte, sha256.Size))
	raw, err := json.Marshal(rekorEntry)
	require.NoError(t, err)
	entry.Entry = raw
	service, err := NewRekorV1Service(config)
	require.NoError(t, err)
	assert.ErrorContains(t, service.VerifyLogEntry(manifest, entry), "log ID mismatch")
}

// TestVerifyLogEntryRejectsCheckpointTreeSizeMismatch verifies the checkpoint is bound to the inclusion proof tree size.
func TestVerifyLogEntryRejectsCheckpointTreeSizeMismatch(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96))},
	}
	entry, config := testLogEntry(t, manifest)
	var rekorEntry RekorEntry
	require.NoError(t, json.Unmarshal(entry.Entry, &rekorEntry))
	rekorEntry.Verification.InclusionProof.TreeSize = 2
	raw, err := json.Marshal(rekorEntry)
	require.NoError(t, err)
	entry.Entry = raw
	service, err := NewRekorV1Service(config)
	require.NoError(t, err)
	assert.ErrorContains(t, service.VerifyLogEntry(manifest, entry), "checkpoint tree size mismatch")
}

// TestVerifyLogEntryRejectsPayloadMismatch verifies a signed entry cannot authorize a different release manifest.
func TestVerifyLogEntryRejectsPayloadMismatch(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96))},
	}
	entry, config := testLogEntry(t, manifest)
	manifest.Measurements[0] = NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("b", 96))
	service, err := NewRekorV1Service(config)
	require.NoError(t, err)
	assert.ErrorContains(t, service.VerifyLogEntry(manifest, entry), "payloadHash mismatch")
}

// TestVerifyLogEntryRejectsUnsupportedPayloadHash verifies the Rekor body cannot mislabel the payload digest algorithm.
func TestVerifyLogEntryRejectsUnsupportedPayloadHash(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96))},
	}
	entry, config := testLogEntry(t, manifest)
	var rekorEntry RekorEntry
	require.NoError(t, json.Unmarshal(entry.Entry, &rekorEntry))
	bodyBytes, err := base64.StdEncoding.DecodeString(rekorEntry.Body)
	require.NoError(t, err)
	var body rekorBody
	require.NoError(t, json.Unmarshal(bodyBytes, &body))
	body.Spec.PayloadHash.Algorithm = "sha512"
	bodyBytes, err = json.Marshal(body)
	require.NoError(t, err)
	rekorEntry.Body = base64.StdEncoding.EncodeToString(bodyBytes)
	entry.Entry, err = json.Marshal(rekorEntry)
	require.NoError(t, err)

	service, err := NewRekorV1Service(config)
	require.NoError(t, err)
	assert.ErrorContains(t, service.VerifyLogEntry(manifest, entry), `unsupported payloadHash algorithm "sha512"`)
}

// TestVerifyLogEntryRejectsInvalidEntrySignature verifies the release publisher signature is mandatory.
func TestVerifyLogEntryRejectsInvalidEntrySignature(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96))},
	}
	entry, config := testLogEntry(t, manifest)
	var rekorEntry RekorEntry
	require.NoError(t, json.Unmarshal(entry.Entry, &rekorEntry))
	bodyBytes, err := base64.StdEncoding.DecodeString(rekorEntry.Body)
	require.NoError(t, err)
	var body rekorBody
	require.NoError(t, json.Unmarshal(bodyBytes, &body))
	body.Spec.Signatures[0].Signature = base64.StdEncoding.EncodeToString([]byte("invalid"))
	bodyBytes, err = json.Marshal(body)
	require.NoError(t, err)
	rekorEntry.Body = base64.StdEncoding.EncodeToString(bodyBytes)
	entry.Entry, err = json.Marshal(rekorEntry)
	require.NoError(t, err)

	service, err := NewRekorV1Service(config)
	require.NoError(t, err)
	assert.ErrorContains(t, service.VerifyLogEntry(manifest, entry), "log entry signature verification failed")
}

// TestVerifyLogEntryRejectsInvalidInclusionProof verifies a signed checkpoint does not hide a malformed Merkle path.
func TestVerifyLogEntryRejectsInvalidInclusionProof(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96))},
	}
	entry, config := testLogEntry(t, manifest)
	var rekorEntry RekorEntry
	require.NoError(t, json.Unmarshal(entry.Entry, &rekorEntry))
	rekorEntry.Verification.InclusionProof.Hashes = []string{strings.Repeat("0", 64)}
	raw, err := json.Marshal(rekorEntry)
	require.NoError(t, err)
	entry.Entry = raw

	service, err := NewRekorV1Service(config)
	require.NoError(t, err)
	assert.ErrorContains(t, service.VerifyLogEntry(manifest, entry), "inclusion proof")
}

// TestFetchLogEntryRequiresURL verifies direct Rekor access requires an explicit URL.
func TestFetchLogEntryRequiresURL(t *testing.T) {
	service, err := NewRekorV1Service(&RekorV1ServiceConfig{})
	require.NoError(t, err)
	_, err = service.FetchLogEntry(context.Background(), 0)
	assert.ErrorContains(t, err, "log URL is required")
}

// TestPublicKeysEqualComparesCanonicalKeys verifies PEM formatting does not affect key comparison.
func TestPublicKeysEqualComparesCanonicalKeys(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pemValue := testPublicKeyPEM(t, &key.PublicKey)
	equal, err := PublicKeysEqual(pemValue, "\n"+pemValue)
	require.NoError(t, err)
	assert.True(t, equal)
}
