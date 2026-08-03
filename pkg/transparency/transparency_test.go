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
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/pkg/tdx"
)

// TestDSSEPayloadType verifies the release payload type is the production contract.
func TestDSSEPayloadType(t *testing.T) {
	assert.Equal(t, "application/vnd.alibabacloud.confidential-computing.release+json", DSSEPayloadType)
}

// TestValidateReleaseManifestRejectsDuplicateType verifies ambiguous measurement values are rejected.
func TestValidateReleaseManifestRejectsDuplicateType(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements: []Measurement{
			NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96)),
			NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("b", 96)),
		},
	}
	assert.ErrorContains(t, ValidateReleaseManifest(manifest), "duplicate measurement type")
}

// TestNormalizeReleaseManifestSortsByType verifies publication order does not change the signed payload.
func TestNormalizeReleaseManifestSortsByType(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements: []Measurement{
			NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("a", 96)),
			NewStringMeasurement(MeasurementTypeCMAASRuntime, "sha256:"+strings.Repeat("b", 64)),
		},
	}
	require.NoError(t, NormalizeReleaseManifest(manifest))
	assert.Equal(t, MeasurementTypeCMAASRuntime, manifest.Measurements[0].Type)
	assert.Equal(t, MeasurementTypeTDShim, manifest.Measurements[1].Type)
}

// TestValidateReleaseManifestRejectsNonCanonicalKnownMeasurement verifies published known measurements use the runtime reconstruction format.
func TestValidateReleaseManifestRejectsNonCanonicalKnownMeasurement(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement(MeasurementTypeTDShim, strings.Repeat("A", 96))},
	}
	assert.ErrorContains(t, ValidateReleaseManifest(manifest), "lowercase hex")
}

// TestVerifyTEEMeasurementsRequiresKnownMeasurement verifies an unknown-only manifest cannot satisfy TEE cross-validation.
func TestVerifyTEEMeasurementsRequiresKnownMeasurement(t *testing.T) {
	manifest := &ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Measurements:  []Measurement{NewStringMeasurement("future.measurement", "opaque")},
	}
	err := VerifyTEEMeasurements(manifest, json.RawMessage(`{}`), "TDX")
	assert.ErrorContains(t, err, "no supported TEE measurements verified")
}

func TestExtractContainerImageDigestMatchesRepositoryName(t *testing.T) {
	// Only the exact final repository component identifies the CMaaS runtime image.
	digest := "sha256:" + strings.Repeat("a", 64)
	events := []tdx.AAELContainerEvent{
		{Reference: "registry/ns/not-target-runtime:tag", Digest: "sha256:" + strings.Repeat("b", 64)},
		{Reference: "registry:5000/ns/target-runtime:tag", Digest: digest},
	}

	actual, err := ExtractContainerImageDigest(testContainerEventLog(t, events...), "target-runtime")
	require.NoError(t, err)
	assert.Equal(t, digest, actual)
}

func TestExtractContainerImageDigestRejectsConflicts(t *testing.T) {
	// Multiple measurements for the runtime may agree, but conflicting digests are ambiguous.
	events := []tdx.AAELContainerEvent{
		{Reference: "registry/a/target-runtime:first", Digest: "sha256:" + strings.Repeat("a", 64)},
		{Reference: "registry/b/target-runtime:second", Digest: "sha256:" + strings.Repeat("b", 64)},
	}

	_, err := ExtractContainerImageDigest(testContainerEventLog(t, events...), "target-runtime")
	assert.ErrorContains(t, err, `conflicting "target-runtime"`)
}

func TestExtractContainerImageDigestAcceptsDuplicates(t *testing.T) {
	// Repeated pull events for the same runtime digest are not ambiguous.
	digest := "sha256:" + strings.Repeat("a", 64)
	events := []tdx.AAELContainerEvent{
		{Reference: "registry/a/target-runtime:first", Digest: digest},
		{Reference: "registry/a/target-runtime:first", Digest: digest},
	}

	actual, err := ExtractContainerImageDigest(testContainerEventLog(t, events...), "target-runtime")
	require.NoError(t, err)
	assert.Equal(t, digest, actual)
}

func testContainerEventLog(t *testing.T, events ...tdx.AAELContainerEvent) []byte {
	t.Helper()
	eventLog := make([]byte, 65)
	binary.LittleEndian.PutUint32(eventLog[4:8], tdx.EV_NO_ACTION)
	binary.LittleEndian.PutUint32(eventLog[8:12], 1)
	binary.LittleEndian.PutUint32(eventLog[56:60], 1)
	binary.LittleEndian.PutUint16(eventLog[60:62], 0x000c)
	binary.LittleEndian.PutUint16(eventLog[62:64], tdx.TDX_RTMR_LENGTH_BY_BYTES)

	for _, event := range events {
		content, err := json.Marshal(event)
		require.NoError(t, err)
		eventData := []byte(fmt.Sprintf("%s %s %s",
			tdx.AAEL_KANGAROO_DOMAIN,
			tdx.AAEL_KANGAROO_PULL_IMAGE_OPERATION,
			content,
		))
		taggedEvent := make([]byte, tdx.AAEL_TAGGED_EVENT_HEADER_SIZE+len(eventData))
		binary.LittleEndian.PutUint32(taggedEvent[:4], tdx.AAEL_TAG_ID)
		binary.LittleEndian.PutUint32(taggedEvent[4:8], uint32(len(eventData)))
		copy(taggedEvent[8:], eventData)
		digest := sha512.Sum384(taggedEvent)

		entry := make([]byte, 12+2+len(digest)+4+len(taggedEvent))
		binary.LittleEndian.PutUint32(entry[:4], 4)
		binary.LittleEndian.PutUint32(entry[4:8], tdx.EV_EVENT_TAG)
		binary.LittleEndian.PutUint32(entry[8:12], 1)
		binary.LittleEndian.PutUint16(entry[12:14], 0x000c)
		copy(entry[14:14+len(digest)], digest[:])
		binary.LittleEndian.PutUint32(entry[14+len(digest):18+len(digest)], uint32(len(taggedEvent)))
		copy(entry[18+len(digest):], taggedEvent)
		eventLog = append(eventLog, entry...)
	}
	return eventLog
}
