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

package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/tdx"
	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// TestExampleReportLoadsCMAASRuntimeManifest verifies the checked-in example and its referenced material remain consistent.
func TestExampleReportLoadsCMAASRuntimeManifest(t *testing.T) {
	reportPath := filepath.Join("examples", "reports.jsonl")
	rec, err := loadReportRecord(reportPath, "045a45bc-6023-9bed-97af-8026214d220e")

	require.NoError(t, err)
	manifest, err := manifestFromRecord(reportPath, rec)
	require.NoError(t, err)
	require.NoError(t, transparency.ValidateReleaseManifest(manifest))
	measurement, ok := manifest.FindMeasurement(transparency.MeasurementTypeCMAASRuntime)
	require.True(t, ok)
	value, err := measurement.StringValue()
	require.NoError(t, err)
	assert.Equal(t, "sha256:999eac05dd75e469cf716b411d865a1df7554dc24befd9e971beb33e15d2a866", value)
}

// TestAttestationVerifyUsesConfiguredPCCSURL verifies the audit flag controls TDX collateral retrieval.
func TestAttestationVerifyUsesConfiguredPCCSURL(t *testing.T) {
	requestPath := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath <- r.URL.Path
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	var out bytes.Buffer
	err := runWithIO([]string{
		"attestation", "verify",
		"--report", filepath.Join("examples", "reports.jsonl"),
		"--request-id", "045a45bc-6023-9bed-97af-8026214d220e",
		"--pccs-url", server.URL,
	}, &out)

	require.Error(t, err)
	select {
	case path := <-requestPath:
		assert.True(t, strings.HasPrefix(path, "/sgx/certification/v4/"))
	case <-time.After(time.Second):
		require.Fail(t, "configured PCCS server did not receive a request")
	}
}

// TestTransparencyLogListShowsExampleEntries verifies list reports locally recorded log service metadata without verification status.
func TestTransparencyLogListShowsExampleEntries(t *testing.T) {
	var out bytes.Buffer
	err := runWithIO([]string{
		"transparency-log", "list",
		"--report", filepath.Join("examples", "reports.jsonl"),
		"--request-id", "045a45bc-6023-9bed-97af-8026214d220e",
	}, &out)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Transparency log entries: 2")
	assert.Contains(t, out.String(), "Entry 1 (rekor-v1):")
	assert.Contains(t, out.String(), "URL: https://rekor.sigstore.dev")
	assert.Contains(t, out.String(), "log index: 2907916344")
	assert.Contains(t, out.String(), "inclusion proof index: 2786012082")
	assert.Contains(t, out.String(), "Entry 2 (rekor-v1):")
	assert.Contains(t, out.String(), "URL: https://rekor.openanolis.cn")
	assert.Contains(t, out.String(), "log index: 17")
	assert.NotContains(t, out.String(), "UNVERIFIED")
}

// TestReleaseDumpFromReport verifies release dump reads the manifest selected by request_id.
func TestReleaseDumpFromReport(t *testing.T) {
	reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{
		"future.measurement": hexSHA256([]byte("value")),
	})

	var out bytes.Buffer
	err := runWithIO([]string{"release", "dump", "--request-id", "req-1", "--report", reportPath}, &out)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Request ID: req-1")
	assert.Contains(t, out.String(), "[*] future.measurement")
	assert.NotContains(t, out.String(), "artifact type")
}

// TestReleaseDumpFromMaterialReport verifies reports can reference external reusable attestation materials.
func TestReleaseDumpFromMaterialReport(t *testing.T) {
	reportPath := writeReportWithAttestationMaterial(t, "req-1", &sdk.AttestationMaterial{
		TEEType: "TDX",
		Transparency: &attestation.TransparencyData{
			ReleaseManifest: transparency.ReleaseManifest{
				SchemaVersion: transparency.ReleaseManifestSchemaVersion,
				Measurements: []transparency.Measurement{
					transparency.NewStringMeasurement("future.measurement", hexSHA256([]byte("value"))),
				},
			},
		},
	})

	var out bytes.Buffer
	err := runWithIO([]string{"release", "dump", "--request-id", "req-1", "--report", reportPath}, &out)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Request ID: req-1")
	assert.Contains(t, out.String(), "[*] future.measurement")
}

// TestReleaseVerifyArtifactsContainerLayout verifies OCI layout manifest digests are compared with container measurements.
func TestReleaseVerifyArtifactsContainerLayout(t *testing.T) {
	manifestBytes, blobs := testOCIImageManifest(t)
	imagePath, digest := writeOCIImageLayout(t, manifestBytes, blobs)
	reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{
		transparency.MeasurementTypeCMAASRuntime: digest,
	})

	var out bytes.Buffer
	err := runWithIO([]string{
		"release", "verify-artifacts",
		"--request-id", "req-1",
		"--report", reportPath,
		"--artifact", transparency.MeasurementTypeCMAASRuntime + "=" + imagePath,
	}, &out)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Request ID: req-1")
	assert.Contains(t, out.String(), "Checks:")
	assert.Contains(t, out.String(), "[*] "+transparency.MeasurementTypeCMAASRuntime+" artifact verify: PASS")
	assert.Contains(t, out.String(), "verifier: oci_image")
	assert.Contains(t, out.String(), "path: "+imagePath)
	assert.Contains(t, out.String(), "reference measurement (OCI digest): "+digest)
	assert.Contains(t, out.String(), "recomputed measurement:             "+digest)
	assert.Contains(t, out.String(), "root object:                        image manifest (referenced by index.json)")
	assert.Contains(t, out.String(), "blob checks:                        descriptor sizes and SHA-256 digests verified")
	assert.Contains(t, out.String(), "verified content:                   indexes: 0, manifests: 1, configs: 1, layers: 1")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(out.String()), "Release artifacts verify: PASS"))
}

// TestReleaseVerifyArtifactsContainerArchive verifies OCI archives are accepted for container verification.
func TestReleaseVerifyArtifactsContainerArchive(t *testing.T) {
	manifestBytes, blobs := testOCIImageManifest(t)
	imagePath, digest := writeOCIImageArchive(t, manifestBytes, blobs)
	manifestPath := writeManifest(t, &transparency.ReleaseManifest{
		SchemaVersion: transparency.ReleaseManifestSchemaVersion,
		Measurements: []transparency.Measurement{
			transparency.NewStringMeasurement(transparency.MeasurementTypeCMAASRuntime, digest),
		},
	})

	var out bytes.Buffer
	err := runWithIO([]string{
		"release", "verify-artifacts",
		"--manifest", manifestPath,
		"--artifact", transparency.MeasurementTypeCMAASRuntime + "=" + imagePath,
	}, &out)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Manifest: "+displayPath(manifestPath))
	assert.Contains(t, out.String(), "Checks:")
	assert.Contains(t, out.String(), "[*] "+transparency.MeasurementTypeCMAASRuntime+" artifact verify: PASS")
	assert.Contains(t, out.String(), "path: "+imagePath)
	assert.Contains(t, out.String(), "format:                             oci-archive")
	assert.Contains(t, out.String(), "root object:                        image manifest (referenced by index.json)")
	assert.Contains(t, out.String(), "verified content:                   indexes: 0, manifests: 1, configs: 1, layers: 1")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(out.String()), "Release artifacts verify: PASS"))
}

// TestReleaseVerifyArtifactsMultiArchArchive verifies the measured image index and every platform image are checked.
func TestReleaseVerifyArtifactsMultiArchArchive(t *testing.T) {
	for _, nestedIndex := range []bool{false, true} {
		t.Run(fmt.Sprintf("nested=%t", nestedIndex), func(t *testing.T) {
			imagePath, digest, _ := writeOCIMultiArchArchive(t, false, nestedIndex)
			manifestPath := writeManifest(t, &transparency.ReleaseManifest{
				SchemaVersion: transparency.ReleaseManifestSchemaVersion,
				Measurements: []transparency.Measurement{
					transparency.NewStringMeasurement(transparency.MeasurementTypeCMAASRuntime, digest),
				},
			})

			var out bytes.Buffer
			err := runWithIO([]string{
				"release", "verify-artifacts",
				"--manifest", manifestPath,
				"--artifact", transparency.MeasurementTypeCMAASRuntime + "=" + imagePath,
			}, &out)

			require.NoError(t, err)
			rootObject := "image index (index.json)"
			if nestedIndex {
				rootObject = "image index (referenced by index.json)"
			}
			assert.Contains(t, out.String(), "root object:                        "+rootObject)
			assert.Contains(t, out.String(), "reference measurement (OCI digest): "+digest)
			assert.Contains(t, out.String(), "recomputed measurement:             "+digest)
			assert.Contains(t, out.String(), "measurement check:                  release manifest == recomputed OCI digest")
			assert.Contains(t, out.String(), "verified content:                   indexes: 1, manifests: 2, configs: 2, layers: 2")
			assert.Contains(t, out.String(), "blob checks:                        descriptor sizes and SHA-256 digests verified")
		})
	}
}

// TestReleaseVerifyArtifactsMultiArchArchiveRejectsChildMismatch verifies validating an index includes every platform's referenced blobs.
func TestReleaseVerifyArtifactsMultiArchArchiveRejectsChildMismatch(t *testing.T) {
	imagePath, digest, _ := writeOCIMultiArchArchive(t, true, false)
	manifestPath := writeManifest(t, &transparency.ReleaseManifest{
		SchemaVersion: transparency.ReleaseManifestSchemaVersion,
		Measurements: []transparency.Measurement{
			transparency.NewStringMeasurement(transparency.MeasurementTypeCMAASRuntime, digest),
		},
	})

	err := runWithIO([]string{
		"release", "verify-artifacts",
		"--manifest", manifestPath,
		"--artifact", transparency.MeasurementTypeCMAASRuntime + "=" + imagePath,
	}, io.Discard)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "layer 0 blob")
	assert.Contains(t, err.Error(), "mismatch")
}

// TestReleaseVerifyArtifactsMultiArchPlatform verifies a platform manifest measurement selects and checks only that platform graph.
func TestReleaseVerifyArtifactsMultiArchPlatform(t *testing.T) {
	imagePath, _, platformDigests := writeOCIMultiArchArchive(t, true, false)
	manifestPath := writeManifest(t, &transparency.ReleaseManifest{
		SchemaVersion: transparency.ReleaseManifestSchemaVersion,
		Measurements: []transparency.Measurement{
			transparency.NewStringMeasurement(transparency.MeasurementTypeCMAASRuntime, platformDigests["amd64"]),
		},
	})

	var out bytes.Buffer
	err := runWithIO([]string{
		"release", "verify-artifacts",
		"--manifest", manifestPath,
		"--artifact", transparency.MeasurementTypeCMAASRuntime + "=" + imagePath,
	}, &out)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "root object:                        image manifest (referenced by index.json)")
	assert.Contains(t, out.String(), "verified content:                   indexes: 0, manifests: 1, configs: 1, layers: 1")
}

// TestReleaseVerifyArtifactsRejectsLayerBlobMismatch verifies manifest layer blob digests are actually recomputed.
func TestReleaseVerifyArtifactsRejectsLayerBlobMismatch(t *testing.T) {
	manifestBytes, blobs := testOCIImageManifest(t)
	layerDigest := ""
	for digest := range blobs {
		if blobs[digest][0] == 'l' {
			layerDigest = digest
			break
		}
	}
	require.NotEmpty(t, layerDigest)
	blobs[layerDigest] = []byte("layer bl0b")
	imagePath, digest := writeOCIImageLayout(t, manifestBytes, blobs)
	reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{
		transparency.MeasurementTypeCMAASRuntime: digest,
	})

	var out bytes.Buffer
	err := runWithIO([]string{
		"release", "verify-artifacts",
		"--request-id", "req-1",
		"--report", reportPath,
		"--artifact", transparency.MeasurementTypeCMAASRuntime + "=" + imagePath,
	}, &out)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "layer 0 blob digest mismatch")
	assert.Contains(t, out.String(), "Release artifacts verify: FAIL")
}

func TestReleaseVerifyArtifactsRejectsManifestBlobMismatch(t *testing.T) {
	// A matching descriptor must not produce PASS when the actual root blob has changed.
	for _, changeSize := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed size=%t", changeSize), func(t *testing.T) {
			manifestBytes, blobs := testOCIImageManifest(t)
			imagePath, digest := writeOCIImageLayout(t, manifestBytes, blobs)
			blobName, err := ociBlobName(digest)
			require.NoError(t, err)
			corrupted := append([]byte(nil), manifestBytes...)
			corrupted[0] ^= 1
			want := "blob digest mismatch"
			if changeSize {
				corrupted = append(corrupted, '\n')
				want = "blob size mismatch"
			}
			require.NoError(t, os.WriteFile(filepath.Join(imagePath, blobName), corrupted, 0600))
			reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{
				transparency.MeasurementTypeCMAASRuntime: digest,
			})
			var out bytes.Buffer
			err = runWithIO([]string{
				"release", "verify-artifacts", "--report", reportPath, "--request-id", "req-1",
				"--artifact", transparency.MeasurementTypeCMAASRuntime + "=" + imagePath,
			}, &out)
			require.ErrorContains(t, err, want)
			assert.Contains(t, out.String(), "Release artifacts verify: FAIL")
			assert.NotContains(t, out.String(), "PASS")
			assert.NotContains(t, out.String(), "recomputed measurement")
		})
	}
}

// TestReleaseVerifyArtifactsRequiresArtifact verifies a local artifact path is required.
func TestReleaseVerifyArtifactsRequiresArtifact(t *testing.T) {
	manifestBytes, blobs := testOCIImageManifest(t)
	imagePath, digest := writeOCIImageLayout(t, manifestBytes, blobs)
	reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{
		transparency.MeasurementTypeCMAASRuntime: digest,
	})
	_ = imagePath

	var out bytes.Buffer
	err := runWithIO([]string{
		"release", "verify-artifacts",
		"--request-id", "req-1",
		"--report", reportPath,
	}, &out)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "expected --artifact")
	assert.Contains(t, out.String(), "Release artifacts verify: FAIL")
}

// TestReleaseVerifyArtifactsRejectsUnsupportedKeys verifies unknown artifact types are not accepted as local verifiers.
func TestReleaseVerifyArtifactsRejectsUnsupportedKeys(t *testing.T) {
	manifestBytes, blobs := testOCIImageManifest(t)
	imagePath, digest := writeOCIImageLayout(t, manifestBytes, blobs)
	reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{
		transparency.MeasurementTypeCMAASRuntime: digest,
		"future.measurement":                     strings.Repeat("b", 96),
	})

	var out bytes.Buffer
	err := runWithIO([]string{
		"release", "verify-artifacts",
		"--request-id", "req-1",
		"--report", reportPath,
		"--artifact", "future.measurement=" + imagePath,
	}, &out)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not supported")
	assert.Contains(t, out.String(), "Release artifacts verify: FAIL")
}

// TestTransparencyVerifyRequiresExplicitReport verifies transparency verification reads reports through --report.
func TestTransparencyVerifyRequiresExplicitReport(t *testing.T) {
	reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{})

	var out bytes.Buffer
	err := runWithIO([]string{
		"transparency-log", "verify",
		"--request-id", "req-1",
		"--report", reportPath,
		"--checkpoint-state-dir", t.TempDir(),
	}, &out)

	require.Error(t, err)
	assert.NotContains(t, err.Error(), "expected one report file")
}

// TestTransparencyVerifyRejectsPositionalReport verifies report paths must use --report.
func TestTransparencyVerifyRejectsPositionalReport(t *testing.T) {
	reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{})

	var out bytes.Buffer
	err := runWithIO([]string{
		"transparency-log", "verify",
		"--request-id", "req-1",
		reportPath,
	}, &out)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected positional argument")
}

// TestTransparencyVerifyRejectsStateDirAlias verifies checkpoint state uses only the documented flag.
func TestTransparencyVerifyRejectsStateDirAlias(t *testing.T) {
	reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{})

	var out bytes.Buffer
	err := runWithIO([]string{
		"transparency-log", "verify",
		"--request-id", "req-1",
		"--report", reportPath,
		"--state-dir", t.TempDir(),
	}, &out)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "flag provided but not defined")
}

// TestPrintAttestationVerificationShowsAllChecks verifies successful attestation output lists each security check before the final result.
func TestPrintAttestationVerificationShowsAllChecks(t *testing.T) {
	var out bytes.Buffer

	printAttestationVerification(&out, auditInput{Label: "Request ID", Value: "req-1"}, &attestationVerification{
		TEEType:             "TDX",
		QuoteQVResult:       "0x0",
		DebugEnabled:        false,
		ServerPublicKeyHash: strings.Repeat("a", 64),
		QuoteReportData:     strings.Repeat("a", 64),
		RTMRComparisons: []rtmrComparison{{
			Index:    0,
			Quote:    strings.Repeat("b", 96),
			Replayed: strings.Repeat("b", 96),
		}},
		EventCount:   12,
		Measurements: []string{transparency.MeasurementTypeCMAASRuntime},
	})

	lines := out.String()
	assert.Contains(t, lines, "Request ID: req-1")
	assert.Contains(t, lines, "[*] TDX quote verify: PASS")
	assert.Contains(t, lines, "debug enabled: false")
	assert.NotContains(t, lines, "td attributes:")
	assert.Contains(t, lines, "[*] Report data binding check: PASS")
	assert.Contains(t, lines, "computed server public key hash: "+strings.Repeat("a", 64))
	assert.Contains(t, lines, "quote reportdata: "+strings.Repeat("a", 64))
	assert.Contains(t, lines, "[*] Eventlog replay verify: PASS")
	assert.Contains(t, lines, "events replayed: 12")
	assert.Contains(t, lines, "RTMR0:")
	assert.NotContains(t, lines, "match: yes")
	assert.Contains(t, lines, "[*] Release manifest measurement check: PASS")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(lines), "Attestation verify: PASS"))
}

// TestValidateTDXDebugDisabledRejectsDebugMode verifies attestation audit fails closed for debug TDX quotes.
func TestValidateTDXDebugDisabledRejectsDebugMode(t *testing.T) {
	var report tdx.TdReport10
	report.TdAttributes[0] = 0x01
	parsedQuote := &tdx.TdxEcdsaQuote{Report: report}

	debugEnabled, err := validateTDXDebugDisabled(parsedQuote)

	require.Error(t, err)
	assert.True(t, debugEnabled)
	assert.Contains(t, err.Error(), "debug mode is enabled")
}

// TestValidateTDXDebugDisabledAcceptsProductionMode verifies non-debug TDX quotes pass the audit check.
func TestValidateTDXDebugDisabledAcceptsProductionMode(t *testing.T) {
	var report tdx.TdReport10
	report.TdAttributes = [8]byte{0x00, 0x00, 0x00, 0x10}
	parsedQuote := &tdx.TdxEcdsaQuote{Report: report}

	debugEnabled, err := validateTDXDebugDisabled(parsedQuote)

	require.NoError(t, err)
	assert.False(t, debugEnabled)
}

// TestAttestationVerifyMissingMaterialFails verifies attestation verification requires a material reference.
func TestAttestationVerifyMissingMaterialFails(t *testing.T) {
	rec := sdk.TransparencyAuditRecord{RequestID: "req-1"}
	reportPath := writeReport(t, t.TempDir(), []sdk.TransparencyAuditRecord{rec})

	var out bytes.Buffer
	err := runWithIO([]string{"attestation", "verify", "--request-id", "req-1", "--report", reportPath}, &out)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not contain attestation_material_id")
	assert.Empty(t, out.String())
}

// TestLoadReportRecordRejectsDuplicateRequestID verifies request_id selection is unambiguous.
func TestLoadReportRecordRejectsDuplicateRequestID(t *testing.T) {
	dir := t.TempDir()
	reportPath := writeReport(t, dir, []sdk.TransparencyAuditRecord{
		reportRecordInDir(t, dir, "req-1", nil),
		reportRecordInDir(t, dir, "req-1", nil),
	})

	rec, err := loadReportRecord(reportPath, "req-1")

	assert.Nil(t, rec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "multiple records")
}

func writeReport(t *testing.T, dir string, records []sdk.TransparencyAuditRecord) string {
	t.Helper()

	path := filepath.Join(dir, "reports.jsonl")
	f, err := os.Create(path)
	require.NoError(t, err)
	defer f.Close()

	for _, rec := range records {
		data, err := json.Marshal(rec)
		require.NoError(t, err)
		_, err = fmt.Fprintln(f, string(data))
		require.NoError(t, err)
	}
	return path
}

func writeReportWithMeasurements(t *testing.T, requestID string, values map[string]string) string {
	t.Helper()
	measurements := make([]transparency.Measurement, 0, len(values))
	for measurementType, value := range values {
		measurements = append(measurements, transparency.NewStringMeasurement(measurementType, value))
	}
	return writeReportWithAttestationMaterial(t, requestID, &sdk.AttestationMaterial{
		TEEType: "TDX",
		Transparency: &attestation.TransparencyData{
			ReleaseManifest: transparency.ReleaseManifest{
				SchemaVersion: transparency.ReleaseManifestSchemaVersion,
				Measurements:  measurements,
			},
		},
	})
}

func writeReportWithAttestationMaterial(t *testing.T, requestID string, material *sdk.AttestationMaterial) string {
	t.Helper()

	dir := t.TempDir()
	rec := reportRecordInDir(t, dir, requestID, material)
	return writeReport(t, dir, []sdk.TransparencyAuditRecord{rec})
}

func reportRecordInDir(t *testing.T, dir string, requestID string, material *sdk.AttestationMaterial) sdk.TransparencyAuditRecord {
	t.Helper()

	if material == nil {
		material = &sdk.AttestationMaterial{TEEType: "TDX"}
	}
	data, err := json.Marshal(material)
	require.NoError(t, err)
	materialID := hexSHA256(data)
	materialDir := filepath.Join(dir, sdk.AttestationMaterialsDir)
	require.NoError(t, os.MkdirAll(materialDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(materialDir, materialID+".json"), data, 0600))

	return sdk.TransparencyAuditRecord{
		RequestID:             requestID,
		AttestationMaterialID: materialID,
		ServerPublicKey:       "server-public-key",
		EphemeralKeyShare:     "ephemeral-key-share",
		Signature:             "signature",
	}
}

func writeManifest(t *testing.T, manifest *transparency.ReleaseManifest) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "release-manifest.json")
	data, err := json.Marshal(manifest)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0600))
	return path
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

func testOCIImageManifest(t *testing.T) ([]byte, map[string][]byte) {
	t.Helper()

	config := []byte(`{"architecture":"amd64","os":"linux"}`)
	layer := []byte("layer blob")
	configDigest := sha256Digest(config)
	layerDigest := sha256Digest(layer)
	manifestBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    configDigest,
			"size":      len(config),
		},
		"layers": []map[string]any{{
			"mediaType": "application/vnd.oci.image.layer.v1.tar",
			"digest":    layerDigest,
			"size":      len(layer),
		}},
	})
	require.NoError(t, err)
	return manifestBytes, map[string][]byte{
		configDigest: config,
		layerDigest:  layer,
	}
}

func writeOCIImageLayout(t *testing.T, manifestBytes []byte, blobs map[string][]byte) (string, string) {
	t.Helper()

	dir := t.TempDir()
	digest := sha256Digest(manifestBytes)
	_, hexValue, err := splitDigest(digest)
	require.NoError(t, err)

	blobDir := filepath.Join(dir, "blobs", "sha256")
	require.NoError(t, os.MkdirAll(blobDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(blobDir, hexValue), manifestBytes, 0600))
	for digest, blob := range blobs {
		_, hexValue, err := splitDigest(digest)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(blobDir, hexValue), blob, 0600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0600))
	writeOCIIndex(t, filepath.Join(dir, "index.json"), digest, int64(len(manifestBytes)))
	return dir, digest
}

func writeOCIImageArchive(t *testing.T, manifestBytes []byte, blobs map[string][]byte) (string, string) {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "image.tar")
	f, err := os.Create(path)
	require.NoError(t, err)
	defer f.Close()

	digest := sha256Digest(manifestBytes)
	_, hexValue, err := splitDigest(digest)
	require.NoError(t, err)
	indexBytes := ociIndexBytes(t, digest, int64(len(manifestBytes)))

	tw := tar.NewWriter(f)
	writeTarFile(t, tw, "index.json", indexBytes)
	writeTarFile(t, tw, "oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	writeTarFile(t, tw, "blobs/sha256/"+hexValue, manifestBytes)
	for digest, blob := range blobs {
		_, hexValue, err := splitDigest(digest)
		require.NoError(t, err)
		writeTarFile(t, tw, "blobs/sha256/"+hexValue, blob)
	}
	require.NoError(t, tw.Close())
	return path, digest
}

func writeOCIMultiArchArchive(t *testing.T, corruptSecondLayer, nestedIndex bool) (string, string, map[string]string) {
	t.Helper()

	allBlobs := map[string][]byte{}
	descriptors := make([]map[string]any, 0, 2)
	platformDigests := make(map[string]string, 2)
	for _, architecture := range []string{"amd64", "arm64"} {
		config := []byte(fmt.Sprintf(`{"architecture":%q,"os":"linux"}`, architecture))
		layer := []byte("layer-" + architecture)
		configDigest := sha256Digest(config)
		layerDigest := sha256Digest(layer)
		manifestBytes, err := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     ociImageManifestMediaType,
			"config": map[string]any{
				"mediaType": "application/vnd.oci.image.config.v1+json",
				"digest":    configDigest,
				"size":      len(config),
			},
			"layers": []map[string]any{{
				"mediaType": "application/vnd.oci.image.layer.v1.tar",
				"digest":    layerDigest,
				"size":      len(layer),
			}},
		})
		require.NoError(t, err)
		manifestDigest := sha256Digest(manifestBytes)
		platformDigests[architecture] = manifestDigest
		descriptors = append(descriptors, map[string]any{
			"mediaType": ociImageManifestMediaType,
			"digest":    manifestDigest,
			"size":      len(manifestBytes),
			"platform":  map[string]string{"architecture": architecture, "os": "linux"},
		})
		allBlobs[manifestDigest] = manifestBytes
		allBlobs[configDigest] = config
		allBlobs[layerDigest] = layer
		if corruptSecondLayer && architecture == "arm64" {
			allBlobs[layerDigest] = []byte("tampered-layer")
		}
	}
	indexBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     ociImageIndexMediaType,
		"manifests":     descriptors,
	})
	require.NoError(t, err)

	indexDigest := sha256Digest(indexBytes)
	if nestedIndex {
		allBlobs[indexDigest] = indexBytes
		indexBytes, err = json.Marshal(ociIndex{Manifests: []ociDescriptor{{
			MediaType: ociImageIndexMediaType,
			Digest:    indexDigest,
			Size:      int64(len(indexBytes)),
		}}})
		require.NoError(t, err)
	}

	path := filepath.Join(t.TempDir(), "multiarch.oci.tar")
	f, err := os.Create(path)
	require.NoError(t, err)
	tw := tar.NewWriter(f)
	writeTarFile(t, tw, "index.json", indexBytes)
	writeTarFile(t, tw, "oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	for digest, blob := range allBlobs {
		_, value, err := splitDigest(digest)
		require.NoError(t, err)
		writeTarFile(t, tw, "blobs/sha256/"+value, blob)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, f.Close())
	return path, indexDigest, platformDigests
}

func writeOCIIndex(t *testing.T, path string, digest string, size int64) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, ociIndexBytes(t, digest, size), 0600))
}

func ociIndexBytes(t *testing.T, digest string, size int64) []byte {
	t.Helper()

	data, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests": []map[string]any{{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    digest,
			"size":      size,
		}},
	})
	require.NoError(t, err)
	return data
}

func writeTarFile(t *testing.T, tw *tar.Writer, name string, data []byte) {
	t.Helper()

	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: name,
		Mode: 0600,
		Size: int64(len(data)),
	}))
	_, err := tw.Write(data)
	require.NoError(t, err)
}
