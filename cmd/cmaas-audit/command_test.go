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
	rec, err := loadReportRecord(reportPath, "d0e30a62-68ee-92fd-9b5b-00646ec26f02")

	require.NoError(t, err)
	manifest, err := manifestFromRecord(reportPath, rec)
	require.NoError(t, err)
	require.NoError(t, transparency.ValidateReleaseManifest(manifest))
	measurement, ok := manifest.FindMeasurement(transparency.MeasurementTypeCMAASRuntime)
	require.True(t, ok)
	value, err := measurement.StringValue()
	require.NoError(t, err)
	assert.Equal(t, "sha256:d42f6e1b2aafb59383d0892824aebf5e0a2e27dad989a3fb26552a6e77e4be46", value)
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
		"--request-id", "d0e30a62-68ee-92fd-9b5b-00646ec26f02",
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
		"--request-id", "d0e30a62-68ee-92fd-9b5b-00646ec26f02",
	}, &out)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Transparency log entries: 1")
	assert.Contains(t, out.String(), "Entry 1 (rekor-v1):")
	assert.Contains(t, out.String(), "URL: https://rekor.sigstore.dev")
	assert.Contains(t, out.String(), "log index: 2279770888")
	assert.Contains(t, out.String(), "inclusion proof index: 2157866626")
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
		supportedContainerArtifactKey: digest,
	})

	var out bytes.Buffer
	err := runWithIO([]string{
		"release", "verify-artifacts",
		"--request-id", "req-1",
		"--report", reportPath,
		"--artifact", supportedContainerArtifactKey + "=" + imagePath,
	}, &out)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Request ID: req-1")
	assert.Contains(t, out.String(), "Checks:")
	assert.Contains(t, out.String(), "[*] "+supportedContainerArtifactKey+" artifact verify: PASS")
	assert.Contains(t, out.String(), "verifier: oci_image_archive_integrity")
	assert.Contains(t, out.String(), "path: "+imagePath)
	assert.Contains(t, out.String(), "release manifest digest: "+digest)
	assert.Contains(t, out.String(), "computed image manifest digest: "+digest)
	assert.Contains(t, out.String(), "OCI config blob check: size and sha256 match descriptor")
	assert.Contains(t, out.String(), "OCI layer blob check: 1 blobs; size and sha256 match descriptors")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(out.String()), "Release artifacts verify: PASS"))
}

// TestReleaseVerifyArtifactsContainerArchive verifies OCI archives are accepted for container verification.
func TestReleaseVerifyArtifactsContainerArchive(t *testing.T) {
	manifestBytes, blobs := testOCIImageManifest(t)
	imagePath, digest := writeOCIImageArchive(t, manifestBytes, blobs)
	manifestPath := writeManifest(t, &transparency.ReleaseManifest{
		SchemaVersion: transparency.ReleaseManifestSchemaVersion,
		Measurements: []transparency.Measurement{
			transparency.NewStringMeasurement(supportedContainerArtifactKey, digest),
		},
	})

	var out bytes.Buffer
	err := runWithIO([]string{
		"release", "verify-artifacts",
		"--manifest", manifestPath,
		"--artifact", supportedContainerArtifactKey + "=" + imagePath,
	}, &out)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Manifest: "+displayPath(manifestPath))
	assert.Contains(t, out.String(), "Checks:")
	assert.Contains(t, out.String(), "[*] "+supportedContainerArtifactKey+" artifact verify: PASS")
	assert.Contains(t, out.String(), "path: "+imagePath)
	assert.Contains(t, out.String(), "format: oci-archive")
	assert.Contains(t, out.String(), "OCI index descriptor digest: "+digest)
	assert.Contains(t, out.String(), "computed image manifest digest: "+digest)
	assert.Contains(t, out.String(), "OCI layer blob check: 1 blobs; size and sha256 match descriptors")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(out.String()), "Release artifacts verify: PASS"))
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
		supportedContainerArtifactKey: digest,
	})

	var out bytes.Buffer
	err := runWithIO([]string{
		"release", "verify-artifacts",
		"--request-id", "req-1",
		"--report", reportPath,
		"--artifact", supportedContainerArtifactKey + "=" + imagePath,
	}, &out)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "OCI layer 0 blob digest mismatch")
	assert.Contains(t, out.String(), "Release artifacts verify: FAIL")
}

// TestReleaseVerifyArtifactsRequiresArtifact verifies a local artifact path is required.
func TestReleaseVerifyArtifactsRequiresArtifact(t *testing.T) {
	manifestBytes, blobs := testOCIImageManifest(t)
	imagePath, digest := writeOCIImageLayout(t, manifestBytes, blobs)
	reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{
		supportedContainerArtifactKey: digest,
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

// TestReleaseVerifyArtifactsRejectsUnsupportedKeys verifies the initial verifier is scoped to cmaas runtime.
func TestReleaseVerifyArtifactsRejectsUnsupportedKeys(t *testing.T) {
	manifestBytes, blobs := testOCIImageManifest(t)
	imagePath, digest := writeOCIImageLayout(t, manifestBytes, blobs)
	reportPath := writeReportWithMeasurements(t, "req-1", map[string]string{
		supportedContainerArtifactKey: digest,
		"future.measurement":          strings.Repeat("b", 96),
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
		Measurements: []string{supportedContainerArtifactKey},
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
	writeOCIIndex(t, filepath.Join(dir, "index.json"), digest)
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
	indexBytes := ociIndexBytes(t, digest)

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

func writeOCIIndex(t *testing.T, path string, digest string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, ociIndexBytes(t, digest), 0600))
}

func ociIndexBytes(t *testing.T, digest string) []byte {
	t.Helper()

	data, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests": []map[string]any{{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    digest,
			"size":      1,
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
