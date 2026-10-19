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
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
)

// TestVerifyArtifactsAcceptsCombinedRelease verifies the supported TD and CMaaS runtime artifacts can be checked in one release.
func TestVerifyArtifactsAcceptsCombinedRelease(t *testing.T) {
	dir := t.TempDir()

	tdShim := testTDShimImage()
	tdShimPath := filepath.Join(dir, "td-shim.bin")
	require.NoError(t, os.WriteFile(tdShimPath, tdShim, 0600))

	kernel := make([]byte, 1024)
	binary.LittleEndian.PutUint16(kernel[kernelProtocolOffset:], minKernelProtocol)
	kernelPath := filepath.Join(dir, "vmlinuz")
	require.NoError(t, os.WriteFile(kernelPath, kernel, 0600))
	paddedKernel := make([]byte, defaultTDKernelSize)
	copy(paddedKernel, kernel)
	kernelDigest := sha512.Sum384(paddedKernel)

	manifestBytes, blobs := testOCIImageManifest(t)
	ociPath, ociDigest := writeOCIImageArchive(t, manifestBytes, blobs)
	manifest := &transparency.ReleaseManifest{
		SchemaVersion: transparency.ReleaseManifestSchemaVersion,
		Measurements: []transparency.Measurement{
			transparency.NewStringMeasurement(transparency.MeasurementTypeTDShim, testTDShimExpectedMRTD(tdShim)),
			transparency.NewStringMeasurement(transparency.MeasurementTypeTDKernel, hex.EncodeToString(kernelDigest[:])),
			transparency.NewStringMeasurement(transparency.MeasurementTypeCMAASRuntime, ociDigest),
		},
	}

	verified, unchecked, err := verifyArtifacts(manifest, componentPaths{
		transparency.MeasurementTypeTDShim:       tdShimPath,
		transparency.MeasurementTypeTDKernel:     kernelPath,
		transparency.MeasurementTypeCMAASRuntime: ociPath,
	})
	require.NoError(t, err)
	require.Len(t, verified, 3)
	assert.Equal(t, transparency.MeasurementTypeTDShim, verified[0].Name)
	assert.Equal(t, transparency.MeasurementTypeTDKernel, verified[1].Name)
	assert.Equal(t, transparency.MeasurementTypeCMAASRuntime, verified[2].Name)
	assert.Empty(t, unchecked)

	// Reversed CLI arguments still display the prescribed boot component order.
	var out bytes.Buffer
	require.NoError(t, runWithIO([]string{
		"release", "verify-artifacts", "--manifest", writeManifest(t, manifest),
		"--artifact", transparency.MeasurementTypeCMAASRuntime + "=" + ociPath,
		"--artifact", transparency.MeasurementTypeTDKernel + "=" + kernelPath,
		"--artifact", transparency.MeasurementTypeTDShim + "=" + tdShimPath,
	}, &out))
	shimPosition := strings.Index(out.String(), "[*] tdx.td-shim artifact verify: PASS")
	kernelPosition := strings.Index(out.String(), "[*] tdx.kernel artifact verify: PASS")
	runtimePosition := strings.Index(out.String(), "[*] container.image.cmaas-runtime artifact verify: PASS")
	require.NotEqual(t, -1, shimPosition)
	require.NotEqual(t, -1, kernelPosition)
	require.NotEqual(t, -1, runtimePosition)
	assert.Less(t, shimPosition, kernelPosition)
	assert.Less(t, kernelPosition, runtimePosition)
	assert.Contains(t, out.String(), "measurement check:            release manifest == recomputed MRTD")
	assert.Contains(t, out.String(), "measurement check:                     release manifest == recomputed kernel digest")
	assert.Contains(t, out.String(), "reference measurement (MRTD): "+testTDShimExpectedMRTD(tdShim))
	assert.Contains(t, out.String(), "recomputed measurement:       "+testTDShimExpectedMRTD(tdShim))
	assert.Contains(t, out.String(), "reference measurement (kernel digest): "+hex.EncodeToString(kernelDigest[:]))
	assert.Contains(t, out.String(), "recomputed measurement:                "+hex.EncodeToString(kernelDigest[:]))
	assert.Contains(t, out.String(), "hash algorithm:                        SHA-384")
	assert.Contains(t, out.String(), "padded kernel size:                    33554432 bytes")
	assert.NotContains(t, out.String(), "OCI index:")
}

func TestPrintArtifactVerificationDetailsAlignsReorderedLabels(t *testing.T) {
	// Alignment must work with arbitrary labels and with the longest label in any position.
	for _, details := range [][]verificationDetail{
		{{Label: "format", Value: "archive"}, {Label: "reference value", Value: "expected"}, {Label: "computed value", Value: "actual"}},
		{{Label: "computed value", Value: "actual"}, {Label: "format", Value: "archive"}, {Label: "reference value", Value: "expected"}},
	} {
		var out bytes.Buffer
		printArtifactVerificationDetails(&out, artifactVerification{Details: details})
		lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")[3:]
		require.Len(t, lines, len(details))
		for i, detail := range details {
			assert.True(t, strings.HasPrefix(lines[i], "  "+detail.Label+":"))
			assert.Equal(t, 19, strings.LastIndex(lines[i], detail.Value))
		}
	}
}

// TestMeasurementDisplaysUseComponentOrder verifies all measurement displays share the artifact order without changing the signed manifest.
func TestMeasurementDisplaysUseComponentOrder(t *testing.T) {
	manifest := &transparency.ReleaseManifest{
		SchemaVersion: transparency.ReleaseManifestSchemaVersion,
		Measurements: []transparency.Measurement{
			transparency.NewStringMeasurement("future.z", "z"),
			transparency.NewStringMeasurement(transparency.MeasurementTypeCMAASRuntime, "runtime"),
			transparency.NewStringMeasurement(transparency.MeasurementTypeTDKernel, "kernel"),
			transparency.NewStringMeasurement("future.a", "a"),
			transparency.NewStringMeasurement(transparency.MeasurementTypeTDShim, "shim"),
		},
	}
	original := append([]transparency.Measurement(nil), manifest.Measurements...)
	want := []string{"tdx.td-shim", "tdx.kernel", "container.image.cmaas-runtime", "future.a", "future.z"}
	assert.Equal(t, want, sortedMeasurementNames(manifest))
	assert.Equal(t, want, notCheckedMeasurementNames(manifest, nil))
	assert.Equal(t, []string{"tdx.td-shim", "container.image.cmaas-runtime", "future.a", "future.z"},
		notCheckedMeasurementNames(manifest, []string{transparency.MeasurementTypeTDKernel}))
	var out bytes.Buffer
	dumpManifest(&out, auditInput{}, manifest)
	previous := -1
	for _, name := range want {
		position := strings.Index(out.String(), "[*] "+name+"\n")
		require.NotEqual(t, -1, position)
		assert.Greater(t, position, previous)
		previous = position
	}
	assert.Equal(t, original, manifest.Measurements)
}

func TestVerifyArtifactsUsesComponentOrderForFailures(t *testing.T) {
	// When multiple supplied artifacts fail, td-shim must be attempted first regardless of map iteration order.
	manifest := &transparency.ReleaseManifest{
		SchemaVersion: transparency.ReleaseManifestSchemaVersion,
		Measurements: []transparency.Measurement{
			transparency.NewStringMeasurement(transparency.MeasurementTypeTDKernel, strings.Repeat("a", 96)),
			transparency.NewStringMeasurement(transparency.MeasurementTypeTDShim, strings.Repeat("b", 96)),
		},
	}
	missing := filepath.Join(t.TempDir(), "missing")
	_, _, err := verifyArtifacts(manifest, componentPaths{
		transparency.MeasurementTypeTDKernel: missing,
		transparency.MeasurementTypeTDShim:   missing,
	})
	require.Error(t, err)
	assert.True(t, strings.HasPrefix(err.Error(), "tdx.td-shim: open td-shim image:"), err.Error())
}

// TestVerifyTDKernelArtifactRecomputesPaddedDigest verifies the audit value matches Artifact Server's 32 MiB kernel rule.
func TestVerifyTDKernelArtifactRecomputesPaddedDigest(t *testing.T) {
	image := make([]byte, 1024)
	binary.LittleEndian.PutUint16(image[kernelProtocolOffset:], minKernelProtocol)
	padded := make([]byte, defaultTDKernelSize)
	copy(padded, image)
	digest := sha512.Sum384(padded)
	path := filepath.Join(t.TempDir(), "vmlinuz")
	require.NoError(t, os.WriteFile(path, image, 0600))

	result, err := verifyTDKernelArtifact(transparency.MeasurementTypeTDKernel, path,
		transparency.NewStringMeasurement(transparency.MeasurementTypeTDKernel, hex.EncodeToString(digest[:])))
	require.NoError(t, err)
	assert.Equal(t, "td_kernel", result.Verifier)
}

// TestVerifyTDShimArtifactRecomputesMRTD verifies a TDVF td-shim image is measured from metadata and page contents.
func TestVerifyTDShimArtifactRecomputesMRTD(t *testing.T) {
	image := testTDShimImage()
	expected := testTDShimExpectedMRTD(image)
	path := filepath.Join(t.TempDir(), "td-shim.bin")
	require.NoError(t, os.WriteFile(path, image, 0600))

	result, err := verifyTDShimArtifact(transparency.MeasurementTypeTDShim, path,
		transparency.NewStringMeasurement(transparency.MeasurementTypeTDShim, expected))
	require.NoError(t, err)
	assert.Equal(t, "td_shim", result.Verifier)
}

func testTDShimImage() []byte {
	const dataSize = tdShimPageSize
	metadataStart := dataSize
	imageSize := metadataStart + tdShimGUIDSize + tdShimMetadataDescriptorSize + tdShimMetadataSectionSize + tdShimDescriptorOffset
	image := make([]byte, imageSize)
	for i := 0; i < dataSize; i++ {
		image[i] = 0xab
	}
	copy(image[metadataStart:], tdShimMetadataGUID[:])
	descriptorOffset := metadataStart + tdShimGUIDSize
	binary.LittleEndian.PutUint32(image[descriptorOffset:], tdShimMetadataSignature)
	binary.LittleEndian.PutUint32(image[descriptorOffset+4:], tdShimMetadataDescriptorSize+tdShimMetadataSectionSize)
	binary.LittleEndian.PutUint32(image[descriptorOffset+8:], 1)
	binary.LittleEndian.PutUint32(image[descriptorOffset+12:], 1)
	sectionOffset := descriptorOffset + tdShimMetadataDescriptorSize
	binary.LittleEndian.PutUint32(image[sectionOffset:], 0)
	binary.LittleEndian.PutUint32(image[sectionOffset+4:], dataSize)
	binary.LittleEndian.PutUint64(image[sectionOffset+8:], 0x1000)
	binary.LittleEndian.PutUint64(image[sectionOffset+16:], dataSize)
	binary.LittleEndian.PutUint32(image[sectionOffset+24:], 1)
	binary.LittleEndian.PutUint32(image[sectionOffset+28:], tdShimAttrExtendMR)
	binary.LittleEndian.PutUint32(image[imageSize-tdShimDescriptorOffset:], uint32(metadataStart+tdShimGUIDSize))
	return image
}

func TestCalculateTDShimMRTDOVMFMetadata(t *testing.T) {
	// OVMF metadata must locate the same measured section and reject malformed table entries.
	base := testTDShimImage()
	image := append(append([]byte(nil), base...), make([]byte, 96)...)
	size := len(image)
	copy(image[size-tdShimOVMFFooterGUIDOffset:], tdShimOVMFFooterGUID[:])
	binary.LittleEndian.PutUint16(image[size-50:], 40)
	copy(image[size-66:], tdShimOVMFMetadataGUID[:])
	binary.LittleEndian.PutUint16(image[size-68:], 22)
	binary.LittleEndian.PutUint32(image[size-72:], uint32(size-tdShimPageSize-tdShimGUIDSize))

	digest, err := buildTDShimMRTD(bytes.NewReader(image), size)
	require.NoError(t, err)
	assert.Equal(t, testTDShimExpectedMRTD(base), hex.EncodeToString(digest))

	tests := []struct {
		name   string
		mutate func([]byte)
		want   string
	}{
		{"short table", func(data []byte) { binary.LittleEndian.PutUint16(data[size-50:], 17) }, "invalid OVMF table length"},
		{"zero entry", func(data []byte) { binary.LittleEndian.PutUint16(data[size-68:], 0) }, "invalid OVMF table entry length"},
		{"missing offset", func(data []byte) { binary.LittleEndian.PutUint16(data[size-68:], 18) }, "too short for offset"},
		{"overflowing entry length", func(data []byte) {
			binary.LittleEndian.PutUint16(data[size-50:], 62)
			data[size-66] ^= 1 // Skip the first GUID to inspect the second table entry.
			binary.LittleEndian.PutUint16(data[size-90:], 65535)
		}, "invalid OVMF table entry length"},
		{"out of bounds metadata", func(data []byte) { binary.LittleEndian.PutUint32(data[size-72:], uint32(size+1)) }, "invalid TDX metadata offset"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			invalid := append([]byte(nil), image...)
			tt.mutate(invalid)
			_, err := buildTDShimMRTD(bytes.NewReader(invalid), size)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestCalculateTDKernelReferenceRejectsInvalidInputs(t *testing.T) {
	// Invalid sizes and boot protocol versions must fail before producing a reference digest.
	for _, tt := range []struct {
		name     string
		size     int
		protocol uint16
		want     string
	}{
		{"oversized", defaultTDKernelSize + 1, minKernelProtocol, "exceeds kernel-size"},
		{"truncated", kernelProtocolOffset + 1, 0, "too short"},
		{"old protocol", 1024, minKernelProtocol - 1, "protocol version"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := make([]byte, tt.size)
			if len(data) >= kernelProtocolOffset+2 {
				binary.LittleEndian.PutUint16(data[kernelProtocolOffset:], tt.protocol)
			}
			path := filepath.Join(t.TempDir(), "kernel")
			require.NoError(t, os.WriteFile(path, data, 0600))
			_, err := calculateTDKernelReference(path)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func testTDShimExpectedMRTD(image []byte) string {
	h := sha512.New384()
	gpa := uint64(0x1000)
	pageAdd := make([]byte, tdShimMRExtendBufferSize)
	copy(pageAdd, []byte("MEM.PAGE.ADD"))
	binary.LittleEndian.PutUint64(pageAdd[tdShimMemPageAddGPAOffset:], gpa)
	h.Write(pageAdd)
	for chunk := 0; chunk < tdShimPageSize/tdShimMRExtendGranularity; chunk++ {
		chunkGPA := gpa + uint64(chunk*tdShimMRExtendGranularity)
		header := make([]byte, tdShimMRExtendBufferSize)
		copy(header, []byte("MR.EXTEND"))
		binary.LittleEndian.PutUint64(header[tdShimMRExtendGPAOffset:], chunkGPA)
		h.Write(header)
		offset := chunk * tdShimMRExtendGranularity
		h.Write(image[offset : offset+tdShimMRExtendGranularity])
	}
	return hex.EncodeToString(h.Sum(nil))
}
