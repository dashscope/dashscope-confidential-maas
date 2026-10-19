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

package tdx

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReplayEventLogOVMF(t *testing.T) {
	// Load OVMF eventlog data
	testDataPath := filepath.Join("testdata", "quote", "tdx_CCEL_data_ovmf")
	eventLogData, err := os.ReadFile(testDataPath)
	require.NoError(t, err, "failed to read OVMF eventlog data: %s", testDataPath)

	// Replay eventlog to calculate RTMRs
	rtmrs, err := ReplayEventLog(eventLogData)

	// Verify replay succeeded
	require.NoError(t, err, "replay should succeed with valid OVMF eventlog data")
	require.NotNil(t, rtmrs, "rtmrs should not be nil when replay succeeds")

	// Verify RTMR structure
	assert.Len(t, rtmrs, 4, "should have 4 RTMR values")
	for i, rtmr := range rtmrs {
		assert.Len(t, rtmr, 48, "RTMR[%d] should be 48 bytes", i)
	}

	t.Logf("OVMF eventlog replay succeeded")
}

func TestReplayEventLogGn8vTee(t *testing.T) {
	// Load eventlog data
	testDataPath := filepath.Join("testdata", "quote", "tdx_CCEL_data")
	eventLogData, err := os.ReadFile(testDataPath)
	require.NoError(t, err, "failed to read eventlog data: %s", testDataPath)

	// Replay eventlog to calculate RTMRs
	rtmrs, err := ReplayEventLog(eventLogData)

	// Verify replay succeeded
	require.NoError(t, err, "replay should succeed with valid eventlog data")
	require.NotNil(t, rtmrs, "rtmrs should not be nil when replay succeeds")

	// Verify RTMR structure
	assert.Len(t, rtmrs, 4, "should have 4 RTMR values")
	for i, rtmr := range rtmrs {
		assert.Len(t, rtmr, 48, "RTMR[%d] should be 48 bytes", i)
	}

	t.Logf("eventlog replay succeeded")
}

func TestReplayEventLogUKI(t *testing.T) {
	// Load UKI eventlog data
	testDataPath := filepath.Join("testdata", "quote", "tdx_CCEL_data_uki")
	eventLogData, err := os.ReadFile(testDataPath)
	require.NoError(t, err, "failed to read UKI eventlog data: %s", testDataPath)

	// Replay eventlog to calculate RTMRs
	rtmrs, err := ReplayEventLog(eventLogData)

	// Verify replay succeeded
	require.NoError(t, err, "replay should succeed with valid UKI eventlog data")
	require.NotNil(t, rtmrs, "rtmrs should not be nil when replay succeeds")

	// Verify RTMR structure
	assert.Len(t, rtmrs, 4, "should have 4 RTMR values")
	for i, rtmr := range rtmrs {
		assert.Len(t, rtmr, 48, "RTMR[%d] should be 48 bytes", i)
	}

	t.Logf("UKI eventlog replay succeeded")
}

func TestReplayEventLogPai(t *testing.T) {
	testDataPath := filepath.Join("testdata", "quote", "tdx_CCEL_data_pai")
	eventLogData, err := os.ReadFile(testDataPath)
	require.NoError(t, err, "failed to read PAI eventlog data: %s", testDataPath)

	rtmrs, err := ReplayEventLog(eventLogData)
	require.NoError(t, err, "replay should succeed with valid PAI eventlog data")
	require.NotNil(t, rtmrs, "rtmrs should not be nil when replay succeeds")

	assert.Len(t, rtmrs, 4, "should have 4 RTMR values")
	for i, rtmr := range rtmrs {
		assert.Len(t, rtmr, 48, "RTMR[%d] should be 48 bytes", i)
	}

	t.Logf("PAI eventlog replay succeeded")
}

// TestDumpEventLogPai walks every entry of the PAI eventlog and prints
// per-event details + RTMR extend trace.
// Run with `-v`. Useful for eyeballing event types, AAEL payload format,
// and verifying per-event digests alongside the final RTMR.
func TestDumpEventLogPai(t *testing.T) {
	testDataPath := filepath.Join("testdata", "quote", "tdx_CCEL_data_pai")
	data, err := os.ReadFile(testDataPath)
	require.NoError(t, err)

	tdEventLog, err := NewTDEventLog(data)
	require.NoError(t, err)
	require.NotNil(t, tdEventLog)

	// Set EVENT_DUMP_FILE=<path> to write the dump to that path (relative
	// or absolute, in the test's working directory) without testing.T
	// line-number prefixes. Without the env var, output goes through
	// t.Logf and is only visible with `go test -v`.
	logf := t.Logf
	if path := os.Getenv("EVENT_DUMP_FILE"); path != "" {
		f, err := os.Create(path)
		require.NoError(t, err)
		defer f.Close()
		logf = func(format string, a ...any) {
			fmt.Fprintf(f, format+"\n", a...)
		}
		t.Logf("dumping to %s", path)
	}

	logf("========== PAI EVENTLOG REPLAY DETAILS ==========")
	logf("Parsed successfully: %d events found", len(tdEventLog.Entries))

	var rtmrs [TDX_RTMR_COUNT][TDX_RTMR_LENGTH_BY_BYTES]byte
	logf("Initial RTMR values (all zeros):")
	for i := range rtmrs {
		logf("  RTMR%d: %x", i, rtmrs[i])
	}

	for i, e := range tdEventLog.Entries {
		rtmrIdx := int(e.TDRegisterIndex) - 1

		logf("")
		logf("[EVENT #%d]", i)
		logf("  Event Type:  0x%x (%s)", e.EventType, paiEventTypeName(e.EventType))
		logf("  Target RTMR: RTMR%d", rtmrIdx)
		logf("  Event Size:  %d bytes", e.EventSize)
		logf("  Event Data (HEX):   %s", hex.EncodeToString(e.Event))
		logf("  Event Data (ASCII): %s", asciiSafe(e.Event))

		recorded := e.Digests[0]
		logf("  Digest (recorded):  %x", recorded)

		computed, ok := paiComputeEventDigest(e)
		if ok {
			logf("  Digest (computed):  %x", computed)
			if bytes.Equal(computed, recorded) {
				logf("  [VERIFY] Digest MATCH")
			} else {
				logf("  [VERIFY] Digest MISMATCH")
			}
		} else {
			logf("  [VERIFY] SKIP (no compute logic for this event type)")
		}

		// Extend RTMR: rtmr = sha384(rtmr || digest)
		before := rtmrs[rtmrIdx]
		h := sha512.New384()
		h.Write(before[:])
		h.Write(recorded)
		copy(rtmrs[rtmrIdx][:], h.Sum(nil))
		logf("  RTMR%d BEFORE: %x", rtmrIdx, before)
		logf("  RTMR%d AFTER:  %x", rtmrIdx, rtmrs[rtmrIdx])

		if e.EventType == EV_EVENT_TAG && len(e.Event) > AAEL_TAGGED_EVENT_HEADER_SIZE {
			payload := e.Event[AAEL_TAGGED_EVENT_HEADER_SIZE:]
			logf("  AAEL payload:       %s",
				strings.TrimRight(string(payload), "\x00"))
		}
	}

	logf("")
	logf("========== FINAL RTMRs ==========")
	for i := range rtmrs {
		logf("  RTMR%d: %x", i, rtmrs[i])
	}

	// Cross-check against package Replay path.
	got, err := ReplayEventLog(data)
	require.NoError(t, err)
	for i := range got {
		assert.Equal(t, rtmrs[i], got[i], "RTMR%d divergence between local and ReplayEventLog", i)
	}

}

func paiComputeEventDigest(e *TDEventLogEntry) ([]byte, bool) {
	switch e.EventType {
	case EV_EFI_VARIABLE_BOOT:
		v, err := NewVariableLog(e.Event)
		if err != nil {
			return nil, false
		}
		h := sha512.New384()
		h.Write(v.VariableData)
		return h.Sum(nil), true
	case EV_EFI_VARIABLE_DRIVER_CONFIG, EV_SEPARATOR, EV_EFI_ACTION,
		EV_EFI_GPT_EVENT, EV_EFI_VARIABLE_AUTHORITY:
		h := sha512.New384()
		h.Write(e.Event)
		return h.Sum(nil), true
	default:
		return nil, false
	}
}

func asciiSafe(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func paiEventTypeName(t uint32) string {
	switch t {
	case EV_PREBOOT_CERT:
		return "EV_PREBOOT_CERT"
	case EV_POST_CODE:
		return "EV_POST_CODE"
	case EV_NO_ACTION:
		return "EV_NO_ACTION"
	case EV_SEPARATOR:
		return "EV_SEPARATOR"
	case EV_ACTION:
		return "EV_ACTION"
	case EV_EVENT_TAG:
		return "EV_EVENT_TAG"
	case EV_PLATFORM_CONFIG_FLAGS:
		return "EV_PLATFORM_CONFIG_FLAGS"
	case EV_IPL:
		return "EV_IPL"
	case EV_EFI_VARIABLE_DRIVER_CONFIG:
		return "EV_EFI_VARIABLE_DRIVER_CONFIG"
	case EV_EFI_VARIABLE_BOOT:
		return "EV_EFI_VARIABLE_BOOT"
	case EV_EFI_BOOT_SERVICES_APPLICATION:
		return "EV_EFI_BOOT_SERVICES_APPLICATION"
	case EV_EFI_BOOT_SERVICES_DRIVER:
		return "EV_EFI_BOOT_SERVICES_DRIVER"
	case EV_EFI_RUNTIME_SERVICES_DRIVER:
		return "EV_EFI_RUNTIME_SERVICES_DRIVER"
	case EV_EFI_GPT_EVENT:
		return "EV_EFI_GPT_EVENT"
	case EV_EFI_ACTION:
		return "EV_EFI_ACTION"
	case EV_EFI_PLATFORM_FIRMWARE_BLOB2:
		return "EV_EFI_PLATFORM_FIRMWARE_BLOB2"
	case EV_EFI_HANDOFF_TABLES2:
		return "EV_EFI_HANDOFF_TABLES2"
	case EV_EFI_VARIABLE_AUTHORITY:
		return "EV_EFI_VARIABLE_AUTHORITY"
	default:
		return fmt.Sprintf("UNKNOWN(0x%X)", t)
	}
}

// TestExtractAAELContainerEvents verifies the current kangaroo/pull-image event format.
func TestExtractAAELContainerEvents(t *testing.T) {
	// A real PAI eventlog must retain support for the deployed AAEL format.
	data, err := os.ReadFile(filepath.Join("testdata", "quote", "tdx_CCEL_data_pai"))
	require.NoError(t, err)

	events, err := ExtractAAELContainerEvents(data)
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Equal(t, "pai-registry.cn-wulanchabu-acdr-1.cr.aliyuncs.com/default/busybox:2025052701", events[0].Reference)
	assert.Equal(t, "sha256:16ece118a36d152ed7562347741470b1bb0b0f7561ff1fe0049857a03d4fec5d", events[0].Digest)
}

func TestExtractAAELContainerEventsRejectsTampering(t *testing.T) {
	// Changing AAEL plaintext without changing the measured digest must be rejected.
	data, err := os.ReadFile(filepath.Join("testdata", "quote", "tdx_CCEL_data_pai"))
	require.NoError(t, err)
	tampered := append([]byte(nil), data...)
	offset := bytes.Index(tampered, []byte("busybox"))
	require.NotEqual(t, -1, offset)
	tampered[offset] = 'B'

	_, err = ExtractAAELContainerEvents(tampered)
	assert.ErrorContains(t, err, "AAEL event digest mismatch")
}

func TestExtractAAELContainerEventsIgnoresOtherDomains(t *testing.T) {
	// The same operation from another AAEL domain must not become a container measurement.
	data := testAAELEventLog("example.com kangaroo/pull-image {\"reference\":\"repo/cmaas-runtime:tag\",\"digest\":\"sha256:"+strings.Repeat("a", 64)+"\"}", 4)

	events, err := ExtractAAELContainerEvents(data)
	require.NoError(t, err)
	assert.Empty(t, events)
}

// TestExtractTDPayloadMeasurementFromPAIEventLog verifies the kernel measurement comes from the td_payload binary event.
func TestExtractTDPayloadMeasurementFromPAIEventLog(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "quote", "tdx_CCEL_data_pai"))
	require.NoError(t, err)

	digest, blobLength, err := ExtractTDPayloadMeasurement(data)
	require.NoError(t, err)
	assert.Equal(t, "85619a9146b5c1409bf034bdabd6d93df26a5a23b41b43f92a7a4025760a1c4f110194ae75a2b9625b0de97f2b00fc8f", digest)
	assert.Equal(t, uint64(32<<20), blobLength)
}

// TestExtractTDPayloadMeasurementRejectsWrongRegister verifies the payload binary must be measured into RTMR1.
func TestExtractTDPayloadMeasurementRejectsWrongRegister(t *testing.T) {
	data := testTDPayloadEventLog(t, strings.Repeat("a", 96), 32<<20, 1)

	_, _, err := ExtractTDPayloadMeasurement(data)
	assert.ErrorContains(t, err, "must extend RTMR1")
}

// TestExtractTDPayloadMeasurementRejectsMalformedEvent verifies the fixed firmware-blob event layout is enforced.
func TestExtractTDPayloadMeasurementRejectsMalformedEvent(t *testing.T) {
	data := testTDPayloadEventLog(t, strings.Repeat("a", 96), 32<<20, 2)
	const eventSizeOffset = 65 + 12 + 2 + sha512.Size384
	binary.LittleEndian.PutUint32(data[eventSizeOffset:eventSizeOffset+4], 27)
	data = data[:len(data)-1]

	_, _, err := ExtractTDPayloadMeasurement(data)
	assert.ErrorContains(t, err, "invalid td_payload event size")
}

// TestExtractTDPayloadMeasurementRejectsConflicts verifies duplicate payload events must agree on digest and length.
func TestExtractTDPayloadMeasurementRejectsConflicts(t *testing.T) {
	data := testTDPayloadEventLog(t, strings.Repeat("a", 96), 32<<20, 2)
	second := testTDPayloadEventLog(t, strings.Repeat("b", 96), 32<<20, 2)
	data = append(data, second[65:]...)

	_, _, err := ExtractTDPayloadMeasurement(data)
	assert.ErrorContains(t, err, "conflicting td_payload events")
}

func TestNewTDEventLogRejectsTruncatedInput(t *testing.T) {
	// Truncated attacker-controlled eventlogs must return an error instead of panicking.
	data := testAAELEventLog("alibabacloud.com kangaroo/pull-image {\"reference\":\"repo/cmaas-runtime:tag\",\"digest\":\"sha256:"+strings.Repeat("a", 64)+"\"}", 4)

	_, err := NewTDEventLog(data[:len(data)-1])
	assert.ErrorContains(t, err, "truncated event data")
}

func TestReplayRejectsInvalidRegisterIndex(t *testing.T) {
	// An event cannot address an RTMR outside the four TDX runtime registers.
	data := testAAELEventLog("alibabacloud.com kangaroo/pull-image {\"reference\":\"repo/cmaas-runtime:tag\",\"digest\":\"sha256:"+strings.Repeat("a", 64)+"\"}", 5)
	eventLog, err := NewTDEventLog(data)
	require.NoError(t, err)

	_, err = eventLog.Replay()
	assert.ErrorContains(t, err, "invalid TD register index")
}

func TestNewTDEventLogRejectsEntryWithoutDigest(t *testing.T) {
	// An entry with no recorded digest cannot participate in RTMR replay.
	data := testAAELEventLog("alibabacloud.com kangaroo/pull-image {}", 4)
	binary.LittleEndian.PutUint32(data[65+8:65+12], 0)

	_, err := NewTDEventLog(data)
	assert.ErrorContains(t, err, "event log entry has no digests")
}

func testAAELEventLog(eventData string, register uint32) []byte {
	header := make([]byte, 65)
	binary.LittleEndian.PutUint32(header[4:8], EV_NO_ACTION)
	binary.LittleEndian.PutUint32(header[8:12], 1)
	binary.LittleEndian.PutUint32(header[56:60], 1)
	binary.LittleEndian.PutUint16(header[60:62], 0x000c)
	binary.LittleEndian.PutUint16(header[62:64], TDX_RTMR_LENGTH_BY_BYTES)

	taggedEvent := make([]byte, AAEL_TAGGED_EVENT_HEADER_SIZE+len(eventData))
	binary.LittleEndian.PutUint32(taggedEvent[:4], AAEL_TAG_ID)
	binary.LittleEndian.PutUint32(taggedEvent[4:8], uint32(len(eventData)))
	copy(taggedEvent[8:], eventData)
	digest := sha512.Sum384(taggedEvent)

	entry := make([]byte, 12+2+len(digest)+4+len(taggedEvent))
	binary.LittleEndian.PutUint32(entry[:4], register)
	binary.LittleEndian.PutUint32(entry[4:8], EV_EVENT_TAG)
	binary.LittleEndian.PutUint32(entry[8:12], 1)
	binary.LittleEndian.PutUint16(entry[12:14], 0x000c)
	copy(entry[14:14+len(digest)], digest[:])
	binary.LittleEndian.PutUint32(entry[14+len(digest):18+len(digest)], uint32(len(taggedEvent)))
	copy(entry[18+len(digest):], taggedEvent)
	return append(header, entry...)
}

func testTDPayloadEventLog(t *testing.T, digestHex string, blobLength uint64, register uint32) []byte {
	t.Helper()
	header := make([]byte, 65)
	binary.LittleEndian.PutUint32(header[4:8], EV_NO_ACTION)
	binary.LittleEndian.PutUint32(header[8:12], 1)
	binary.LittleEndian.PutUint32(header[56:60], 1)
	binary.LittleEndian.PutUint16(header[60:62], 0x000c)
	binary.LittleEndian.PutUint16(header[62:64], TDX_RTMR_LENGTH_BY_BYTES)

	digest, err := hex.DecodeString(digestHex)
	require.NoError(t, err)
	event := make([]byte, 1+len(tdPayloadDescriptor)+16)
	event[0] = byte(len(tdPayloadDescriptor))
	copy(event[1:], tdPayloadDescriptor)
	binary.LittleEndian.PutUint64(event[1+len(tdPayloadDescriptor):], 0x861000)
	binary.LittleEndian.PutUint64(event[1+len(tdPayloadDescriptor)+8:], blobLength)

	entry := make([]byte, 12+2+len(digest)+4+len(event))
	binary.LittleEndian.PutUint32(entry[:4], register)
	binary.LittleEndian.PutUint32(entry[4:8], EV_EFI_PLATFORM_FIRMWARE_BLOB2)
	binary.LittleEndian.PutUint32(entry[8:12], 1)
	binary.LittleEndian.PutUint16(entry[12:14], 0x000c)
	copy(entry[14:14+len(digest)], digest)
	binary.LittleEndian.PutUint32(entry[14+len(digest):18+len(digest)], uint32(len(event)))
	copy(entry[18+len(digest):], event)
	return append(header, entry...)
}
