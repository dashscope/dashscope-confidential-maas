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
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const tdPayloadDescriptor = "td_payload\x00"

// NewTDEventLogSpecIdHeader parses a TD event log spec ID header from raw bytes.
func NewTDEventLogSpecIdHeader(data []byte) (*TDEventLogSpecIdHeader, error) {
	if len(data) < 60 {
		return nil, fmt.Errorf("truncated spec ID header")
	}
	var specIdHeader TDEventLogSpecIdHeader
	specIdHeader.AlgorithmId2DigestSize = make(map[uint16]uint16)

	specIdHeader.TDRegisterIndex = binary.LittleEndian.Uint32(data[:4])
	specIdHeader.EventType = binary.LittleEndian.Uint32(data[4:8])
	specIdHeader.DigestCount = binary.LittleEndian.Uint32(data[8:12])
	copy(specIdHeader.ZeroDigest[:], data[12:32])
	copy(specIdHeader.NoIdea[:], data[32:56])
	specIdHeader.AlgorithmNumber = binary.LittleEndian.Uint32(data[56:60])

	index := 60
	for range specIdHeader.AlgorithmNumber {
		if len(data)-index < 4 {
			return nil, fmt.Errorf("truncated digest algorithm")
		}
		algorithmId := binary.LittleEndian.Uint16(data[index : index+2])
		digestSize := binary.LittleEndian.Uint16(data[index+2 : index+4])
		index += 4
		if digestSize == 0 {
			return nil, fmt.Errorf("digest algorithm 0x%x has zero size", algorithmId)
		}
		specIdHeader.AlgorithmId2DigestSize[algorithmId] = digestSize
	}
	if len(data) == index {
		return nil, fmt.Errorf("truncated vendor info")
	}
	specIdHeader.VendorSize = data[index]
	index++
	if len(data)-index < int(specIdHeader.VendorSize) {
		return nil, fmt.Errorf("truncated vendor info")
	}
	index += int(specIdHeader.VendorSize)
	specIdHeader.RawData = data[:index]

	return &specIdHeader, nil
}

// NewTDEventLogEntry parses a single TD event log entry from raw bytes.
func NewTDEventLogEntry(data []byte, tdEventLogSpecIdHeader *TDEventLogSpecIdHeader) (*TDEventLogEntry, error) {
	if tdEventLogSpecIdHeader == nil {
		return nil, fmt.Errorf("event log entry appears before spec ID header")
	}
	if len(data) < 12 {
		return nil, fmt.Errorf("truncated event log entry")
	}
	var tdEventLogEntry TDEventLogEntry
	var index = 12

	tdEventLogEntry.TDRegisterIndex = binary.LittleEndian.Uint32(data[:4])
	tdEventLogEntry.EventType = binary.LittleEndian.Uint32(data[4:8])
	tdEventLogEntry.DigestCount = binary.LittleEndian.Uint32(data[8:12])
	if tdEventLogEntry.DigestCount == 0 {
		return nil, fmt.Errorf("event log entry has no digests")
	}

	for range tdEventLogEntry.DigestCount {
		if len(data)-index < 2 {
			return nil, fmt.Errorf("truncated event digest algorithm")
		}
		tdEventLogEntry.AlgorithmId = binary.LittleEndian.Uint16(data[index : index+2])
		index += 2
		digestSize, ok := tdEventLogSpecIdHeader.AlgorithmId2DigestSize[tdEventLogEntry.AlgorithmId]
		if !ok {
			return nil, fmt.Errorf("unknown digest algorithm 0x%x", tdEventLogEntry.AlgorithmId)
		}
		if len(data)-index < int(digestSize) {
			return nil, fmt.Errorf("truncated event digest")
		}
		tdEventLogEntry.Digests = append(tdEventLogEntry.Digests, data[index:index+int(digestSize)])
		index += int(digestSize)
	}
	if len(data)-index < 4 {
		return nil, fmt.Errorf("truncated event size")
	}
	tdEventLogEntry.EventSize = binary.LittleEndian.Uint32(data[index : index+4])
	index += 4
	if uint64(tdEventLogEntry.EventSize) > uint64(len(data)-index) {
		return nil, fmt.Errorf("truncated event data")
	}
	tdEventLogEntry.Event = data[index : index+int(tdEventLogEntry.EventSize)]
	index += int(tdEventLogEntry.EventSize)
	tdEventLogEntry.RawData = data[:index]

	return &tdEventLogEntry, nil
}

// NewTDEventLog parses event log data into a TDEventLog structure
func NewTDEventLog(eventLog []byte) (*TDEventLog, error) {
	var tdEventLog TDEventLog
	eventLogData := eventLog

	var index = 0
	for index < len(eventLogData) {
		start := index
		if len(eventLogData)-index < 4 {
			return nil, fmt.Errorf("truncated event log at offset %d", start)
		}
		rtmr := binary.LittleEndian.Uint32(eventLogData[index : index+4])
		index += 4
		if rtmr == 0xFFFFFFFF {
			break
		}
		if len(eventLogData)-index < 4 {
			return nil, fmt.Errorf("truncated event type at offset %d", start)
		}
		eventType := binary.LittleEndian.Uint32(eventLogData[index : index+4])
		index += 4

		if eventType == EV_NO_ACTION {
			header, err := NewTDEventLogSpecIdHeader(eventLogData[start:])
			if err != nil {
				return nil, fmt.Errorf("parse spec ID header at offset %d: %w", start, err)
			}
			tdEventLog.Header = header
			index = start + len(tdEventLog.Header.RawData)
		} else {
			tdEventLogEntry, err := NewTDEventLogEntry(eventLogData[start:], tdEventLog.Header)
			if err != nil {
				return nil, fmt.Errorf("parse event at offset %d: %w", start, err)
			}
			tdEventLog.Entries = append(tdEventLog.Entries, tdEventLogEntry)
			index = start + len(tdEventLogEntry.RawData)
		}
	}

	return &tdEventLog, nil
}

// Replay replays the event log to calculate RTMR values
// Returns the calculated RTMR values [RTMR0, RTMR1, RTMR2, RTMR3]
func (t *TDEventLog) Replay() (*[TDX_RTMR_COUNT][TDX_RTMR_LENGTH_BY_BYTES]byte, error) {
	var rtmrs [TDX_RTMR_COUNT][TDX_RTMR_LENGTH_BY_BYTES]byte

	sha384 := sha512.New384()
	for _, v := range t.Entries {
		if v == nil {
			return nil, fmt.Errorf("nil event log entry")
		}
		if v.TDRegisterIndex < 1 || v.TDRegisterIndex > TDX_RTMR_COUNT {
			return nil, fmt.Errorf("invalid TD register index %d", v.TDRegisterIndex)
		}
		if len(v.Digests) == 0 || len(v.Digests[0]) != TDX_RTMR_LENGTH_BY_BYTES {
			return nil, fmt.Errorf("invalid SHA-384 digest")
		}

		// Verify Digest
		switch v.EventType {
		case EV_EFI_VARIABLE_BOOT:
			variableLog, err := NewVariableLog(v.Event)
			if err != nil {
				return nil, err
			}
			sha384 := sha512.New384()
			sha384.Write(variableLog.VariableData)
			if !bytes.Equal(sha384.Sum(nil), v.Digests[0]) {
				return nil, errors.New("mismatch digests")
			}
		case EV_EFI_VARIABLE_DRIVER_CONFIG:
			fallthrough
		case EV_SEPARATOR:
			fallthrough
		case EV_EFI_ACTION:
			fallthrough
		case EV_EFI_GPT_EVENT:
			fallthrough
		case EV_EFI_VARIABLE_AUTHORITY:
			sha384 := sha512.New384()
			sha384.Write(v.Event)
			if !bytes.Equal(sha384.Sum(nil), v.Digests[0]) {
				return nil, errors.New("mismatch digests")
			}
		// TODO: Add verification for the following events
		case EV_POST_CODE:
		case EV_PLATFORM_CONFIG_FLAGS:
		case EV_IPL: // GRUB
			if bytes.HasPrefix(v.Event, IPL_KEYWORD_KERNEL_CMDLINE) ||
				bytes.HasPrefix(v.Event, IPL_KEYWORD_MODULE_CMDLINE) ||
				bytes.HasPrefix(v.Event, IPL_KEYWORD_GRUB_CMDLINE) {

				index := bytes.IndexByte(v.Event, ' ')
				sha384 := sha512.New384()
				cmdline := v.Event[index+1:]
				if zero := bytes.IndexByte(cmdline, 0x00); zero >= 0 {
					// Firmware hashes the command string including the first NUL terminator,
					// ignoring any padding that may follow in the event buffer.
					cmdline = cmdline[:zero+1]
				}
				sha384.Write(cmdline)
				if !bytes.Equal(sha384.Sum(nil), v.Digests[0]) {
					return nil, errors.New("mismatch digests")
				}
			} else if bytes.Equal(v.Event, IPL_KEYWORD_MOK_LIST_TRUSTED_BYES) {
				if !bytes.Equal(SHA384_DIGEST_ONE, v.Digests[0]) &&
					!bytes.Equal(SHA384_DIGEST_ZERO, v.Digests[0]) {
					return nil, errors.New("mismatch digests")
				}
			} else if bytes.HasPrefix(v.Event, IPL_KEYWORD_GRUB_LINUXEFI) {
				// The measured file: Kernel or Initrd
				_ = string(v.Event[len(IPL_KEYWORD_GRUB_LINUXEFI)+1:])
			} else if bytes.HasPrefix(v.Event, IPL_KEYWORD_GRUB_KERNEL_CMDLINE) {
				// The grub kernel cmdline and grub.cfg
				_ = string(v.Event[len(IPL_KEYWORD_GRUB_KERNEL_CMDLINE)+1:])
			} else if bytes.Equal(v.Event, IPL_KEYWORD_MOK_LIST) || bytes.Equal(v.Event, IPL_KEYWORD_MOK_LISTX) {
				// TODO: how to verify?
			} else {
				return nil, errors.New("unknown data")
			}
		case EV_EVENT_TAG:
			if len(v.Event) >= 4 && binary.LittleEndian.Uint32(v.Event[:4]) == AAEL_TAG_ID {
				if len(v.Event) < AAEL_TAGGED_EVENT_HEADER_SIZE {
					return nil, fmt.Errorf("truncated AAEL tagged event")
				}
				tagSize := binary.LittleEndian.Uint32(v.Event[4:AAEL_TAGGED_EVENT_HEADER_SIZE])
				if uint64(tagSize) != uint64(len(v.Event)-AAEL_TAGGED_EVENT_HEADER_SIZE) {
					return nil, fmt.Errorf("invalid AAEL tagged event size")
				}
				digest := sha512.Sum384(v.Event)
				if !bytes.Equal(digest[:], v.Digests[0]) {
					return nil, fmt.Errorf("AAEL event digest mismatch")
				}
			}
		case EV_EFI_BOOT_SERVICES_APPLICATION, EV_EFI_BOOT_SERVICES_DRIVER, EV_EFI_RUNTIME_SERVICES_DRIVER:
		case EV_EFI_PLATFORM_FIRMWARE_BLOB2:
		case EV_EFI_HANDOFF_TABLES2:
			// TODO: Read HANDOFF DATA From address binary.LittleEndian.Uint64(v.Event[34:])
		default:
			// Unknown event types are not fatal — digest accumulation still happens below
		}

		sha384.Reset()
		_, err := sha384.Write(rtmrs[v.TDRegisterIndex-1][:])
		if err != nil {
			return nil, err
		}
		sha384.Write(v.Digests[0])
		copy(rtmrs[v.TDRegisterIndex-1][:], sha384.Sum(nil))
	}

	return &rtmrs, nil
}

// NewVariableLog parses UEFI variable log data.
func NewVariableLog(data []byte) (*VariableLog, error) {
	if len(data) < 32 {
		return nil, fmt.Errorf("truncated UEFI variable log")
	}
	var variableLog VariableLog

	copy(variableLog.VariableName[:], data[:16])
	variableLog.UnicodeNameLength = binary.LittleEndian.Uint64(data[16:24])
	variableLog.VariableDataLength = binary.LittleEndian.Uint64(data[24:32])
	if variableLog.UnicodeNameLength > uint64((len(data)-32)/2) {
		return nil, fmt.Errorf("truncated UEFI variable name")
	}
	dataOffset := 32 + 2*variableLog.UnicodeNameLength
	if variableLog.VariableDataLength > uint64(len(data))-dataOffset {
		return nil, fmt.Errorf("truncated UEFI variable data")
	}

	variableLog.UnicodeName = make([]uint16, variableLog.UnicodeNameLength)
	for i := 0; i < int(variableLog.UnicodeNameLength); i++ {
		variableLog.UnicodeName[i] = uint16(uint8(data[32+i*2])) | uint16(uint8(data[32+i*2+1]))<<8
	}
	variableLog.VariableData = data[dataOffset : dataOffset+variableLog.VariableDataLength]
	return &variableLog, nil
}

// ReplayEventLog parses and replays the eventlog to verify RTMR values
// Returns the replayed RTMR values [RTMR0, RTMR1, RTMR2, RTMR3]
func ReplayEventLog(eventLogData []byte) (*[4][48]byte, error) {
	// Parse eventlog
	tdEventLog, err := NewTDEventLog(eventLogData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse TD event log: %w", err)
	}

	// Replay to calculate RTMR values
	rtmrs, err := tdEventLog.Replay()
	if err != nil {
		return nil, fmt.Errorf("failed to replay TD event log: %w", err)
	}

	return rtmrs, nil
}

// ExtractTDPayloadMeasurement returns the SHA-384 measurement of the TD payload
// binary and its declared blob length.
func ExtractTDPayloadMeasurement(data []byte) (string, uint64, error) {
	eventLog, err := NewTDEventLog(data)
	if err != nil {
		return "", 0, fmt.Errorf("parse eventlog: %w", err)
	}

	var digest []byte
	var blobLength uint64
	for _, entry := range eventLog.Entries {
		if entry.EventType != EV_EFI_PLATFORM_FIRMWARE_BLOB2 {
			continue
		}
		candidateLength, matched, err := parseTDPayloadEvent(entry.Event)
		if err != nil {
			return "", 0, err
		}
		if !matched {
			continue
		}
		if entry.TDRegisterIndex != 2 {
			return "", 0, fmt.Errorf("td_payload must extend RTMR1, got register index %d", entry.TDRegisterIndex)
		}
		if len(entry.Digests) == 0 || len(entry.Digests[0]) != sha512.Size384 {
			return "", 0, fmt.Errorf("td_payload has invalid SHA-384 digest")
		}
		if digest != nil {
			if !bytes.Equal(digest, entry.Digests[0]) || blobLength != candidateLength {
				return "", 0, fmt.Errorf("conflicting td_payload events")
			}
			continue
		}
		digest = append([]byte(nil), entry.Digests[0]...)
		blobLength = candidateLength
	}
	if digest == nil {
		return "", 0, fmt.Errorf("td_payload event not found")
	}
	return fmt.Sprintf("%x", digest), blobLength, nil
}

func parseTDPayloadEvent(event []byte) (uint64, bool, error) {
	if len(event) < 1 {
		return 0, false, nil
	}
	descriptionSize := int(event[0])
	if len(event) < 1+descriptionSize || !bytes.Equal(event[1:1+descriptionSize], []byte(tdPayloadDescriptor)) {
		return 0, false, nil
	}
	const blobFieldsSize = 16
	if len(event) != 1+descriptionSize+blobFieldsSize {
		return 0, true, fmt.Errorf("invalid td_payload event size")
	}
	blobLengthOffset := 1 + descriptionSize + 8
	return binary.LittleEndian.Uint64(event[blobLengthOffset : blobLengthOffset+8]), true, nil
}

// ExtractAAELContainerEvents returns container image measurements from
// kangaroo/pull-image AAEL events.
func ExtractAAELContainerEvents(data []byte) ([]AAELContainerEvent, error) {
	tdEventLog, err := NewTDEventLog(data)
	if err != nil {
		return nil, fmt.Errorf("parse eventlog: %w", err)
	}

	var events []AAELContainerEvent
	for _, e := range tdEventLog.Entries {
		if e.EventType != EV_EVENT_TAG || len(e.Event) < 4 {
			continue
		}
		if binary.LittleEndian.Uint32(e.Event[:4]) != AAEL_TAG_ID {
			continue
		}
		if len(e.Event) < AAEL_TAGGED_EVENT_HEADER_SIZE {
			return nil, fmt.Errorf("truncated AAEL tagged event")
		}
		tagSize := binary.LittleEndian.Uint32(e.Event[4:AAEL_TAGGED_EVENT_HEADER_SIZE])
		if uint64(tagSize) != uint64(len(e.Event)-AAEL_TAGGED_EVENT_HEADER_SIZE) {
			return nil, fmt.Errorf("invalid AAEL tagged event size")
		}
		if len(e.Digests) == 0 || len(e.Digests[0]) != TDX_RTMR_LENGTH_BY_BYTES {
			return nil, fmt.Errorf("invalid AAEL event digest")
		}
		digest := sha512.Sum384(e.Event)
		if !bytes.Equal(digest[:], e.Digests[0]) {
			return nil, fmt.Errorf("AAEL event digest mismatch")
		}
		eventData := e.Event[AAEL_TAGGED_EVENT_HEADER_SIZE:]

		// eventData = "{domain} {operation} {content}"
		parts := strings.SplitN(string(eventData), " ", 3)
		if len(parts) < 3 {
			return nil, fmt.Errorf("malformed AAEL event data")
		}
		if parts[0] != AAEL_KANGAROO_DOMAIN ||
			parts[1] != AAEL_KANGAROO_PULL_IMAGE_OPERATION {
			continue
		}

		var ctr AAELContainerEvent
		if err := json.Unmarshal([]byte(parts[2]), &ctr); err != nil {
			return nil, fmt.Errorf("failed to parse AA container event: %w", err)
		}
		if ctr.Reference == "" || ctr.Digest == "" {
			return nil, fmt.Errorf("AA container event requires reference and digest")
		}
		events = append(events, ctr)
	}
	return events, nil
}
