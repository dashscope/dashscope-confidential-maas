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
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
)

const (
	tdShimDescriptorOffset       = 0x20
	tdShimMRExtendBufferSize     = 0x80
	tdShimMRExtendGranularity    = 0x100
	tdShimPageSize               = 0x1000
	tdShimMemPageAddASCIISize    = 0x0c
	tdShimMemPageAddGPAOffset    = 0x10
	tdShimMRExtendASCIISize      = 0x09
	tdShimMRExtendGPAOffset      = 0x10
	tdShimOVMFFooterGUIDOffset   = 0x30
	tdShimGUIDSize               = 16
	tdShimMetadataSignature      = 0x46564454
	tdShimAttrExtendMemPageAdd   = 0x2
	tdShimAttrExtendMR           = 0x1
	tdShimSectionTypeTDInfo      = 7
	tdShimSectionTypeMax         = 9
	tdShimMetadataDescriptorSize = 16
	tdShimMetadataSectionSize    = 32
)

var (
	tdShimOVMFFooterGUID = tdShimGUID(0x96b582de, 0x1fb2, 0x45f7,
		[8]byte{0xba, 0xea, 0xa3, 0x66, 0xc5, 0x5a, 0x08, 0x2d})
	tdShimOVMFMetadataGUID = tdShimGUID(0xe47a6535, 0x984a, 0x4798,
		[8]byte{0x86, 0x5e, 0x46, 0x85, 0xa7, 0xbf, 0x8e, 0xc2})
	tdShimMetadataGUID = tdShimGUID(0xe9eaf9f3, 0x168e, 0x44d5,
		[8]byte{0xa8, 0xeb, 0x7f, 0x4d, 0x87, 0x38, 0xf6, 0xae})
)

func verifyTDShimArtifact(name, path string, measurement transparency.Measurement) (artifactVerification, error) {
	expected, err := plainHexMeasurement(measurement)
	if err != nil {
		return artifactVerification{}, err
	}
	actual, err := calculateTDShimMRTD(path)
	if err != nil {
		return artifactVerification{}, err
	}
	if actual != expected {
		return artifactVerification{}, fmt.Errorf("MRTD mismatch: got=%s expected=%s", actual, expected)
	}
	return artifactVerification{
		Name: name, Path: path, Verifier: "td_shim",
		Details: []verificationDetail{
			{Label: "reference measurement (MRTD)", Value: expected},
			{Label: "recomputed measurement", Value: actual},
			{Label: "measurement check", Value: "release manifest == recomputed MRTD"},
		},
	}, nil
}

type tdShimMetadataDescriptor struct {
	Signature            uint32
	Length               uint32
	Version              uint32
	NumberOfSectionEntry uint32
}

type tdShimMetadataSection struct {
	DataOffset     uint32
	RawDataSize    uint32
	MemoryAddress  uint64
	MemoryDataSize uint64
	Type           uint32
	Attributes     uint32
}

func tdShimGUID(f0 uint32, f1, f2 uint16, f3 [8]byte) [tdShimGUIDSize]byte {
	var result [tdShimGUIDSize]byte
	binary.LittleEndian.PutUint32(result[0:4], f0)
	binary.LittleEndian.PutUint16(result[4:6], f1)
	binary.LittleEndian.PutUint16(result[6:8], f2)
	copy(result[8:], f3[:])
	return result
}

func calculateTDShimMRTD(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open td-shim image: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat td-shim image: %w", err)
	}
	digest, err := buildTDShimMRTD(f, int(info.Size()))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest), nil
}

func buildTDShimMRTD(r io.ReadSeeker, imageSize int) ([]byte, error) {
	metadataOffset, err := findTDShimMetadataOffset(r, imageSize)
	if err != nil {
		return nil, fmt.Errorf("find metadata offset: %w", err)
	}
	if metadataOffset < 0 || metadataOffset+tdShimGUIDSize+tdShimMetadataDescriptorSize > imageSize {
		return nil, fmt.Errorf("invalid TDX metadata offset %d", metadataOffset)
	}
	if _, err := r.Seek(int64(metadataOffset), io.SeekStart); err != nil {
		return nil, err
	}
	guid := make([]byte, tdShimGUIDSize)
	if _, err := io.ReadFull(r, guid); err != nil {
		return nil, fmt.Errorf("read metadata GUID: %w", err)
	}
	if !tdShimGUIDEqual(guid, tdShimMetadataGUID[:]) {
		return nil, fmt.Errorf("invalid TDX Metadata GUID")
	}

	var descriptor tdShimMetadataDescriptor
	if err := binary.Read(r, binary.LittleEndian, &descriptor); err != nil {
		return nil, fmt.Errorf("read metadata descriptor: %w", err)
	}
	if descriptor.Signature != tdShimMetadataSignature || descriptor.Version != 1 ||
		descriptor.NumberOfSectionEntry == 0 || descriptor.Length < tdShimMetadataDescriptorSize ||
		(descriptor.Length-tdShimMetadataDescriptorSize)%tdShimMetadataSectionSize != 0 ||
		(descriptor.Length-tdShimMetadataDescriptorSize)/tdShimMetadataSectionSize != descriptor.NumberOfSectionEntry {
		return nil, fmt.Errorf("invalid TDX Metadata Descriptor")
	}
	if uint64(metadataOffset)+tdShimGUIDSize+uint64(descriptor.Length) > uint64(imageSize) {
		return nil, fmt.Errorf("TDX metadata extends beyond image")
	}
	if _, err := r.Seek(int64(metadataOffset+tdShimGUIDSize), io.SeekStart); err != nil {
		return nil, err
	}
	metadata := make([]byte, descriptor.Length)
	if _, err := io.ReadFull(r, metadata); err != nil {
		return nil, fmt.Errorf("read metadata: %w", err)
	}

	hasher := sha512.New384()
	pageAdd := make([]byte, tdShimMRExtendBufferSize)
	extend := [3][]byte{
		make([]byte, tdShimMRExtendBufferSize),
		make([]byte, tdShimMRExtendBufferSize),
		make([]byte, tdShimMRExtendBufferSize),
	}
	offset := tdShimMetadataDescriptorSize
	for i := uint32(0); i < descriptor.NumberOfSectionEntry; i++ {
		section, err := parseTDShimSection(metadata, offset)
		if err != nil {
			return nil, fmt.Errorf("parse section %d: %w", i, err)
		}
		offset += tdShimMetadataSectionSize
		if err := validateTDShimSection(section); err != nil {
			return nil, fmt.Errorf("validate section %d: %w", i, err)
		}
		for page := uint64(0); page < section.MemoryDataSize/tdShimPageSize; page++ {
			gpa := section.MemoryAddress + page*tdShimPageSize
			if section.Attributes&tdShimAttrExtendMemPageAdd == 0 {
				fillTDShimMemPageAdd(pageAdd, gpa)
				hasher.Write(pageAdd)
			}
			if section.Attributes&tdShimAttrExtendMR != 0 {
				for chunk := uint64(0); chunk < tdShimPageSize/tdShimMRExtendGranularity; chunk++ {
					chunkGPA := gpa + chunk*tdShimMRExtendGranularity
					dataOffset := int64(section.DataOffset) + int64(page)*tdShimPageSize + int64(chunk)*tdShimMRExtendGranularity
					if err := fillTDShimMRExtend(extend[:], chunkGPA, r, dataOffset); err != nil {
						return nil, fmt.Errorf("fill MR.EXTEND at page %d chunk %d: %w", page, chunk, err)
					}
					hasher.Write(extend[0])
					hasher.Write(extend[1])
					hasher.Write(extend[2])
				}
			}
		}
	}
	return hasher.Sum(nil), nil
}

func findTDShimMetadataOffset(r io.ReadSeeker, imageSize int) (int, error) {
	if imageSize < tdShimOVMFFooterGUIDOffset {
		return 0, fmt.Errorf("td-shim image is too small")
	}
	if _, err := r.Seek(int64(imageSize-tdShimOVMFFooterGUIDOffset), io.SeekStart); err != nil {
		return 0, err
	}
	guid := make([]byte, tdShimGUIDSize)
	if _, err := io.ReadFull(r, guid); err != nil {
		return 0, err
	}
	if tdShimGUIDEqual(guid, tdShimOVMFFooterGUID[:]) {
		return findTDShimOVMFMetadataOffset(r, imageSize)
	}
	if _, err := r.Seek(int64(imageSize-tdShimDescriptorOffset), io.SeekStart); err != nil {
		return 0, err
	}
	var offset uint32
	if err := binary.Read(r, binary.LittleEndian, &offset); err != nil {
		return 0, fmt.Errorf("read TDVF descriptor offset: %w", err)
	}
	return int(offset) - tdShimGUIDSize, nil
}

func findTDShimOVMFMetadataOffset(r io.ReadSeeker, imageSize int) (int, error) {
	tableLengthPosition := int64(imageSize - tdShimOVMFFooterGUIDOffset - 2)
	if _, err := r.Seek(tableLengthPosition, io.SeekStart); err != nil {
		return 0, err
	}
	var tableLength uint16
	if err := binary.Read(r, binary.LittleEndian, &tableLength); err != nil {
		return 0, err
	}
	if tableLength < tdShimGUIDSize+2 {
		return 0, fmt.Errorf("invalid OVMF table length")
	}
	tableLength -= tdShimGUIDSize + 2
	tableOffset := int64(imageSize - tdShimOVMFFooterGUIDOffset - 2)
	guid := make([]byte, tdShimGUIDSize)
	for count := uint16(0); count < tableLength; {
		if _, err := r.Seek(tableOffset-tdShimGUIDSize, io.SeekStart); err != nil {
			return 0, err
		}
		if _, err := io.ReadFull(r, guid); err != nil {
			return 0, err
		}
		if _, err := r.Seek(tableOffset-tdShimGUIDSize-2, io.SeekStart); err != nil {
			return 0, err
		}
		var entryLength uint16
		if err := binary.Read(r, binary.LittleEndian, &entryLength); err != nil {
			return 0, err
		}
		if entryLength < tdShimGUIDSize+2 || int(count)+int(entryLength) > int(tableLength) {
			return 0, fmt.Errorf("invalid OVMF table entry length")
		}
		if tdShimGUIDEqual(guid, tdShimOVMFMetadataGUID[:]) {
			if entryLength < tdShimGUIDSize+2+4 {
				return 0, fmt.Errorf("OVMF metadata entry is too short for offset")
			}
			if _, err := r.Seek(tableOffset-tdShimGUIDSize-2-4, io.SeekStart); err != nil {
				return 0, err
			}
			var metadataOffset uint32
			if err := binary.Read(r, binary.LittleEndian, &metadataOffset); err != nil {
				return 0, err
			}
			return imageSize - int(metadataOffset) - tdShimGUIDSize, nil
		}
		tableOffset -= int64(entryLength)
		count += entryLength
	}
	return 0, fmt.Errorf("TDX metadata GUID not found in OVMF table")
}

func parseTDShimSection(data []byte, offset int) (*tdShimMetadataSection, error) {
	if offset < 0 || offset+tdShimMetadataSectionSize > len(data) {
		return nil, fmt.Errorf("buffer too short for section at offset %d", offset)
	}
	return &tdShimMetadataSection{
		DataOffset:     binary.LittleEndian.Uint32(data[offset : offset+4]),
		RawDataSize:    binary.LittleEndian.Uint32(data[offset+4 : offset+8]),
		MemoryAddress:  binary.LittleEndian.Uint64(data[offset+8 : offset+16]),
		MemoryDataSize: binary.LittleEndian.Uint64(data[offset+16 : offset+24]),
		Type:           binary.LittleEndian.Uint32(data[offset+24 : offset+28]),
		Attributes:     binary.LittleEndian.Uint32(data[offset+28 : offset+32]),
	}, nil
}

func validateTDShimSection(section *tdShimMetadataSection) error {
	if section.MemoryAddress%tdShimPageSize != 0 {
		return fmt.Errorf("memory address must be 4K aligned")
	}
	if section.Type != tdShimSectionTypeTDInfo &&
		(section.MemoryAddress != 0 || section.MemoryDataSize != 0) &&
		section.MemoryDataSize < uint64(section.RawDataSize) {
		return fmt.Errorf("memory data size must >= raw data size")
	}
	if section.MemoryDataSize%tdShimPageSize != 0 {
		return fmt.Errorf("memory data size must be 4K aligned")
	}
	if section.Type >= tdShimSectionTypeMax {
		return fmt.Errorf("invalid section type: %d", section.Type)
	}
	return nil
}

func fillTDShimMemPageAdd(buffer []byte, gpa uint64) {
	clear(buffer)
	copy(buffer[:tdShimMemPageAddASCIISize], []byte("MEM.PAGE.ADD"))
	binary.LittleEndian.PutUint64(buffer[tdShimMemPageAddGPAOffset:tdShimMemPageAddGPAOffset+8], gpa)
}

func fillTDShimMRExtend(buffers [][]byte, gpa uint64, r io.ReadSeeker, dataOffset int64) error {
	clear(buffers[0])
	clear(buffers[1])
	clear(buffers[2])
	copy(buffers[0][:tdShimMRExtendASCIISize], []byte("MR.EXTEND"))
	binary.LittleEndian.PutUint64(buffers[0][tdShimMRExtendGPAOffset:tdShimMRExtendGPAOffset+8], gpa)
	if _, err := r.Seek(dataOffset, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.ReadFull(r, buffers[1]); err != nil {
		return fmt.Errorf("read data for buffer[1]: %w", err)
	}
	if _, err := io.ReadFull(r, buffers[2]); err != nil {
		return fmt.Errorf("read data for buffer[2]: %w", err)
	}
	return nil
}

func tdShimGUIDEqual(a, b []byte) bool {
	if len(a) < tdShimGUIDSize || len(b) < tdShimGUIDSize {
		return false
	}
	for i := 0; i < tdShimGUIDSize; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
