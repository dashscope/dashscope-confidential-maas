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
	"os"

	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
)

const (
	defaultTDKernelSize  = 0x2000000
	kernelProtocolOffset = 0x0206
	minKernelProtocol    = 0x0206
)

func verifyTDKernelArtifact(name, path string, measurement transparency.Measurement) (artifactVerification, error) {
	expected, err := plainHexMeasurement(measurement)
	if err != nil {
		return artifactVerification{}, err
	}
	actual, err := calculateTDKernelReference(path)
	if err != nil {
		return artifactVerification{}, err
	}
	if actual != expected {
		return artifactVerification{}, fmt.Errorf("kernel measurement mismatch: got=%s expected=%s", actual, expected)
	}
	return artifactVerification{
		Name: name, Path: path, Verifier: "td_kernel",
		Details: []verificationDetail{
			{Label: "reference measurement (kernel digest)", Value: expected},
			{Label: "recomputed measurement", Value: actual},
			{Label: "measurement check", Value: "release manifest == recomputed kernel digest"},
			{Label: "hash algorithm", Value: "SHA-384"},
			{Label: "padded kernel size", Value: fmt.Sprintf("%d bytes", defaultTDKernelSize)},
		},
	}, nil
}

func calculateTDKernelReference(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat kernel image: %w", err)
	}
	if info.Size() > defaultTDKernelSize {
		return "", fmt.Errorf("file size (%d) exceeds kernel-size (%d)", info.Size(), defaultTDKernelSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read kernel image: %w", err)
	}
	// Recheck the bytes read in case the file grew after Stat.
	if len(data) > defaultTDKernelSize {
		return "", fmt.Errorf("file size (%d) exceeds kernel-size (%d)", len(data), defaultTDKernelSize)
	}
	if len(data) < kernelProtocolOffset+2 {
		return "", fmt.Errorf("kernel image too short for protocol field at 0x%X", kernelProtocolOffset)
	}
	protocol := binary.LittleEndian.Uint16(data[kernelProtocolOffset : kernelProtocolOffset+2])
	if protocol < minKernelProtocol {
		return "", fmt.Errorf("protocol version 0x%04X < 0x%04X required", protocol, minKernelProtocol)
	}
	padded := make([]byte, defaultTDKernelSize)
	copy(padded, data)
	digest := sha512.Sum384(padded)
	return hex.EncodeToString(digest[:]), nil
}
