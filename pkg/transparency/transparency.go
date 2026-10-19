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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/pkg/tdx"
)

const (
	ReleaseManifestSchemaVersion = "1.0.0"
	DSSEPayloadType              = "application/vnd.alibabacloud.confidential-computing.release+json"
	tdKernelPayloadSize          = 32 << 20

	MeasurementTypeTDShim       = "tdx.td-shim"
	MeasurementTypeTDKernel     = "tdx.kernel"
	MeasurementTypeCMAASRuntime = "container.image.cmaas-runtime"

	VerificationMaterialTypePublicKey = "public_key"
)

type LogType string

type ReleaseManifest struct {
	SchemaVersion string        `json:"schemaVersion"`
	Measurements  []Measurement `json:"measurements"`
}

type Measurement struct {
	Type  string          `json:"type"`
	Value json.RawMessage `json:"value"`
}

func NewStringMeasurement(measurementType, value string) Measurement {
	raw, _ := json.Marshal(value)
	return Measurement{Type: measurementType, Value: raw}
}

func (m Measurement) StringValue() (string, error) {
	var value string
	if err := json.Unmarshal(m.Value, &value); err != nil {
		return "", fmt.Errorf("measurement %s value must be a string: %w", m.Type, err)
	}
	return value, nil
}

func (m *ReleaseManifest) FindMeasurement(measurementType string) (Measurement, bool) {
	if m == nil {
		return Measurement{}, false
	}
	for _, measurement := range m.Measurements {
		if measurement.Type == measurementType {
			return measurement, true
		}
	}
	return Measurement{}, false
}

// ValidateReleaseManifest validates the current release manifest contract.
func ValidateReleaseManifest(manifest *ReleaseManifest) error {
	if manifest == nil {
		return fmt.Errorf("release manifest is required")
	}
	if manifest.SchemaVersion != ReleaseManifestSchemaVersion {
		return fmt.Errorf("unsupported release manifest schemaVersion %q", manifest.SchemaVersion)
	}
	if len(manifest.Measurements) == 0 {
		return fmt.Errorf("release manifest must contain at least one measurement")
	}
	seen := make(map[string]struct{}, len(manifest.Measurements))
	for i, measurement := range manifest.Measurements {
		if measurement.Type == "" {
			return fmt.Errorf("measurement[%d] type is required", i)
		}
		if len(measurement.Value) == 0 || string(measurement.Value) == "null" {
			return fmt.Errorf("measurement[%d] %s value is required", i, measurement.Type)
		}
		if _, exists := seen[measurement.Type]; exists {
			return fmt.Errorf("duplicate measurement type %q", measurement.Type)
		}
		switch measurement.Type {
		case MeasurementTypeTDShim, MeasurementTypeTDKernel:
			if err := validateCanonicalHexMeasurement(measurement, "", 96); err != nil {
				return err
			}
		case MeasurementTypeCMAASRuntime:
			if err := validateCanonicalHexMeasurement(measurement, "sha256:", 64); err != nil {
				return err
			}
		}
		seen[measurement.Type] = struct{}{}
	}
	return nil
}

func validateCanonicalHexMeasurement(measurement Measurement, prefix string, hexLength int) error {
	value, err := measurement.StringValue()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+hexLength {
		return fmt.Errorf("measurement %s value must be %s%d lowercase hex characters", measurement.Type, prefix, hexLength)
	}
	hexValue := strings.TrimPrefix(value, prefix)
	if hexValue != strings.ToLower(hexValue) {
		return fmt.Errorf("measurement %s value must use lowercase hex", measurement.Type)
	}
	if _, err := hex.DecodeString(hexValue); err != nil {
		return fmt.Errorf("measurement %s value is not valid hex: %w", measurement.Type, err)
	}
	return nil
}

// NormalizeReleaseManifest validates a locally constructed manifest and sorts
// measurements by type so independent producers calculate the same payload.
func NormalizeReleaseManifest(manifest *ReleaseManifest) error {
	if err := ValidateReleaseManifest(manifest); err != nil {
		return err
	}
	sort.Slice(manifest.Measurements, func(i, j int) bool {
		return manifest.Measurements[i].Type < manifest.Measurements[j].Type
	})
	return nil
}

type VerificationMaterial struct {
	Type    string `json:"type"`
	Content string `json:"content"`
}

type LogVerifier struct {
	PublicKeyPEM string `json:"public_key_pem"`
}

type LogEntry struct {
	Type          string                `json:"type"`
	URL           string                `json:"url"`
	Entry         json.RawMessage       `json:"log_entry"`
	EntryVerifier *VerificationMaterial `json:"entry_verifier,omitempty"`
	LogVerifier   *LogVerifier          `json:"log_verifier,omitempty"`
}

// TranslogService implements one configured transparency log instance.
type TranslogService interface {
	Type() LogType
	URL() string
	VerifyLogEntry(manifest *ReleaseManifest, entry *LogEntry) error
}

// NewTranslogService creates one supported transparency log service.
func NewTranslogService(logType LogType, config any) (TranslogService, error) {
	switch logType {
	case LogTypeRekorV1:
		rekorConfig, ok := config.(*RekorV1ServiceConfig)
		if !ok {
			return nil, fmt.Errorf("transparency: rekor-v1 expects *RekorV1ServiceConfig, got %T", config)
		}
		return NewRekorV1Service(rekorConfig)
	default:
		return nil, fmt.Errorf("transparency: unsupported log type: %s", logType)
	}
}

// ExtractContainerImageDigest finds one container image by its repository name
// in the current AAEL format.
func ExtractContainerImageDigest(eventLog []byte, repositoryName string) (string, error) {
	if repositoryName == "" {
		return "", fmt.Errorf("container image repository name is required")
	}
	events, err := tdx.ExtractAAELContainerEvents(eventLog)
	if err != nil {
		return "", fmt.Errorf("extract AAEL container events: %w", err)
	}
	var digest string
	for _, event := range events {
		image := event.Reference
		if slash := strings.LastIndexByte(image, '/'); slash >= 0 {
			image = image[slash+1:]
		}
		if separator := strings.IndexAny(image, ":@"); separator >= 0 {
			image = image[:separator]
		}
		if image != repositoryName {
			continue
		}
		if !strings.HasPrefix(event.Digest, "sha256:") || len(event.Digest) != len("sha256:")+64 {
			return "", fmt.Errorf("container image %q digest must be sha256: followed by 64 lowercase hex characters", repositoryName)
		}
		hexValue := strings.TrimPrefix(event.Digest, "sha256:")
		if hexValue != strings.ToLower(hexValue) {
			return "", fmt.Errorf("container image %q digest must use lowercase hex", repositoryName)
		}
		if _, err := hex.DecodeString(hexValue); err != nil {
			return "", fmt.Errorf("container image %q digest is not valid hex: %w", repositoryName, err)
		}
		if digest != "" && digest != event.Digest {
			return "", fmt.Errorf("conflicting %q image measurements in AAEL events", repositoryName)
		}
		digest = event.Digest
	}
	if digest == "" {
		return "", fmt.Errorf("container image %q measurement not found in AAEL events", repositoryName)
	}
	return digest, nil
}

// ExtractKernelMeasurement returns the SHA-384 measurement of the 32 MiB TD
// payload binary recorded in the TDX event log.
func ExtractKernelMeasurement(eventLog []byte) (string, error) {
	digest, blobLength, err := tdx.ExtractTDPayloadMeasurement(eventLog)
	if err != nil {
		return "", fmt.Errorf("extract kernel measurement: %w", err)
	}
	if blobLength != tdKernelPayloadSize {
		return "", fmt.Errorf("extract kernel measurement: td_payload length must be %d bytes, got %d", tdKernelPayloadSize, blobLength)
	}
	return digest, nil
}

// VerifyTEEMeasurements cross-validates known Release Manifest measurements
// against TDX evidence. Unknown measurement types are skipped.
func VerifyTEEMeasurements(manifest *ReleaseManifest, evidence json.RawMessage, teeType string) error {
	if err := ValidateReleaseManifest(manifest); err != nil {
		return err
	}
	if len(evidence) == 0 {
		return fmt.Errorf("evidence is required for TEE measurement cross-validation")
	}
	if teeType != "TDX" {
		return fmt.Errorf("unsupported TEE type for measurement cross-validation: %s", teeType)
	}

	var tdxEvidence struct {
		Quote      string `json:"quote"`
		CCEventLog string `json:"cc_eventlog"`
	}
	if err := json.Unmarshal(evidence, &tdxEvidence); err != nil {
		return fmt.Errorf("parse TDX evidence: %w", err)
	}

	var quoteBytes []byte
	var eventLogBytes []byte
	verified := 0
	for _, measurement := range manifest.Measurements {
		switch measurement.Type {
		case MeasurementTypeTDShim:
			if quoteBytes == nil {
				if tdxEvidence.Quote == "" {
					return fmt.Errorf("quote is required in TDX evidence")
				}
				decoded, err := base64.StdEncoding.DecodeString(tdxEvidence.Quote)
				if err != nil {
					return fmt.Errorf("decode quote: %w", err)
				}
				quoteBytes = decoded
			}
			expected, err := measurement.StringValue()
			if err != nil {
				return err
			}
			actual, err := tdx.ExtractMRTD(quoteBytes)
			if err != nil {
				return fmt.Errorf("extract MRTD: %w", err)
			}
			if expected != actual {
				return fmt.Errorf("%s mismatch: manifest=%s quote=%s", measurement.Type, expected, actual)
			}
			verified++

		case MeasurementTypeTDKernel, MeasurementTypeCMAASRuntime:
			if eventLogBytes == nil {
				if tdxEvidence.CCEventLog == "" {
					return fmt.Errorf("cc_eventlog is required in TDX evidence")
				}
				decoded, err := base64.StdEncoding.DecodeString(tdxEvidence.CCEventLog)
				if err != nil {
					return fmt.Errorf("decode eventlog: %w", err)
				}
				eventLogBytes = decoded
			}
			expected, err := measurement.StringValue()
			if err != nil {
				return err
			}
			var actual string
			switch measurement.Type {
			case MeasurementTypeTDKernel:
				actual, err = ExtractKernelMeasurement(eventLogBytes)
			case MeasurementTypeCMAASRuntime:
				actual, err = ExtractContainerImageDigest(eventLogBytes, "cmaas-runtime")
			}
			if err != nil {
				return err
			}
			if expected != actual {
				return fmt.Errorf("%s mismatch: manifest=%s eventlog=%s", measurement.Type, expected, actual)
			}
			verified++
		}
	}
	if verified == 0 {
		return fmt.Errorf("no supported TEE measurements verified")
	}
	return nil
}
