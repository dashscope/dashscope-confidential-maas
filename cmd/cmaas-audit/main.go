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
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	return runWithIO(args, os.Stdout)
}

func runWithIO(args []string, out io.Writer) error {
	if len(args) == 0 {
		printUsage(out)
		return fmt.Errorf("missing command")
	}

	switch args[0] {
	case "attestation":
		return runAttestation(args[1:], out)
	case "transparency-log":
		return runTransparencyLog(args[1:], out)
	case "release":
		return runRelease(args[1:], out)
	case "help", "-h", "--help":
		printUsage(out)
		return nil
	default:
		printUsage(out)
		return fmt.Errorf("unknown command: %s", args[0])
	}
}

func printUsage(out io.Writer) {
	fmt.Fprintln(out, "Usage:")
	fmt.Fprintln(out, "  cmaas-audit attestation verify --report file --request-id ID [--pccs-url URL]")
	fmt.Fprintln(out, "  cmaas-audit transparency-log list --report file --request-id ID")
	fmt.Fprintln(out, "  cmaas-audit transparency-log verify --report file --request-id ID [--rekor-url URL ...] [--checkpoint-state-dir DIR] [--log-entry-public-key PEM]")
	fmt.Fprintln(out, "  cmaas-audit release dump (--report file --request-id ID | --manifest manifest.json)")
	fmt.Fprintln(out, "  cmaas-audit release verify-artifacts (--report file --request-id ID | --manifest manifest.json) --artifact measurement_key=artifact_path [--artifact measurement_key=artifact_path ...]")
}

type stringSliceFlag []string

func (f *stringSliceFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *stringSliceFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

type auditInput struct {
	Label string
	Value string
}

func printAuditInput(out io.Writer, input auditInput) {
	if input.Label == "" || input.Value == "" {
		return
	}
	fmt.Fprintf(out, "%s: %s\n", input.Label, input.Value)
}

func loadReportRecord(path, requestID string) (*sdk.TransparencyAuditRecord, error) {
	if requestID == "" {
		return nil, fmt.Errorf("--request-id is required")
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open report: %w", err)
	}
	defer f.Close()

	var found *sdk.TransparencyAuditRecord
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		var rec sdk.TransparencyAuditRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			return nil, fmt.Errorf("parse report line %d: %w", lineNo, err)
		}
		if rec.RequestID != requestID {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("multiple records found for request_id %q", requestID)
		}
		found = &rec
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}
	if found == nil {
		return nil, fmt.Errorf("request_id %q not found", requestID)
	}
	return found, nil
}

func attestationBundleFromRecord(reportPath string, rec *sdk.TransparencyAuditRecord) (*attestation.AttestationBundle, error) {
	if rec.AttestationMaterialID == "" {
		return nil, fmt.Errorf("report record %q does not contain attestation_material_id", rec.RequestID)
	}
	if rec.ServerPublicKey == "" {
		return nil, fmt.Errorf("report record %q does not contain server_public_key", rec.RequestID)
	}
	if rec.EphemeralKeyShare == "" {
		return nil, fmt.Errorf("report record %q does not contain ephemeral_key_share", rec.RequestID)
	}
	if rec.Signature == "" {
		return nil, fmt.Errorf("report record %q does not contain signature", rec.RequestID)
	}

	material, err := loadAttestationMaterial(filepath.Dir(reportPath), rec.AttestationMaterialID)
	if err != nil {
		return nil, fmt.Errorf("load attestation material for record %q: %w", rec.RequestID, err)
	}
	return &attestation.AttestationBundle{
		TEEType:           material.TEEType,
		ServerPublicKey:   rec.ServerPublicKey,
		EphemeralKeyShare: rec.EphemeralKeyShare,
		Signature:         rec.Signature,
		Evidence:          material.Evidence,
		Transparency:      material.Transparency,
	}, nil
}

func transparencyFromRecord(reportPath string, rec *sdk.TransparencyAuditRecord) (*attestation.TransparencyData, error) {
	bundle, err := attestationBundleFromRecord(reportPath, rec)
	if err != nil {
		return nil, err
	}
	if bundle.Transparency == nil {
		return nil, fmt.Errorf("report record %q does not contain transparency data", rec.RequestID)
	}
	return bundle.Transparency, nil
}

func loadManifestFromFile(path string) (*transparency.ReleaseManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	var manifest transparency.ReleaseManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if err := transparency.ValidateReleaseManifest(&manifest); err != nil {
		return nil, err
	}
	return &manifest, nil
}

func manifestFromRecord(reportPath string, rec *sdk.TransparencyAuditRecord) (*transparency.ReleaseManifest, error) {
	transparencyData, err := transparencyFromRecord(reportPath, rec)
	if err != nil {
		return nil, err
	}
	if err := transparency.ValidateReleaseManifest(&transparencyData.ReleaseManifest); err != nil {
		return nil, err
	}
	return &transparencyData.ReleaseManifest, nil
}

func loadAttestationMaterial(reportDir, id string) (*sdk.AttestationMaterial, error) {
	if !isHexSHA256(id) {
		return nil, fmt.Errorf("invalid attestation_material_id %q", id)
	}
	path := filepath.Join(reportDir, sdk.AttestationMaterialsDir, id+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != id {
		return nil, fmt.Errorf("attestation material digest mismatch: got=%s expected=%s", got, id)
	}
	var material sdk.AttestationMaterial
	if err := json.Unmarshal(data, &material); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &material, nil
}

func isHexSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			continue
		}
		return false
	}
	return true
}

func readOptionalPEM(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
