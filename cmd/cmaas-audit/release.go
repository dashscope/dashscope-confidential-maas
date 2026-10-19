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
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
)

type componentPaths map[string]string

// Registration order defines both verification and display order.
var releaseArtifactVerifiers = []struct {
	Name   string
	Verify func(string, string, transparency.Measurement) (artifactVerification, error)
}{
	{transparency.MeasurementTypeTDShim, verifyTDShimArtifact},
	{transparency.MeasurementTypeTDKernel, verifyTDKernelArtifact},
	{transparency.MeasurementTypeCMAASRuntime, verifyCMAASRuntimeOCIArtifact},
}

type artifactVerification struct {
	Name     string
	Path     string
	Verifier string
	Details  []verificationDetail
}

type verificationDetail struct {
	Label string
	Value string
}

func runRelease(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("expected release command")
	}

	switch args[0] {
	case "dump":
		return runReleaseDump(args[1:], out)
	case "verify-artifacts":
		return runReleaseVerifyArtifacts(args[1:], out)
	default:
		return fmt.Errorf("unknown release command: %s", args[0])
	}
}

func runReleaseDump(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("release dump", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	reportPath := fs.String("report", "", "report JSONL path")
	requestID := fs.String("request-id", "", "request ID")
	manifestPath := fs.String("manifest", "", "release manifest path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional argument: %s", fs.Arg(0))
	}

	manifest, input, err := resolveManifest(*reportPath, *requestID, *manifestPath)
	if err != nil {
		return err
	}
	dumpManifest(out, input, manifest)
	return nil
}

func runReleaseVerifyArtifacts(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("release verify-artifacts", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	reportPath := fs.String("report", "", "report JSONL path")
	requestID := fs.String("request-id", "", "request ID")
	manifestPath := fs.String("manifest", "", "release manifest path")
	var artifactFlags stringSliceFlag
	fs.Var(&artifactFlags, "artifact", "measurement_key=artifact_path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional argument: %s", fs.Arg(0))
	}

	manifest, input, err := resolveManifest(*reportPath, *requestID, *manifestPath)
	if err != nil {
		return err
	}
	artifacts, err := parseComponentPathFlags(artifactFlags, "--artifact")
	if err != nil {
		fmt.Fprintln(out, "Release artifacts verify: FAIL")
		return err
	}

	verified, unchecked, err := verifyArtifacts(manifest, artifacts)
	if err != nil {
		fmt.Fprintln(out, "Release artifacts verify: FAIL")
		return err
	}

	printAuditInput(out, input)
	fmt.Fprintln(out, "Checks:")
	for i, result := range verified {
		if i > 0 {
			fmt.Fprintln(out)
		}
		printArtifactVerificationDetails(out, result)
	}
	if len(unchecked) > 0 {
		fmt.Fprintf(out, "Unchecked measurements: %s\n", strings.Join(unchecked, ", "))
	}
	fmt.Fprintln(out, "Release artifacts verify: PASS")
	return nil
}

func resolveManifest(reportPath, requestID, manifestPath string) (*transparency.ReleaseManifest, auditInput, error) {
	inputs := 0
	for _, value := range []string{reportPath, manifestPath} {
		if value != "" {
			inputs++
		}
	}
	if inputs != 1 {
		return nil, auditInput{}, fmt.Errorf("expected exactly one manifest source: --report with --request-id or --manifest")
	}

	switch {
	case manifestPath != "":
		manifest, err := loadManifestFromFile(manifestPath)
		return manifest, auditInput{Label: "Manifest", Value: displayPath(manifestPath)}, err
	default:
		rec, err := loadReportRecord(reportPath, requestID)
		if err != nil {
			return nil, auditInput{}, err
		}
		manifest, err := manifestFromRecord(reportPath, rec)
		if err != nil {
			return nil, auditInput{}, err
		}
		return manifest, auditInput{Label: "Request ID", Value: rec.RequestID}, nil
	}
}

func dumpManifest(out io.Writer, input auditInput, manifest *transparency.ReleaseManifest) {
	printAuditInput(out, input)
	fmt.Fprintf(out, "Release manifest: schemaVersion=%s\n", manifest.SchemaVersion)

	for _, measurement := range sortedMeasurements(manifest) {
		fmt.Fprintf(out, "[*] %s\n", measurement.Type)
		fmt.Fprintf(out, "  value: %s\n", string(measurement.Value))
	}
}

func verifyArtifacts(manifest *transparency.ReleaseManifest, artifacts componentPaths) ([]artifactVerification, []string, error) {
	if len(artifacts) == 0 {
		return nil, nil, fmt.Errorf("expected --artifact measurement_type=artifact_path (at least one)")
	}

	supported := supportedArtifactNames()
	for name := range artifacts {
		if !slices.Contains(supported, name) {
			return nil, nil, fmt.Errorf("artifact %q is not supported; supported artifacts: %s", name, strings.Join(supported, ", "))
		}
	}
	var verified []artifactVerification
	for _, verifier := range releaseArtifactVerifiers {
		name := verifier.Name
		path, supplied := artifacts[name]
		if !supplied {
			continue
		}
		m, ok := manifest.FindMeasurement(name)
		if !ok {
			return nil, nil, fmt.Errorf("component %q is not declared in manifest", name)
		}
		result, err := verifier.Verify(name, path, m)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", name, err)
		}
		verified = append(verified, result)
	}

	verifiedNames := make([]string, 0, len(verified))
	for _, item := range verified {
		verifiedNames = append(verifiedNames, item.Name)
	}
	return verified, notCheckedMeasurementNames(manifest, verifiedNames), nil
}

func supportedArtifactNames() []string {
	names := make([]string, 0, len(releaseArtifactVerifiers))
	for _, verifier := range releaseArtifactVerifiers {
		names = append(names, verifier.Name)
	}
	return names
}

func parseComponentPathFlags(values []string, flagName string) (componentPaths, error) {
	paths := componentPaths{}
	for _, value := range values {
		component, path, ok := strings.Cut(value, "=")
		if !ok || component == "" || path == "" {
			return nil, fmt.Errorf("invalid %s %q, expected component=path", flagName, value)
		}
		if _, exists := paths[component]; exists {
			return nil, fmt.Errorf("duplicate %s for %q", flagName, component)
		}
		paths[component] = path
	}
	return paths, nil
}

func measurementDigest(m transparency.Measurement, expectedAlgorithm string) (string, error) {
	value, err := m.StringValue()
	if err != nil {
		return "", err
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("empty measurement value")
	}
	if !strings.HasPrefix(strings.ToLower(value), expectedAlgorithm+":") {
		return "", fmt.Errorf("measurement value %q must use %s", value, expectedAlgorithm)
	}
	return value, nil
}

func plainHexMeasurement(measurement transparency.Measurement) (string, error) {
	value, err := measurement.StringValue()
	if err != nil {
		return "", err
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("empty measurement value")
	}
	if value != strings.ToLower(value) {
		return "", fmt.Errorf("measurement value must use lowercase hex")
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", fmt.Errorf("measurement value is not valid hex: %w", err)
	}
	return value, nil
}

func printArtifactVerificationDetails(out io.Writer, result artifactVerification) {
	fmt.Fprintf(out, "[*] %s artifact verify: PASS\n", result.Name)
	fmt.Fprintf(out, "  verifier: %s\n", result.Verifier)
	fmt.Fprintf(out, "  path: %s\n", displayPath(result.Path))
	width := 0
	for _, detail := range result.Details {
		width = max(width, len(detail.Label))
	}
	for _, detail := range result.Details {
		fmt.Fprintf(out, "  %-*s %s\n", width+1, detail.Label+":", detail.Value)
	}
}

func displayPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	return abs
}

func sortedMeasurements(manifest *transparency.ReleaseManifest) []transparency.Measurement {
	measurements := append([]transparency.Measurement(nil), manifest.Measurements...)
	order := make(map[string]int, len(releaseArtifactVerifiers))
	for i, verifier := range releaseArtifactVerifiers {
		order[verifier.Name] = i
	}
	sort.Slice(measurements, func(i, j int) bool {
		iOrder, iKnown := order[measurements[i].Type]
		jOrder, jKnown := order[measurements[j].Type]
		if iKnown != jKnown {
			return iKnown
		}
		if iOrder != jOrder {
			return iOrder < jOrder
		}
		return measurements[i].Type < measurements[j].Type
	})
	return measurements
}

func sortedMeasurementNames(manifest *transparency.ReleaseManifest) []string {
	measurements := sortedMeasurements(manifest)
	names := make([]string, len(measurements))
	for i, measurement := range measurements {
		names[i] = measurement.Type
	}
	return names
}

func notCheckedMeasurementNames(manifest *transparency.ReleaseManifest, checked []string) []string {
	checkedSet := map[string]bool{}
	for _, name := range checked {
		checkedSet[name] = true
	}
	var names []string
	for _, measurement := range sortedMeasurements(manifest) {
		if !checkedSet[measurement.Type] {
			names = append(names, measurement.Type)
		}
	}
	return names
}
