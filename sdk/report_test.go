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

package sdk

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
)

func TestReportWriter_AppendsJSONL(t *testing.T) {
	dir := t.TempDir()
	w := newReportWriter(dir)
	defer w.Close()

	rec1 := &TransparencyAuditRecord{RequestID: "req-1", Timestamp: time.Now(), Model: "m"}
	rec2 := &TransparencyAuditRecord{RequestID: "req-2", Timestamp: time.Now(), Model: "m"}
	if err := w.Write(rec1); err != nil {
		t.Fatalf("write rec1: %v", err)
	}
	if err := w.Write(rec2); err != nil {
		t.Fatalf("write rec2: %v", err)
	}

	dateStr := time.Now().Format("2006-01-02")
	expected := filepath.Join(dir, fmt.Sprintf("reports-%s-%d.jsonl", dateStr, os.Getpid()))
	f, err := os.Open(expected)
	if err != nil {
		t.Fatalf("open report file: %v", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	var ids []string
	for scanner.Scan() {
		var rec TransparencyAuditRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			t.Fatalf("invalid jsonl line %q: %v", scanner.Text(), err)
		}
		ids = append(ids, rec.RequestID)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(ids) != 2 || ids[0] != "req-1" || ids[1] != "req-2" {
		t.Fatalf("unexpected ids: %v", ids)
	}
}

func TestReportWriter_DateRotation(t *testing.T) {
	dir := t.TempDir()
	w := newReportWriter(dir)
	defer w.Close()

	if err := w.Write(&TransparencyAuditRecord{RequestID: "req-today"}); err != nil {
		t.Fatalf("write today: %v", err)
	}
	oldFile := w.currentFile

	// Force rotation by setting an out-of-date sentinel.
	w.mu.Lock()
	w.currentDate = "1970-01-01"
	w.mu.Unlock()

	if err := w.Write(&TransparencyAuditRecord{RequestID: "req-rotated"}); err != nil {
		t.Fatalf("write rotated: %v", err)
	}
	if w.currentFile == oldFile {
		t.Fatalf("expected new file handle after rotation")
	}

	dateStr := time.Now().Format("2006-01-02")
	path := filepath.Join(dir, fmt.Sprintf("reports-%s-%d.jsonl", dateStr, os.Getpid()))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines after rotation re-open, got %d", len(lines))
	}
}

func TestReportWriter_ConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	w := newReportWriter(dir)
	defer w.Close()

	const n = 50
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			_ = w.Write(&TransparencyAuditRecord{RequestID: fmt.Sprintf("req-%d", i)})
		}(i)
	}
	wg.Wait()

	dateStr := time.Now().Format("2006-01-02")
	path := filepath.Join(dir, fmt.Sprintf("reports-%s-%d.jsonl", dateStr, os.Getpid()))
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() {
		var rec TransparencyAuditRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			t.Fatalf("invalid line: %v", err)
		}
		count++
	}
	if count != n {
		t.Fatalf("expected %d lines, got %d", n, count)
	}
}

// TestSaveTransparencyReportStoresReusableMaterial verifies reports reference attestation material instead of embedding full bundles.
func TestSaveTransparencyReportStoresReusableMaterial(t *testing.T) {
	dir := t.TempDir()
	w := newReportWriter(dir)
	defer w.Close()
	client := &Client{
		model:        "model",
		reportWriter: w,
	}
	attest := &AttestationResult{
		VerifiedAt: time.Now(),
		Bundle: attestation.AttestationBundle{
			TEEType:           "TDX",
			ServerPublicKey:   "server-public-key",
			EphemeralKeyShare: "ephemeral-key-share",
			Signature:         "signature",
			Evidence:          json.RawMessage(`{"quote":"quote","cc_eventlog":"eventlog"}`),
			Transparency: &attestation.TransparencyData{
				ReleaseManifest: transparency.ReleaseManifest{
					SchemaVersion: transparency.ReleaseManifestSchemaVersion,
					Measurements: []transparency.Measurement{
						transparency.NewStringMeasurement(transparency.MeasurementTypeCMAASRuntime, "sha256:"+strings.Repeat("a", 64)),
					},
				},
			},
		},
	}

	err := client.saveTransparencyReport(
		&ChatCompletionRequest{Messages: []Message{{Role: "user", Content: "hello"}}},
		&ChatCompletion{TaskID: "req-1", Attestation: attest},
		nil,
	)

	require.NoError(t, err)
	dateStr := time.Now().Format("2006-01-02")
	reportPath := filepath.Join(dir, fmt.Sprintf("reports-%s-%d.jsonl", dateStr, os.Getpid()))
	data, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	var rec TransparencyAuditRecord
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &rec))
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &raw))
	assert.NotContains(t, raw, "attestation_bundle")
	assert.Equal(t, "success", rec.Status)
	assert.Empty(t, rec.Error)
	assert.False(t, rec.AttestationFallbackUsed)
	assert.NotContains(t, raw, "attestation_fallback_used")
	assert.NotContains(t, raw, "attestation_fallback_reason")
	assert.Contains(t, raw, "prompt")
	assert.Equal(t, []Message{{Role: "user", Content: "hello"}}, rec.Prompt)
	assert.NotEmpty(t, rec.AttestationMaterialID)
	assert.Equal(t, "server-public-key", rec.ServerPublicKey)
	assert.Equal(t, "ephemeral-key-share", rec.EphemeralKeyShare)
	assert.Equal(t, "signature", rec.Signature)

	materialPath := filepath.Join(dir, AttestationMaterialsDir, rec.AttestationMaterialID+".json")
	materialData, err := os.ReadFile(materialPath)
	require.NoError(t, err)
	var material AttestationMaterial
	require.NoError(t, json.Unmarshal(materialData, &material))
	assert.Equal(t, "TDX", material.TEEType)
	assert.JSONEq(t, `{"quote":"quote","cc_eventlog":"eventlog"}`, string(material.Evidence))
	require.NotNil(t, material.Transparency)
	_, ok := material.Transparency.ReleaseManifest.FindMeasurement(transparency.MeasurementTypeCMAASRuntime)
	assert.True(t, ok)
}

// TestSaveTransparencyReportOmitsPromptWhenDisabled verifies prompt suppression preserves audit metadata and attestation materials.
func TestSaveTransparencyReportOmitsPromptWhenDisabled(t *testing.T) {
	// Excluding prompts must also exclude reasoning history from local audit files.
	dir := t.TempDir()
	client, err := NewClient(&Options{
		Endpoint:                     "https://example.com/api/v1/services",
		APIKey:                       "test-api-key",
		Model:                        "model",
		TransparencyReportDir:        dir,
		NoPromptInTransparencyReport: true,
	})
	require.NoError(t, err)
	defer client.Close()

	attest := &AttestationResult{
		VerifiedAt: time.Now(),
		Bundle: attestation.AttestationBundle{
			TEEType:         "TDX",
			ServerPublicKey: "server-public-key",
			Evidence:        json.RawMessage(`{"quote":"quote"}`),
		},
	}
	err = client.saveTransparencyReport(
		&ChatCompletionRequest{Messages: []Message{{Role: "user", Content: "secret prompt"}, {Role: "assistant", ReasoningContent: "secret reasoning history"}}},
		&ChatCompletion{TaskID: "req-no-prompt", Attestation: attest},
		nil,
	)
	require.NoError(t, err)

	reportPath := filepath.Join(dir, fmt.Sprintf("reports-%s-%d.jsonl", time.Now().Format("2006-01-02"), os.Getpid()))
	data, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	var record TransparencyAuditRecord
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &record))
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &raw))
	assert.NotContains(t, raw, "prompt")
	assert.NotContains(t, string(data), "secret prompt")
	assert.NotContains(t, string(data), "secret reasoning history")
	assert.Equal(t, "req-no-prompt", record.RequestID)
	assert.Equal(t, "model", record.Model)
	assert.Equal(t, "success", record.Status)
	assert.NotEmpty(t, record.AttestationMaterialID)

	materialPath := filepath.Join(dir, AttestationMaterialsDir, record.AttestationMaterialID+".json")
	_, err = os.Stat(materialPath)
	assert.NoError(t, err)
}

// TestSaveTransparencyReportOmitsPromptFromFailuresWhenDisabled verifies failed request reports also exclude prompts.
func TestSaveTransparencyReportOmitsPromptFromFailuresWhenDisabled(t *testing.T) {
	dir := t.TempDir()
	client, err := NewClient(&Options{
		Endpoint:                     "https://example.com/api/v1/services",
		APIKey:                       "test-api-key",
		Model:                        "model",
		TransparencyReportDir:        dir,
		NoPromptInTransparencyReport: true,
	})
	require.NoError(t, err)
	defer client.Close()

	err = client.saveTransparencyReport(
		&ChatCompletionRequest{Messages: []Message{{Role: "user", Content: "failed secret prompt"}}},
		&ChatCompletion{TaskID: "req-failed-no-prompt"},
		errors.New("key negotiation failed"),
	)
	require.NoError(t, err)

	reportPath := filepath.Join(dir, fmt.Sprintf("reports-%s-%d.jsonl", time.Now().Format("2006-01-02"), os.Getpid()))
	data, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	var record TransparencyAuditRecord
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &record))
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &raw))
	assert.NotContains(t, raw, "prompt")
	assert.NotContains(t, string(data), "failed secret prompt")
	assert.Equal(t, "req-failed-no-prompt", record.RequestID)
	assert.Equal(t, "failed", record.Status)
	assert.Equal(t, "key negotiation failed", record.Error)
}

// TestSaveTransparencyReportMarksAttestationFallback verifies an unverified successful request is explicit in the offline report.
func TestSaveTransparencyReportMarksAttestationFallback(t *testing.T) {
	dir := t.TempDir()
	w := newReportWriter(dir)
	defer w.Close()
	client := &Client{model: "model", reportWriter: w}
	fallbackReason := "TEE verification failed: quote verification failed: 0x0000e034"

	err := client.saveTransparencyReport(
		&ChatCompletionRequest{Messages: []Message{{Role: "user", Content: "hello"}}},
		&ChatCompletion{
			TaskID: "req-fallback",
			Attestation: &AttestationResult{
				Bundle: attestation.AttestationBundle{
					TEEType:         "TDX",
					ServerPublicKey: "server-public-key",
					Evidence:        json.RawMessage(`{"quote":"invalid"}`),
				},
				fallbackReason: errors.New(fallbackReason),
			},
		},
		nil,
	)

	require.NoError(t, err)
	reportPath := filepath.Join(dir, fmt.Sprintf("reports-%s-%d.jsonl", time.Now().Format("2006-01-02"), os.Getpid()))
	data, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	var record TransparencyAuditRecord
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &record))
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &raw))
	assert.Equal(t, "success", record.Status)
	assert.True(t, record.AttestationFallbackUsed)
	assert.True(t, record.VerifiedAt.IsZero())
	assert.Equal(t, true, raw["attestation_fallback_used"])
	assert.Equal(t, fallbackReason, record.AttestationFallbackReason)
	assert.Equal(t, fallbackReason, raw["attestation_fallback_reason"])
	assert.NotContains(t, raw, "verified_at")
	assert.NotEmpty(t, record.AttestationMaterialID)
}

// TestSaveTransparencyReportStoresFailureWithoutAttestation verifies pre-negotiation failures remain traceable.
func TestSaveTransparencyReportStoresFailureWithoutAttestation(t *testing.T) {
	dir := t.TempDir()
	w := newReportWriter(dir)
	defer w.Close()
	client := &Client{model: "model", reportWriter: w}

	err := client.saveTransparencyReport(
		&ChatCompletionRequest{Messages: []Message{{Role: "user", Content: "hello"}}},
		&ChatCompletion{TaskID: "req-failed"},
		errors.New("key negotiation failed"),
	)
	require.NoError(t, err)

	reportPath := filepath.Join(dir, fmt.Sprintf("reports-%s-%d.jsonl", time.Now().Format("2006-01-02"), os.Getpid()))
	data, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	var record TransparencyAuditRecord
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &record))
	var raw map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &raw))
	assert.Equal(t, "req-failed", record.RequestID)
	assert.Equal(t, "failed", record.Status)
	assert.Equal(t, "key negotiation failed", record.Error)
	assert.Empty(t, record.AttestationMaterialID)
	assert.True(t, record.VerifiedAt.IsZero())
	assert.NotContains(t, raw, "verified_at")
}

func TestSaveTransparencyReportUsesRequestIDFromLocalHTTPFailure(t *testing.T) {
	dir := t.TempDir()
	w := newReportWriter(dir)
	defer w.Close()
	client := &Client{model: "model", endpoint: "https://example.com", reportWriter: w}

	err := client.saveTransparencyReport(
		&ChatCompletionRequest{Messages: []Message{{Role: "user", Content: "hello"}}},
		nil,
		withRequestID(errors.New("local verification failed"), "gateway-request-003"),
	)
	require.NoError(t, err)

	reportPath := filepath.Join(dir, fmt.Sprintf("reports-%s-%d.jsonl", time.Now().Format("2006-01-02"), os.Getpid()))
	data, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	var record TransparencyAuditRecord
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(data))), &record))
	assert.Equal(t, "gateway-request-003", record.RequestID)
	assert.Equal(t, "failed", record.Status)
}

// TestReportWriterDeduplicatesAttestationMaterial verifies identical materials are stored once by content ID.
func TestReportWriterDeduplicatesAttestationMaterial(t *testing.T) {
	dir := t.TempDir()
	w := newReportWriter(dir)
	defer w.Close()
	material := &AttestationMaterial{
		TEEType:  "TDX",
		Evidence: json.RawMessage(`{"quote":"quote","cc_eventlog":"eventlog"}`),
	}

	firstID, err := w.WriteAttestationMaterial(material)
	require.NoError(t, err)
	secondID, err := w.WriteAttestationMaterial(material)
	require.NoError(t, err)

	assert.Equal(t, firstID, secondID)
	entries, err := os.ReadDir(filepath.Join(dir, AttestationMaterialsDir))
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}
