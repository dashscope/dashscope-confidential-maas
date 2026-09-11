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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
)

const AttestationMaterialsDir = "attestation-materials"

// AttestationMaterial is the reusable, large portion of an attestation bundle.
// It intentionally excludes per-key-negotiation fields such as ephemeral keys.
type AttestationMaterial struct {
	TEEType      string                        `json:"tee_type"`
	Evidence     json.RawMessage               `json:"evidence"`
	Transparency *attestation.TransparencyData `json:"transparency,omitempty"`
}

// TransparencyAuditRecord is persisted locally after each inference call,
// enabling offline transparency auditing and independent re-verification.
type TransparencyAuditRecord struct {
	RequestID                 string    `json:"request_id"`
	Timestamp                 time.Time `json:"timestamp"`
	VerifiedAt                time.Time `json:"verified_at,omitzero"`
	Model                     string    `json:"model"`
	Prompt                    []Message `json:"prompt,omitempty"`
	Status                    string    `json:"status,omitempty"`
	Error                     string    `json:"error,omitempty"`
	AttestationFallbackUsed   bool      `json:"attestation_fallback_used,omitempty"`
	AttestationFallbackReason string    `json:"attestation_fallback_reason,omitempty"`
	AttestationMaterialID     string    `json:"attestation_material_id,omitempty"`
	ServerPublicKey           string    `json:"server_public_key,omitempty"`
	EphemeralKeyShare         string    `json:"ephemeral_key_share,omitempty"`
	Signature                 string    `json:"signature,omitempty"`
}

func defaultReportDir() (string, error) {
	const appName = "dashscope-confidential-maas"
	const subDir = "transparency-reports"

	switch runtime.GOOS {
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Application Support", appName, subDir), nil
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			appData = filepath.Join(home, "AppData", "Roaming")
		}
		return filepath.Join(appData, appName, subDir), nil
	default:
		dataDir := os.Getenv("XDG_DATA_HOME")
		if dataDir == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			dataDir = filepath.Join(home, ".local", "share")
		}
		return filepath.Join(dataDir, appName, subDir), nil
	}
}

// enrichEvidence merges TEE details JSON into the raw evidence under key "details".
// Falls back to raw evidence if merging fails.
func enrichEvidence(rawEvidence json.RawMessage, detailsJSON json.RawMessage) json.RawMessage {
	if len(detailsJSON) == 0 || len(rawEvidence) == 0 {
		return rawEvidence
	}
	var m map[string]any
	if err := json.Unmarshal(rawEvidence, &m); err != nil {
		return rawEvidence
	}
	var details any
	if err := json.Unmarshal(detailsJSON, &details); err != nil {
		return rawEvidence
	}
	m["details"] = details
	out, err := json.Marshal(m)
	if err != nil {
		return rawEvidence
	}
	return out
}

// reportWriter appends transparency audit records to a JSONL file, rotating
// the file on local-date change. One file per process (PID-suffixed) avoids
// cross-process write contention.
type reportWriter struct {
	mu          sync.Mutex
	dir         string
	pid         int
	currentDate string
	currentFile *os.File
}

func newReportWriter(dir string) *reportWriter {
	return &reportWriter{
		dir: dir,
		pid: os.Getpid(),
	}
}

// WriteAttestationMaterial stores a reusable attestation material file and
// returns its content-derived identifier.
func (w *reportWriter) WriteAttestationMaterial(material *AttestationMaterial) (string, error) {
	if material == nil {
		return "", fmt.Errorf("nil attestation material")
	}

	data, err := json.Marshal(material)
	if err != nil {
		return "", fmt.Errorf("marshal attestation material: %w", err)
	}
	sum := sha256.Sum256(data)
	id := hex.EncodeToString(sum[:])

	w.mu.Lock()
	defer w.mu.Unlock()

	dir := filepath.Join(w.dir, AttestationMaterialsDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("create attestation material directory: %w", err)
	}
	path := filepath.Join(dir, id+".json")
	if _, err := os.Stat(path); err == nil {
		return id, nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("stat attestation material: %w", err)
	}

	tmpFile, err := os.CreateTemp(dir, "."+id+".*.tmp")
	if err != nil {
		return "", fmt.Errorf("create attestation material temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("write attestation material: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close attestation material: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		if _, statErr := os.Stat(path); statErr == nil {
			return id, nil
		}
		return "", fmt.Errorf("commit attestation material: %w", err)
	}
	return id, nil
}

// Write appends one record as a single JSONL line. Safe for concurrent callers.
func (w *reportWriter) Write(record *TransparencyAuditRecord) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	dateStr := time.Now().Format("2006-01-02")
	if w.currentFile == nil || dateStr != w.currentDate {
		if w.currentFile != nil {
			_ = w.currentFile.Close()
			w.currentFile = nil
		}
		if err := os.MkdirAll(w.dir, 0700); err != nil {
			return fmt.Errorf("create report directory: %w", err)
		}
		filename := fmt.Sprintf("reports-%s-%d.jsonl", dateStr, w.pid)
		path := filepath.Join(w.dir, filename)
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("open report file: %w", err)
		}
		w.currentFile = f
		w.currentDate = dateStr
	}

	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	data = append(data, '\n')
	if _, err := w.currentFile.Write(data); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	if err := w.currentFile.Sync(); err != nil {
		return fmt.Errorf("sync report: %w", err)
	}
	return nil
}

// Close releases the underlying file handle.
func (w *reportWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.currentFile == nil {
		return nil
	}
	err := w.currentFile.Close()
	w.currentFile = nil
	w.currentDate = ""
	return err
}

// saveTransparencyReport persists the final outcome of one Chat call.
func (c *Client) saveTransparencyReport(req *ChatCompletionRequest, completion *ChatCompletion, requestErr error) error {
	return writeTransparencyReport(c.reportWriter, c.teeVerifiers, c.model, isHTTPEndpoint(c.endpoint), c.noPromptInTransparencyReport, req, completion, requestErr)
}

func writeTransparencyReport(w *reportWriter, teeVerifiers map[string]teeVerifier, model string, httpEndpoint bool, noPromptInReport bool, req *ChatCompletionRequest, completion *ChatCompletion, requestErr error) error {
	if w == nil {
		return nil
	}

	messages := req.Messages
	var requestID string
	var attest *AttestationResult
	if completion != nil {
		if completion.reportMessages != nil {
			messages = completion.reportMessages
		}
		requestID = completion.RequestID
		if requestID == "" {
			requestID = completion.TaskID
		}
		attest = completion.Attestation
	}
	if errorRequestID := RequestIDFromError(requestErr); errorRequestID != "" {
		requestID = errorRequestID
	}
	if requestID == "" && !httpEndpoint {
		requestID = req.RequestID
	}

	record := &TransparencyAuditRecord{
		RequestID: requestID,
		Timestamp: time.Now(),
		Model:     model,
		Status:    "success",
	}
	if !noPromptInReport {
		record.Prompt = messages
	}
	if requestErr != nil {
		record.Status = "failed"
		record.Error = requestErr.Error()
	}

	var materialErr error
	if attest != nil {
		bundle := attest.Bundle
		if v, ok := teeVerifiers[attest.Bundle.TEEType]; ok {
			if details, err := v.ExtractDetails(attest.Bundle.Evidence); err == nil {
				bundle.Evidence = enrichEvidence(attest.Bundle.Evidence, details)
			}
		}

		record.VerifiedAt = attest.VerifiedAt
		record.AttestationFallbackUsed = attest.VerifiedAt.IsZero()
		if attest.fallbackReason != nil {
			record.AttestationFallbackReason = attest.fallbackReason.Error()
		}
		record.ServerPublicKey = bundle.ServerPublicKey
		record.EphemeralKeyShare = bundle.EphemeralKeyShare
		record.Signature = bundle.Signature
		record.AttestationMaterialID, materialErr = w.WriteAttestationMaterial(&AttestationMaterial{
			TEEType:      bundle.TEEType,
			Evidence:     bundle.Evidence,
			Transparency: bundle.Transparency,
		})
		if materialErr != nil {
			log.Printf("[WARN] attestation material write failed request_id=%s error=%v", requestID, materialErr)
		}
	}

	if err := w.Write(record); err != nil {
		log.Printf("[WARN] transparency report write failed request_id=%s error=%v", requestID, err)
		return err
	}
	return materialErr
}
