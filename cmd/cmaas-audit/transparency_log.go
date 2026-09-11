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
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	merkleproof "github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"

	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
)

const (
	rekorRequestTimeout   = 30 * time.Second
	rekorPublicKeyMaxSize = 64 * 1024
	rekorJSONMaxSize      = 4 * 1024 * 1024
)

var rekorHTTPClient = &http.Client{
	Timeout: rekorRequestTimeout,
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type checkpointState struct {
	TreeSize int64  `json:"tree_size"`
	RootHash string `json:"root_hash"`
	LogURL   string `json:"log_url,omitempty"`
	TreeID   string `json:"tree_id"`
}

type transparencyVerification struct {
	LogEntry    rekorEntryVerificationSummary
	Consistency checkpointConsistency
}

type rekorEntryVerificationSummary struct {
	LogURL           string
	LogIndex         int64
	CheckpointSize   int64
	CheckpointRoot   string
	InclusionPathLen int
}

type checkpointConsistency struct {
	Status   string
	Previous *checkpointState
	Latest   *checkpointState
}

func runTransparencyLog(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("expected transparency-log list or verify")
	}
	if args[0] == "list" {
		fs := flag.NewFlagSet("transparency-log list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		reportPath := fs.String("report", "", "report JSONL path")
		requestID := fs.String("request-id", "", "request ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("unexpected positional argument: %s", fs.Arg(0))
		}

		data, input, err := loadTransparencyInput(*reportPath, *requestID)
		if err != nil {
			return err
		}
		printAuditInput(out, input)
		fmt.Fprintf(out, "Transparency log entries: %d\n", len(data.LogEntries))
		for i := range data.LogEntries {
			entry := &data.LogEntries[i]
			fmt.Fprintf(out, "Entry %d (%s):\n", i+1, entry.Type)
			fmt.Fprintf(out, "  URL: %s\n", entry.URL)
			if entry.Type != string(transparency.LogTypeRekorV1) {
				continue
			}
			rekorEntry, err := transparency.DecodeRekorLogEntry(entry)
			if err != nil {
				fmt.Fprintf(out, "  Rekor details: unavailable (%v)\n", err)
				continue
			}
			fmt.Fprintf(out, "  log index: %d\n", rekorEntry.LogIndex)
			if rekorEntry.IntegratedTime > 0 {
				fmt.Fprintf(out, "  integrated time: %s\n", time.Unix(rekorEntry.IntegratedTime, 0).UTC().Format(time.RFC3339))
			}
			if rekorEntry.Verification == nil || rekorEntry.Verification.InclusionProof == nil {
				continue
			}
			inclusionProof := rekorEntry.Verification.InclusionProof
			fmt.Fprintf(out, "  inclusion proof index: %d\n", inclusionProof.LogIndex)
			treeID, err := checkpointTreeID(inclusionProof.Checkpoint)
			if err == nil {
				fmt.Fprintf(out, "  tree ID: %s\n", treeID)
			}
		}
		return nil
	}
	if args[0] != "verify" {
		return fmt.Errorf("expected transparency-log list or verify")
	}

	fs := flag.NewFlagSet("transparency-log verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	reportPath := fs.String("report", "", "report JSONL path")
	requestID := fs.String("request-id", "", "request ID")
	var checkpointStateDir string
	fs.StringVar(&checkpointStateDir, "checkpoint-state-dir", "", "checkpoint state directory")
	logEntryPublicKeyPath := fs.String("log-entry-public-key", "", "log entry public key PEM path")
	var rekorURLs stringSliceFlag
	fs.Var(&rekorURLs, "rekor-url", "trusted Rekor URL (repeatable; explicit list replaces default)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional argument: %s", fs.Arg(0))
	}

	transparencyData, input, err := loadTransparencyInput(*reportPath, *requestID)
	if err != nil {
		return err
	}

	logEntryPublicKeyPEM, err := readOptionalPEM(*logEntryPublicKeyPath)
	if err != nil {
		return fmt.Errorf("read log entry public key: %w", err)
	}
	if len(rekorURLs) == 0 {
		rekorURLs = append(rekorURLs, transparency.SigstoreRekorV1LogURL)
	}
	trustedRekorURLs := make(map[string]struct{}, len(rekorURLs))
	for _, logURL := range rekorURLs {
		logURL = strings.TrimRight(strings.TrimSpace(logURL), "/")
		if logURL == "" {
			return fmt.Errorf("--rekor-url must not be empty")
		}
		trustedRekorURLs[logURL] = struct{}{}
	}

	results, err := verifyTransparencyLogEntries(
		context.Background(),
		transparencyData,
		checkpointStateDir,
		logEntryPublicKeyPEM,
		trustedRekorURLs,
	)
	if err != nil {
		return err
	}

	printAuditInput(out, input)
	printTransparencyVerifications(out, results)
	return nil
}

func loadTransparencyInput(reportPath, requestID string) (*attestation.TransparencyData, auditInput, error) {
	if reportPath == "" {
		return nil, auditInput{}, fmt.Errorf("--report is required")
	}

	rec, err := loadReportRecord(reportPath, requestID)
	if err != nil {
		return nil, auditInput{}, err
	}
	data, err := transparencyFromRecord(reportPath, rec)
	if err != nil {
		return nil, auditInput{}, err
	}
	return data, auditInput{Label: "Request ID", Value: rec.RequestID}, nil
}

func verifyTransparencyLogEntries(
	ctx context.Context,
	data *attestation.TransparencyData,
	stateDir, localEntryKey string,
	trustedRekorURLs map[string]struct{},
) ([]transparencyVerification, error) {
	var results []transparencyVerification
	for i := range data.LogEntries {
		entry := &data.LogEntries[i]
		if entry.Type != string(transparency.LogTypeRekorV1) {
			continue
		}
		if _, trusted := trustedRekorURLs[strings.TrimRight(entry.URL, "/")]; !trusted {
			continue
		}
		entryKey, supported, err := auditEntryPublicKey(entry, localEntryKey)
		if err != nil {
			return nil, fmt.Errorf("log_entries[%d]: %w", i, err)
		}
		if !supported {
			continue
		}
		rekorEntry, err := transparency.DecodeRekorLogEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("log_entries[%d]: %w", i, err)
		}
		if rekorEntry.Verification == nil || rekorEntry.Verification.InclusionProof == nil {
			return nil, fmt.Errorf("log_entries[%d]: Rekor inclusion proof is missing", i)
		}
		inclusion := rekorEntry.Verification.InclusionProof
		treeID, err := checkpointTreeID(inclusion.Checkpoint)
		if err != nil {
			return nil, fmt.Errorf("log_entries[%d]: %w", i, err)
		}
		logKey, err := fetchRekorPublicKey(ctx, entry.URL, treeID)
		if err != nil {
			return nil, fmt.Errorf("log_entries[%d]: fetch Rekor public key: %w", i, err)
		}
		service, err := transparency.NewRekorV1Service(&transparency.RekorV1ServiceConfig{
			LogURL:            entry.URL,
			RekorV1PubKeyPEM:  logKey,
			LogEntryPubKeyPEM: entryKey,
		})
		if err != nil {
			return nil, fmt.Errorf("log_entries[%d]: %w", i, err)
		}
		verificationEntry := *entry
		verificationEntry.EntryVerifier = nil
		verificationEntry.LogVerifier = nil
		if err := service.VerifyLogEntry(&data.ReleaseManifest, &verificationEntry); err != nil {
			return nil, fmt.Errorf("log_entries[%d] verification failed: %w", i, err)
		}
		warnOnRotatedAuditEntryKey(entry, localEntryKey)

		summary := rekorEntryVerificationSummary{
			LogURL:           entry.URL,
			LogIndex:         inclusion.LogIndex,
			CheckpointSize:   inclusion.TreeSize,
			CheckpointRoot:   strings.ToLower(inclusion.RootHash),
			InclusionPathLen: len(inclusion.Hashes),
		}
		reportCheckpoint := &checkpointState{
			TreeSize: inclusion.TreeSize,
			RootHash: strings.ToLower(inclusion.RootHash),
			LogURL:   entry.URL,
			TreeID:   treeID,
		}
		consistency, err := updateCheckpointState(ctx, stateDir, reportCheckpoint, logKey)
		if err != nil {
			return nil, fmt.Errorf("log_entries[%d] consistency proof verification failed: %w", i, err)
		}
		results = append(results, transparencyVerification{LogEntry: summary, Consistency: consistency})
	}
	if len(results) == 0 {
		return nil, fmt.Errorf("no supported transparency log entries verified")
	}
	return results, nil
}

func auditEntryPublicKey(entry *transparency.LogEntry, localKey string) (string, bool, error) {
	if entry.EntryVerifier == nil {
		if localKey == "" {
			return transparency.LogEntryPubKeyPEM, true, nil
		}
		return localKey, true, nil
	}
	if entry.EntryVerifier.Type != transparency.VerificationMaterialTypePublicKey {
		return "", false, nil
	}
	if entry.EntryVerifier.Content == "" {
		return "", false, fmt.Errorf("entry_verifier content is empty")
	}
	return entry.EntryVerifier.Content, true, nil
}

func warnOnRotatedAuditEntryKey(entry *transparency.LogEntry, localKey string) {
	if entry.EntryVerifier == nil {
		return
	}
	if localKey == "" {
		localKey = transparency.LogEntryPubKeyPEM
	}
	equal, err := transparency.PublicKeysEqual(localKey, entry.EntryVerifier.Content)
	if err != nil || !equal {
		log.Printf("[WARN] transparency entry verification key differs from the local trust baseline log_url=%q; refresh trusted key material", entry.URL)
	}
}

func printTransparencyVerifications(out io.Writer, results []transparencyVerification) {
	fmt.Fprintln(out, "Checks:")
	for i, result := range results {
		fmt.Fprintf(out, "[*] Rekor log entry %d: PASS\n", i)
		fmt.Fprintf(out, "  log URL: %s\n", result.LogEntry.LogURL)
		fmt.Fprintf(out, "  log index: %d\n", result.LogEntry.LogIndex)
		fmt.Fprintf(out, "  checkpoint tree size: %d\n", result.LogEntry.CheckpointSize)
		fmt.Fprintf(out, "  checkpoint root hash: %s\n", result.LogEntry.CheckpointRoot)
		fmt.Fprintf(out, "  inclusion proof hashes: %d\n", result.LogEntry.InclusionPathLen)
		fmt.Fprintf(out, "  consistency proof: %s\n", result.Consistency.Status)
		if result.Consistency.Previous != nil {
			fmt.Fprintf(out, "  previous checkpoint: tree_size=%d root_hash=%s\n", result.Consistency.Previous.TreeSize, result.Consistency.Previous.RootHash)
		}
		if result.Consistency.Latest != nil {
			fmt.Fprintf(out, "  latest checkpoint: tree_size=%d root_hash=%s\n", result.Consistency.Latest.TreeSize, result.Consistency.Latest.RootHash)
		}
	}
	fmt.Fprintln(out, "Transparency log verify: PASS")
}

func updateCheckpointState(ctx context.Context, stateDir string, reportCheckpoint *checkpointState, rekorPubKeyPEM string) (checkpointConsistency, error) {
	if stateDir == "" {
		return checkpointConsistency{Status: "SKIPPED (no checkpoint-state-dir)"}, nil
	}
	latest, err := fetchLatestCheckpoint(ctx, reportCheckpoint, rekorPubKeyPEM)
	if err != nil {
		return checkpointConsistency{}, err
	}
	if latest.TreeSize < reportCheckpoint.TreeSize {
		return checkpointConsistency{}, fmt.Errorf("latest checkpoint tree size moved behind report checkpoint: report=%d latest=%d", reportCheckpoint.TreeSize, latest.TreeSize)
	}
	if latest.TreeSize > reportCheckpoint.TreeSize {
		if err := verifyCheckpointConsistency(ctx, reportCheckpoint, latest); err != nil {
			return checkpointConsistency{}, fmt.Errorf("report checkpoint to latest checkpoint: %w", err)
		}
	}

	stateKey := sha256.Sum256([]byte(reportCheckpoint.LogURL + "\x00" + reportCheckpoint.TreeID))
	path := filepath.Join(stateDir, hex.EncodeToString(stateKey[:])+".json")

	previous, err := readCheckpointState(path)
	if err != nil {
		return checkpointConsistency{}, err
	}
	if previous == nil {
		if err := writeCheckpointState(path, latest); err != nil {
			return checkpointConsistency{}, err
		}
		return checkpointConsistency{
			Status: "SKIPPED (no previous checkpoint; saved latest)",
			Latest: latest,
		}, nil
	}
	if previous.TreeSize == latest.TreeSize && strings.EqualFold(previous.RootHash, latest.RootHash) {
		return checkpointConsistency{
			Status:   "PASS (unchanged checkpoint)",
			Previous: previous,
			Latest:   latest,
		}, nil
	}
	if previous.TreeSize > latest.TreeSize {
		return checkpointConsistency{}, fmt.Errorf("checkpoint tree size moved backward: previous=%d latest=%d", previous.TreeSize, latest.TreeSize)
	}

	if err := verifyCheckpointConsistency(ctx, previous, latest); err != nil {
		return checkpointConsistency{}, err
	}
	if err := writeCheckpointState(path, latest); err != nil {
		return checkpointConsistency{}, err
	}
	return checkpointConsistency{
		Status:   "PASS (updated checkpoint)",
		Previous: previous,
		Latest:   latest,
	}, nil
}

func verifyCheckpointConsistency(ctx context.Context, previous, latest *checkpointState) error {
	if previous.TreeID != latest.TreeID {
		return fmt.Errorf("checkpoint tree ID changed: previous=%s latest=%s", previous.TreeID, latest.TreeID)
	}
	hashes, err := fetchConsistencyProof(ctx, latest.LogURL, latest.TreeID, previous.TreeSize, latest.TreeSize)
	if err != nil {
		return err
	}
	oldRoot, err := hex.DecodeString(previous.RootHash)
	if err != nil {
		return fmt.Errorf("decode previous root: %w", err)
	}
	newRoot, err := hex.DecodeString(latest.RootHash)
	if err != nil {
		return fmt.Errorf("decode latest root: %w", err)
	}
	if err := merkleproof.VerifyConsistency(
		rfc6962.DefaultHasher,
		uint64(previous.TreeSize),
		uint64(latest.TreeSize),
		hashes,
		oldRoot,
		newRoot,
	); err != nil {
		return fmt.Errorf("consistency proof verification failed: %w", err)
	}
	return nil
}

func fetchRekorPublicKey(ctx context.Context, logURL, treeID string) (string, error) {
	url := fmt.Sprintf("%s/api/v1/log/publicKey?treeID=%s", strings.TrimRight(logURL, "/"), treeID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("create public key request: %w", err)
	}
	resp, err := rekorHTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, rekorPublicKeyMaxSize+1))
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	if len(body) > rekorPublicKeyMaxSize {
		return "", fmt.Errorf("public key response exceeds %d bytes", rekorPublicKeyMaxSize)
	}
	key := strings.TrimSpace(string(body))
	if !strings.Contains(key, "BEGIN PUBLIC KEY") {
		return "", fmt.Errorf("response does not contain a PEM public key")
	}
	return key, nil
}

func checkpointTreeID(checkpoint string) (string, error) {
	firstLine, _, _ := strings.Cut(checkpoint, "\n")
	_, treeID, ok := strings.Cut(firstLine, " - ")
	if !ok || strings.TrimSpace(treeID) == "" {
		return "", fmt.Errorf("checkpoint does not contain a tree ID")
	}
	return strings.TrimSpace(treeID), nil
}

func fetchLatestCheckpoint(ctx context.Context, report *checkpointState, rekorPubKeyPEM string) (*checkpointState, error) {
	if report.LogURL == "" {
		return nil, fmt.Errorf("log URL is required for latest checkpoint")
	}
	url := fmt.Sprintf("%s/api/v1/log", strings.TrimRight(report.LogURL, "/"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("create log info request: %w", err)
	}
	resp, err := rekorHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch log info: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch log info: HTTP %d", resp.StatusCode)
	}

	var body struct {
		SignedTreeHead string `json:"signedTreeHead"`
		TreeID         string `json:"treeID"`
		InactiveShards []struct {
			SignedTreeHead string `json:"signedTreeHead"`
			TreeID         string `json:"treeID"`
		} `json:"inactiveShards"`
	}
	if err := decodeRekorJSON(resp.Body, &body); err != nil {
		return nil, fmt.Errorf("parse log info response: %w", err)
	}
	checkpoint := body.SignedTreeHead
	treeID := body.TreeID
	if treeID != report.TreeID {
		checkpoint = ""
		for _, shard := range body.InactiveShards {
			if shard.TreeID == report.TreeID {
				checkpoint = shard.SignedTreeHead
				treeID = shard.TreeID
				break
			}
		}
	}
	if checkpoint == "" {
		return nil, fmt.Errorf("log info response does not contain tree ID %s", report.TreeID)
	}
	state, err := checkpointStateFromSignedCheckpoint(checkpoint, rekorPubKeyPEM)
	if err != nil {
		return nil, err
	}
	if state.TreeID != report.TreeID || state.TreeID != treeID {
		return nil, fmt.Errorf("checkpoint tree ID mismatch: report=%s response=%s checkpoint=%s", report.TreeID, treeID, state.TreeID)
	}
	state.LogURL = report.LogURL
	return state, nil
}

func checkpointStateFromSignedCheckpoint(checkpoint, rekorPubKeyPEM string) (*checkpointState, error) {
	parts := strings.SplitN(checkpoint, "\n\u2014 ", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid latest checkpoint format")
	}
	noteBody := parts[0]
	sigLine := strings.TrimSuffix(parts[1], "\n")
	sigParts := strings.SplitN(sigLine, " ", 2)
	if len(sigParts) != 2 {
		return nil, fmt.Errorf("invalid latest checkpoint signature line")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigParts[1])
	if err != nil {
		return nil, fmt.Errorf("decode latest checkpoint signature: %w", err)
	}
	if len(sigBytes) < 5 {
		return nil, fmt.Errorf("latest checkpoint signature too short")
	}

	pub, err := utils.ParseECDSAPubKeyFromPEM(rekorPubKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse Rekor public key: %w", err)
	}
	noteHash := sha256.Sum256([]byte(noteBody))
	if !ecdsa.VerifyASN1(pub, noteHash[:], sigBytes[4:]) {
		return nil, fmt.Errorf("latest checkpoint signature verification failed")
	}

	lines := strings.Split(strings.TrimRight(noteBody, "\n"), "\n")
	if len(lines) < 3 {
		return nil, fmt.Errorf("latest checkpoint note body too short")
	}
	var treeSize int64
	if _, err := fmt.Sscanf(lines[1], "%d", &treeSize); err != nil {
		return nil, fmt.Errorf("parse latest checkpoint tree size: %w", err)
	}
	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil {
		return nil, fmt.Errorf("decode latest checkpoint root hash: %w", err)
	}
	treeID, err := checkpointTreeID(checkpoint)
	if err != nil {
		return nil, err
	}
	return &checkpointState{
		TreeSize: treeSize,
		RootHash: hex.EncodeToString(root),
		TreeID:   treeID,
	}, nil
}

func readCheckpointState(path string) (*checkpointState, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read checkpoint state: %w", err)
	}
	var state checkpointState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("parse checkpoint state: %w", err)
	}
	return &state, nil
}

func writeCheckpointState(path string, state *checkpointState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal checkpoint state: %w", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write checkpoint state: %w", err)
	}
	return nil
}

func fetchConsistencyProof(ctx context.Context, logURL, treeID string, firstSize, lastSize int64) ([][]byte, error) {
	if logURL == "" {
		return nil, fmt.Errorf("log URL is required for consistency proof")
	}
	url := fmt.Sprintf("%s/api/v1/log/proof?firstSize=%d&lastSize=%d&treeID=%s", strings.TrimRight(logURL, "/"), firstSize, lastSize, treeID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("create consistency proof request: %w", err)
	}
	resp, err := rekorHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch consistency proof: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch consistency proof: HTTP %d", resp.StatusCode)
	}

	var body struct {
		Hashes []string `json:"hashes"`
	}
	if err := decodeRekorJSON(resp.Body, &body); err != nil {
		return nil, fmt.Errorf("parse consistency proof response: %w", err)
	}
	hashes := make([][]byte, len(body.Hashes))
	for i, h := range body.Hashes {
		raw, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("decode consistency hash[%d]: %w", i, err)
		}
		hashes[i] = raw
	}
	return hashes, nil
}

func decodeRekorJSON(reader io.Reader, target any) error {
	data, err := io.ReadAll(io.LimitReader(reader, rekorJSONMaxSize+1))
	if err != nil {
		return err
	}
	if len(data) > rekorJSONMaxSize {
		return fmt.Errorf("response exceeds %d bytes", rekorJSONMaxSize)
	}
	return json.Unmarshal(data, target)
}
