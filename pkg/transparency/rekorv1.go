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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	merkleproof "github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"

	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
)

const (
	LogTypeRekorV1          LogType = "rekor-v1"
	SigstoreRekorV1LogURL           = "https://rekor.sigstore.dev"
	OpenAnolisRekorV1LogURL         = "https://rekor.openanolis.cn"
)

// SigstoreRekorV1PubKeyPEM is the PEM-encoded public key of the Sigstore Rekor
// v1 instance, used for checkpoint and SET verification.
const SigstoreRekorV1PubKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----`

// OpenAnolisRekorV1PubKeyPEM is the PEM-encoded public key of the OpenAnolis
// Rekor v1 instance, used for checkpoint and SET verification.
const OpenAnolisRekorV1PubKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXQ2ngaAbWq3XILAb3ZlIpZ/AIdUj
kcjkZNjAeQmDGY9qqbNmT/eQZ1nBJw6vd6S0Rq5F9rb3oYLTNejEEhCd0A==
-----END PUBLIC KEY-----`

// LogEntryPubKeyPEM is the PEM-encoded public key used for DSSE envelope signature
// verification.
const LogEntryPubKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsGjh0eIF22/JwEkRvU5KROvNsL/F
K6qP/kbKO0CoelOqRKJQuC9z0ruwyx12S94/m69+iaan0SKR1IJjIbbfHw==
-----END PUBLIC KEY-----`

// RekorV1ServiceConfig holds configuration for a Rekor v1 transparency log service instance.
type RekorV1ServiceConfig struct {
	LogURL            string // Rekor server URL
	RekorV1PubKeyPEM  string // checkpoint + SET verification key (empty = use SigstoreRekorV1PubKeyPEM)
	LogEntryPubKeyPEM string // DSSE envelope signature verification (empty = use default LogEntryPubKeyPEM)
}

type RekorV1Service struct {
	logURL         string
	rekorV1PubKey  *ecdsa.PublicKey
	logEntryPubKey *ecdsa.PublicKey
}

type RekorEntry struct {
	Body           string             `json:"body"`
	IntegratedTime int64              `json:"integratedTime"`
	LogID          string             `json:"logID"`
	LogIndex       int64              `json:"logIndex"`
	Verification   *RekorVerification `json:"verification,omitempty"`
}

type RekorVerification struct {
	InclusionProof       *InclusionProof `json:"inclusionProof,omitempty"`
	SignedEntryTimestamp string          `json:"signedEntryTimestamp,omitempty"`
}

type InclusionProof struct {
	Checkpoint string   `json:"checkpoint"`
	Hashes     []string `json:"hashes"`
	LogIndex   int64    `json:"logIndex"`
	RootHash   string   `json:"rootHash"`
	TreeSize   int64    `json:"treeSize"`
}

type rekorBody struct {
	APIVersion string        `json:"apiVersion"`
	Kind       string        `json:"kind"`
	Spec       rekorBodySpec `json:"spec"`
}

type rekorBodySpec struct {
	PayloadHash rekorPayloadHash `json:"payloadHash"`
	Signatures  []rekorSignature `json:"signatures"`
}

type rekorPayloadHash struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

type rekorSignature struct {
	Signature string `json:"signature"`
	Verifier  string `json:"verifier"`
}

// NewRekorV1Service creates a Rekor v1 transparency log service.
func NewRekorV1Service(cfg *RekorV1ServiceConfig) (*RekorV1Service, error) {
	if cfg == nil {
		return nil, fmt.Errorf("transparency: Rekor v1 config is required")
	}

	rekorPEM := cfg.RekorV1PubKeyPEM
	if rekorPEM == "" {
		rekorPEM = SigstoreRekorV1PubKeyPEM
	}
	rekorKey, err := utils.ParseECDSAPubKeyFromPEM(rekorPEM)
	if err != nil {
		return nil, fmt.Errorf("transparency: parse rekorV1 public key: %w", err)
	}

	entryPEM := cfg.LogEntryPubKeyPEM
	if entryPEM == "" {
		entryPEM = LogEntryPubKeyPEM
	}
	entryKey, err := utils.ParseECDSAPubKeyFromPEM(entryPEM)
	if err != nil {
		return nil, fmt.Errorf("transparency: parse log entry public key: %w", err)
	}

	return &RekorV1Service{
		logURL:         strings.TrimRight(cfg.LogURL, "/"),
		rekorV1PubKey:  rekorKey,
		logEntryPubKey: entryKey,
	}, nil
}

func (s *RekorV1Service) Type() LogType {
	return LogTypeRekorV1
}

func (s *RekorV1Service) URL() string {
	return s.logURL
}

// VerifyLogEntry verifies a Rekor entry. Response keys are used when present
// and compared with the configured trust baseline after successful verification.
func (s *RekorV1Service) VerifyLogEntry(manifest *ReleaseManifest, logEntry *LogEntry) error {
	if logEntry == nil {
		return fmt.Errorf("log entry is nil")
	}
	if s.logURL != "" && strings.TrimRight(logEntry.URL, "/") != s.logURL {
		return fmt.Errorf("unexpected Rekor URL %q", logEntry.URL)
	}
	if logEntry.EntryVerifier == nil && logEntry.LogVerifier == nil {
		return s.verifyLogEntryWithConfiguredKeys(manifest, logEntry)
	}
	if logEntry.EntryVerifier == nil || logEntry.LogVerifier == nil {
		return fmt.Errorf("entry_verifier and log_verifier must be provided together")
	}
	if logEntry.EntryVerifier.Type != VerificationMaterialTypePublicKey {
		return fmt.Errorf("unsupported entry_verifier type %q", logEntry.EntryVerifier.Type)
	}
	if logEntry.EntryVerifier.Content == "" || logEntry.LogVerifier.PublicKeyPEM == "" {
		return fmt.Errorf("empty verifier public key")
	}

	responseVerifier, err := NewRekorV1Service(&RekorV1ServiceConfig{
		LogURL:            logEntry.URL,
		LogEntryPubKeyPEM: logEntry.EntryVerifier.Content,
		RekorV1PubKeyPEM:  logEntry.LogVerifier.PublicKeyPEM,
	})
	if err != nil {
		return err
	}
	if err := responseVerifier.verifyLogEntryWithConfiguredKeys(manifest, logEntry); err != nil {
		return err
	}

	entryKeyEqual, entryKeyErr := publicKeysEqual(s.logEntryPubKey, responseVerifier.logEntryPubKey)
	logKeyEqual, logKeyErr := publicKeysEqual(s.rekorV1PubKey, responseVerifier.rekorV1PubKey)
	if entryKeyErr != nil || logKeyErr != nil || !entryKeyEqual || !logKeyEqual {
		log.Printf("[WARN] transparency verification key differs from SDK trust baseline log_url=%q; upgrade the SDK to refresh trusted keys", logEntry.URL)
	}
	return nil
}

// FetchLogEntry fetches one entry by Rekor's numeric log index.
func (s *RekorV1Service) FetchLogEntry(ctx context.Context, logIndex int64) (*LogEntry, error) {
	if s.logURL == "" {
		return nil, fmt.Errorf("transparency: log URL is required")
	}
	entry, err := fetchRekorEntry(ctx, s.logURL, logIndex)
	if err != nil {
		return nil, fmt.Errorf("transparency: fetch Rekor entry: %w", err)
	}
	return &LogEntry{
		Type:  string(LogTypeRekorV1),
		URL:   s.logURL,
		Entry: entry,
	}, nil
}

func fetchRekorEntry(ctx context.Context, logURL string, logIndex int64) (json.RawMessage, error) {
	url := fmt.Sprintf("%s/api/v1/log/entries?logIndex=%d", logURL, logIndex)
	client := &http.Client{Timeout: 30 * time.Second}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch Rekor entry: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("Rekor API %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	for _, v := range raw {
		return v, nil
	}
	return nil, fmt.Errorf("no entries for logIndex %d", logIndex)
}

func (s *RekorV1Service) verifyLogEntryWithConfiguredKeys(manifest *ReleaseManifest, logEntry *LogEntry) error {
	entry, err := DecodeRekorLogEntry(logEntry)
	if err != nil {
		return err
	}

	if err := verifyRekorLogID(entry, s.rekorV1PubKey); err != nil {
		return err
	}

	body, err := decodeRekorBody(entry)
	if err != nil {
		return err
	}

	payload, err := canonicalReleaseManifest(manifest)
	if err != nil {
		return err
	}
	if err := verifyPayloadHash(payload, body.Spec.PayloadHash.Algorithm, body.Spec.PayloadHash.Value); err != nil {
		return err
	}
	if err := s.verifyLogEntrySignature(payload, body); err != nil {
		return err
	}

	if entry.Verification == nil || entry.Verification.InclusionProof == nil {
		return fmt.Errorf("inclusion proof is required but missing")
	}
	if err := s.verifyCheckpoint(entry.Verification.InclusionProof); err != nil {
		return fmt.Errorf("checkpoint: %w", err)
	}
	if err := s.verifyInclusionProof(entry); err != nil {
		return fmt.Errorf("inclusion proof: %w", err)
	}

	if entry.Verification.SignedEntryTimestamp != "" {
		if err := s.verifySET(entry); err != nil {
			return fmt.Errorf("SET: %w", err)
		}
	}

	return nil
}

func (s *RekorV1Service) VerifyPayloadHash(manifest *ReleaseManifest, logEntry *LogEntry) error {
	entry, err := DecodeRekorLogEntry(logEntry)
	if err != nil {
		return err
	}
	body, err := decodeRekorBody(entry)
	if err != nil {
		return err
	}
	payload, err := canonicalReleaseManifest(manifest)
	if err != nil {
		return err
	}
	return verifyPayloadHash(payload, body.Spec.PayloadHash.Algorithm, body.Spec.PayloadHash.Value)
}

// DecodeRekorLogEntry validates and decodes the opaque Rekor v1 log_entry.
func DecodeRekorLogEntry(logEntry *LogEntry) (*RekorEntry, error) {
	if logEntry == nil {
		return nil, fmt.Errorf("log entry is nil")
	}
	if logEntry.Type != string(LogTypeRekorV1) {
		return nil, fmt.Errorf("unexpected log entry type %q", logEntry.Type)
	}
	if logEntry.URL == "" {
		return nil, fmt.Errorf("Rekor URL is required")
	}
	if len(logEntry.Entry) == 0 {
		return nil, fmt.Errorf("Rekor log_entry is required")
	}
	var entry RekorEntry
	if err := json.Unmarshal(logEntry.Entry, &entry); err != nil {
		return nil, fmt.Errorf("parse Rekor log_entry: %w", err)
	}
	return &entry, nil
}

func verifyRekorLogID(entry *RekorEntry, key *ecdsa.PublicKey) error {
	expected, err := publicKeyID(key)
	if err != nil {
		return fmt.Errorf("calculate Rekor log ID: %w", err)
	}
	if !strings.EqualFold(entry.LogID, expected) {
		return fmt.Errorf("Rekor log ID mismatch: entry=%s key=%s", entry.LogID, expected)
	}
	return nil
}

func decodeRekorBody(entry *RekorEntry) (*rekorBody, error) {
	raw, err := base64.StdEncoding.DecodeString(entry.Body)
	if err != nil {
		return nil, fmt.Errorf("decode Rekor body: %w", err)
	}
	var body rekorBody
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("parse Rekor body: %w", err)
	}
	if body.Kind != "dsse" {
		return nil, fmt.Errorf("unexpected body kind: %s (expected dsse)", body.Kind)
	}
	return &body, nil
}

func canonicalReleaseManifest(manifest *ReleaseManifest) ([]byte, error) {
	if err := ValidateReleaseManifest(manifest); err != nil {
		return nil, err
	}
	jcs, err := utils.JCSCanonicalize(manifest)
	if err != nil {
		return nil, fmt.Errorf("JCS canonicalize: %w", err)
	}
	return jcs, nil
}

func verifyPayloadHash(payload []byte, algorithm, expectedHex string) error {
	if algorithm != "sha256" {
		return fmt.Errorf("unsupported payloadHash algorithm %q", algorithm)
	}
	h := sha256.Sum256(payload)
	got := fmt.Sprintf("%x", h)
	if got != expectedHex {
		return fmt.Errorf("payloadHash mismatch: %s != %s", got, expectedHex)
	}
	return nil
}

func (s *RekorV1Service) verifyLogEntrySignature(payload []byte, body *rekorBody) error {
	if len(body.Spec.Signatures) == 0 {
		return fmt.Errorf("no signatures in Rekor body")
	}
	sig, err := base64.StdEncoding.DecodeString(body.Spec.Signatures[0].Signature)
	if err != nil {
		return fmt.Errorf("decode log entry signature: %w", err)
	}
	pae := utils.DSSEPAE(DSSEPayloadType, payload)
	h := sha256.Sum256(pae)
	if !ecdsa.VerifyASN1(s.logEntryPubKey, h[:], sig) {
		return fmt.Errorf("log entry signature verification failed")
	}
	return nil
}

// verifyInclusionProof verifies the RFC 6962 Merkle inclusion proof for a Rekor entry
// using the audited implementation from github.com/transparency-dev/merkle.
func (s *RekorV1Service) verifyInclusionProof(entry *RekorEntry) error {
	proof := entry.Verification.InclusionProof

	if proof.TreeSize <= 0 {
		return fmt.Errorf("invalid tree size: %d", proof.TreeSize)
	}
	if proof.LogIndex < 0 || proof.LogIndex >= proof.TreeSize {
		return fmt.Errorf("log index %d out of range [0, %d)", proof.LogIndex, proof.TreeSize)
	}

	raw, err := base64.StdEncoding.DecodeString(entry.Body)
	if err != nil {
		return fmt.Errorf("decode entry body: %w", err)
	}
	leafHash := rfc6962.DefaultHasher.HashLeaf(raw)

	hashes := make([][]byte, len(proof.Hashes))
	for i, hx := range proof.Hashes {
		hashes[i], err = hex.DecodeString(hx)
		if err != nil {
			return fmt.Errorf("decode hash[%d]: %w", i, err)
		}
	}

	rootHash, err := hex.DecodeString(proof.RootHash)
	if err != nil {
		return fmt.Errorf("decode root hash: %w", err)
	}

	return merkleproof.VerifyInclusion(rfc6962.DefaultHasher,
		uint64(proof.LogIndex), uint64(proof.TreeSize), leafHash, hashes, rootHash)
}

// VerifyCheckpoint verifies the signed checkpoint in the inclusion proof.
func (s *RekorV1Service) verifyCheckpoint(proof *InclusionProof) error {
	checkpoint := proof.Checkpoint

	parts := strings.SplitN(checkpoint, "\n\u2014 ", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid checkpoint format")
	}
	noteBody := parts[0]

	sigLine := strings.TrimSuffix(parts[1], "\n")
	sigParts := strings.SplitN(sigLine, " ", 2)
	if len(sigParts) != 2 {
		return fmt.Errorf("invalid checkpoint signature line")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigParts[1])
	if err != nil {
		return fmt.Errorf("decode checkpoint signature: %w", err)
	}

	if len(sigBytes) < 5 {
		return fmt.Errorf("checkpoint signature too short")
	}
	rawSig := sigBytes[4:]

	noteHash := sha256.Sum256([]byte(noteBody))
	if !ecdsa.VerifyASN1(s.rekorV1PubKey, noteHash[:], rawSig) {
		return fmt.Errorf("checkpoint signature verification failed")
	}

	lines := strings.Split(strings.TrimRight(parts[0], "\n"), "\n")
	if len(lines) < 3 {
		return fmt.Errorf("checkpoint note body too short")
	}
	checkpointTreeSize, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil {
		return fmt.Errorf("parse checkpoint tree size: %w", err)
	}
	if checkpointTreeSize != proof.TreeSize {
		return fmt.Errorf("checkpoint tree size mismatch: checkpoint=%d proof=%d", checkpointTreeSize, proof.TreeSize)
	}
	cpRoot, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil {
		return fmt.Errorf("decode checkpoint root hash: %w", err)
	}
	proofRoot, err := hex.DecodeString(proof.RootHash)
	if err != nil {
		return fmt.Errorf("decode proof root hash: %w", err)
	}
	if !bytes.Equal(cpRoot, proofRoot) {
		return fmt.Errorf("checkpoint root hash mismatch")
	}
	return nil
}

// VerifySET verifies the Signed Entry Timestamp (SET) for a Rekor entry.
func (s *RekorV1Service) verifySET(entry *RekorEntry) error {
	payload := struct {
		Body           string `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogID          string `json:"logID"`
		LogIndex       int64  `json:"logIndex"`
	}{
		Body:           entry.Body,
		IntegratedTime: entry.IntegratedTime,
		LogID:          entry.LogID,
		LogIndex:       entry.LogIndex,
	}

	canonical, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal SET payload: %w", err)
	}

	sig, err := base64.StdEncoding.DecodeString(entry.Verification.SignedEntryTimestamp)
	if err != nil {
		return fmt.Errorf("decode SET signature: %w", err)
	}

	h := sha256.Sum256(canonical)
	if !ecdsa.VerifyASN1(s.rekorV1PubKey, h[:], sig) {
		return fmt.Errorf("SET signature verification failed")
	}
	return nil
}

func publicKeyID(key *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// PublicKeysEqual compares two PEM-encoded ECDSA public keys by canonical DER.
func PublicKeysEqual(left, right string) (bool, error) {
	leftKey, err := utils.ParseECDSAPubKeyFromPEM(left)
	if err != nil {
		return false, fmt.Errorf("parse first public key: %w", err)
	}
	rightKey, err := utils.ParseECDSAPubKeyFromPEM(right)
	if err != nil {
		return false, fmt.Errorf("parse second public key: %w", err)
	}
	return publicKeysEqual(leftKey, rightKey)
}

func publicKeysEqual(left, right *ecdsa.PublicKey) (bool, error) {
	leftID, err := publicKeyID(left)
	if err != nil {
		return false, err
	}
	rightID, err := publicKeyID(right)
	if err != nil {
		return false, err
	}
	return leftID == rightID, nil
}
