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
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"io"
	"strconv"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/tdx"
	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
)

type attestationVerification struct {
	TEEType             string
	QuoteQVResult       string
	DebugEnabled        bool
	ServerPublicKeyHash string
	QuoteReportData     string
	RTMRComparisons     []rtmrComparison
	EventCount          int
	Measurements        []string
}

type tdxEvidenceVerification struct {
	QuoteResult         *tdx.VerificationResult
	DebugEnabled        bool
	ServerPublicKeyHash string
	QuoteReportData     string
	EventLog            eventLogReplay
}

type eventLogReplay struct {
	EventCount     int
	RTMRComparison []rtmrComparison
}

type rtmrComparison struct {
	Index    int
	Quote    string
	Replayed string
}

func runAttestation(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "verify" {
		return fmt.Errorf("expected attestation verify")
	}

	fs := flag.NewFlagSet("attestation verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	reportPath := fs.String("report", "", "report JSONL path")
	requestID := fs.String("request-id", "", "request ID")
	pccsURL := fs.String("pccs-url", "", "Intel PCS or compatible PCCS URL for TDX quote collateral retrieval")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional argument: %s", fs.Arg(0))
	}

	if *reportPath == "" {
		return fmt.Errorf("--report is required")
	}

	rec, err := loadReportRecord(*reportPath, *requestID)
	if err != nil {
		return err
	}
	bundle, err := attestationBundleFromRecord(*reportPath, rec)
	if err != nil {
		return err
	}

	result, err := verifyAttestationBundle(*bundle, *pccsURL)
	if err != nil {
		return err
	}

	printAttestationVerification(out, auditInput{Label: "Request ID", Value: rec.RequestID}, result)
	return nil
}

func verifyAttestationBundle(bundle attestation.AttestationBundle, pccsURL string) (*attestationVerification, error) {
	if bundle.ServerPublicKey == "" {
		return nil, fmt.Errorf("missing server_public_key in attestation bundle")
	}
	if len(bundle.Evidence) == 0 {
		return nil, fmt.Errorf("missing evidence in attestation bundle")
	}
	if strings.ToUpper(bundle.TEEType) != "TDX" {
		return nil, fmt.Errorf("unsupported TEE type: %s", bundle.TEEType)
	}
	tdxResult, err := verifyTDXEvidence(bundle.Evidence, bundle.ServerPublicKey, pccsURL)
	if err != nil {
		return nil, fmt.Errorf("TEE verification failed: %w", err)
	}

	if bundle.Transparency == nil {
		return nil, fmt.Errorf("missing transparency data in attestation bundle")
	}
	if err := transparency.VerifyTEEMeasurements(
		&bundle.Transparency.ReleaseManifest,
		bundle.Evidence,
		bundle.TEEType,
	); err != nil {
		return nil, fmt.Errorf("TEE measurement cross-validation failed: %w", err)
	}

	return &attestationVerification{
		TEEType:             bundle.TEEType,
		QuoteQVResult:       fmt.Sprintf("0x%x", tdxResult.QuoteResult.QvResult),
		DebugEnabled:        tdxResult.DebugEnabled,
		ServerPublicKeyHash: tdxResult.ServerPublicKeyHash,
		QuoteReportData:     tdxResult.QuoteReportData,
		RTMRComparisons:     tdxResult.EventLog.RTMRComparison,
		EventCount:          tdxResult.EventLog.EventCount,
		Measurements:        sortedMeasurementNames(&bundle.Transparency.ReleaseManifest),
	}, nil
}

func printAttestationVerification(out io.Writer, input auditInput, result *attestationVerification) {
	printAuditInput(out, input)
	fmt.Fprintf(out, "TEE type: %s\n", result.TEEType)
	fmt.Fprintln(out, "Checks:")
	fmt.Fprintln(out, "[*] TDX quote verify: PASS")
	fmt.Fprintln(out, "  verifier: tdx_quote_verifier")
	fmt.Fprintf(out, "  qv result: %s\n", result.QuoteQVResult)
	fmt.Fprintf(out, "  debug enabled: %t\n", result.DebugEnabled)
	fmt.Fprintln(out, "[*] Report data binding check: PASS")
	fmt.Fprintln(out, "  binding: quote.reportdata == hex(sha256(server_public_key))")
	fmt.Fprintf(out, "  computed server public key hash: %s\n", result.ServerPublicKeyHash)
	fmt.Fprintf(out, "  quote reportdata: %s\n", result.QuoteReportData)
	fmt.Fprintln(out, "[*] Eventlog replay verify: PASS")
	fmt.Fprintln(out, "  replay: RTMR = SHA384(previous RTMR || event digest)")
	fmt.Fprintf(out, "  events replayed: %d\n", result.EventCount)
	for _, comparison := range result.RTMRComparisons {
		fmt.Fprintf(out, "  RTMR%d:\n", comparison.Index)
		fmt.Fprintf(out, "    quote:    %s\n", comparison.Quote)
		fmt.Fprintf(out, "    replayed: %s\n", comparison.Replayed)
	}
	fmt.Fprintln(out, "[*] Release manifest measurement check: PASS")
	fmt.Fprintf(out, "  measurements: %s\n", strings.Join(result.Measurements, ", "))
	fmt.Fprintln(out, "Attestation verify: PASS")
}

func verifyTDXEvidence(evidence json.RawMessage, serverPubKeyPEM, pccsURL string) (*tdxEvidenceVerification, error) {
	tdxEvidence, parsedQuote, quoteBytes, err := parseTDXEvidence(evidence)
	if err != nil {
		return nil, err
	}
	verifyResult, err := verifyTDXQuote(quoteBytes, pccsURL)
	if err != nil {
		return nil, fmt.Errorf("failed to verify TDX quote: %w", err)
	}
	debugEnabled, err := validateTDXDebugDisabled(parsedQuote)
	if err != nil {
		return nil, fmt.Errorf("TDX debug mode validation failed: %w", err)
	}
	serverPublicKeyHash, quoteReportData, err := validateTDXReportData(parsedQuote, serverPubKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("report data validation failed: %w", err)
	}
	if tdxEvidence.CCEventLog == "" {
		return nil, fmt.Errorf("eventlog is required but not present in TDX evidence")
	}
	eventLog, err := base64.StdEncoding.DecodeString(tdxEvidence.CCEventLog)
	if err != nil {
		return nil, fmt.Errorf("failed to decode eventlog: %w", err)
	}
	replayResult, err := replayTDXEventLog(parsedQuote, eventLog)
	if err != nil {
		return nil, err
	}
	return &tdxEvidenceVerification{
		QuoteResult:         verifyResult,
		DebugEnabled:        debugEnabled,
		ServerPublicKeyHash: serverPublicKeyHash,
		QuoteReportData:     quoteReportData,
		EventLog:            replayResult,
	}, nil
}

func parseTDXEvidence(evidence json.RawMessage) (*attestation.TdxEvidence, *tdx.TdxEcdsaQuote, []byte, error) {
	var tdxEvidence attestation.TdxEvidence
	if err := json.Unmarshal(evidence, &tdxEvidence); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to parse TDX evidence: %w", err)
	}
	if tdxEvidence.Quote == "" {
		return nil, nil, nil, fmt.Errorf("missing quote in TDX evidence")
	}
	quoteBytes, err := base64.StdEncoding.DecodeString(tdxEvidence.Quote)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to decode TDX quote: %w", err)
	}
	parsedQuote, err := tdx.ParseQuote(quoteBytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to parse TDX quote: %w", err)
	}
	return &tdxEvidence, parsedQuote, quoteBytes, nil
}

func verifyTDXQuote(quoteBytes []byte, pccsURL string) (*tdx.VerificationResult, error) {
	verifier := tdx.NewQuoteVerifier(pccsURL)
	verifyResult, errType := verifier.VerifyQuote(quoteBytes)
	if errType != tdx.SGX_QL_SUCCESS {
		return nil, fmt.Errorf("quote verification failed: %v", errType)
	}
	if verifyResult == nil {
		return nil, fmt.Errorf("quote verification returned nil result")
	}

	unacceptableResults := []tdx.QvResultType{
		tdx.SGX_QL_QV_RESULT_INVALID_SIGNATURE,
		tdx.SGX_QL_QV_RESULT_REVOKED,
		tdx.SGX_QL_QV_RESULT_UNSPECIFIED,
	}
	for _, unacceptable := range unacceptableResults {
		if verifyResult.QvResult == unacceptable {
			return nil, fmt.Errorf("quote verification failed with QV result: 0x%x", verifyResult.QvResult)
		}
	}
	return verifyResult, nil
}

func validateTDXDebugDisabled(parsedQuote *tdx.TdxEcdsaQuote) (bool, error) {
	var tdAttributes []byte
	switch report := parsedQuote.Report.(type) {
	case tdx.TdReport10:
		tdAttributes = report.TdAttributes[:]
	case tdx.TdReport15:
		tdAttributes = report.TdAttributes[:]
	default:
		return false, fmt.Errorf("unsupported report type for TD attributes: %T", report)
	}

	tdAttributesHex := fmt.Sprintf("%x", tdAttributes)
	debugEnabled := debugFromTDAttributesHex(tdAttributesHex)
	if debugEnabled {
		return true, fmt.Errorf("TDX debug mode is enabled")
	}
	return false, nil
}

func validateTDXReportData(parsedQuote *tdx.TdxEcdsaQuote, expectedServerPubKeyPEM string) (string, string, error) {
	expectedPubKeyHash := sha256.Sum256([]byte(expectedServerPubKeyPEM))

	var reportData []byte
	switch report := parsedQuote.Report.(type) {
	case tdx.EnclaveReportBody:
		reportData = report.ReportData[:]
	case tdx.TdReport10:
		reportData = report.ReportData[:]
	case tdx.TdReport15:
		reportData = report.ReportData[:]
	default:
		return "", "", fmt.Errorf("unsupported report type: %T", report)
	}

	if len(reportData) != 64 {
		return "", "", fmt.Errorf("invalid report data length: expected 64 bytes, got %d", len(reportData))
	}

	hashHex := fmt.Sprintf("%x", expectedPubKeyHash)
	if !bytes.Equal(reportData[:64], []byte(hashHex)) {
		return "", "", fmt.Errorf("quote report data mismatch: public key hash does not match")
	}
	return hashHex, string(reportData[:64]), nil
}

func replayTDXEventLog(parsedQuote *tdx.TdxEcdsaQuote, eventLogData []byte) (eventLogReplay, error) {
	tdEventLog, err := tdx.NewTDEventLog(eventLogData)
	if err != nil {
		return eventLogReplay{}, fmt.Errorf("failed to parse eventlog: %w", err)
	}
	replayedRTMRs, err := tdEventLog.Replay()
	if err != nil {
		return eventLogReplay{}, fmt.Errorf("eventlog replay failed: %w", err)
	}

	quoteRTMRs, err := extractQuoteRTMRs(parsedQuote)
	if err != nil {
		return eventLogReplay{}, err
	}

	var mismatchedRTMRs []int
	comparisons := make([]rtmrComparison, 0, len(quoteRTMRs))
	for i := 0; i < 4; i++ {
		if !bytes.Equal(quoteRTMRs[i][:], replayedRTMRs[i][:]) {
			mismatchedRTMRs = append(mismatchedRTMRs, i)
		}
		comparisons = append(comparisons, rtmrComparison{
			Index:    i,
			Quote:    fmt.Sprintf("%x", quoteRTMRs[i]),
			Replayed: fmt.Sprintf("%x", replayedRTMRs[i]),
		})
	}
	if len(mismatchedRTMRs) > 0 {
		return eventLogReplay{}, fmt.Errorf("RTMR mismatch: RTMRs %v do not match between Quote and EventLog", mismatchedRTMRs)
	}
	return eventLogReplay{
		EventCount:     len(tdEventLog.Entries),
		RTMRComparison: comparisons,
	}, nil
}

func extractQuoteRTMRs(parsedQuote *tdx.TdxEcdsaQuote) ([4][48]byte, error) {
	var quoteRTMRs [4][48]byte
	switch report := parsedQuote.Report.(type) {
	case tdx.TdReport10:
		copy(quoteRTMRs[0][:], report.Rtmr0[:])
		copy(quoteRTMRs[1][:], report.Rtmr1[:])
		copy(quoteRTMRs[2][:], report.Rtmr2[:])
		copy(quoteRTMRs[3][:], report.Rtmr3[:])
	case tdx.TdReport15:
		copy(quoteRTMRs[0][:], report.Rtmr0[:])
		copy(quoteRTMRs[1][:], report.Rtmr1[:])
		copy(quoteRTMRs[2][:], report.Rtmr2[:])
		copy(quoteRTMRs[3][:], report.Rtmr3[:])
	default:
		return quoteRTMRs, fmt.Errorf("unsupported report type for RTMR comparison: %T", report)
	}
	return quoteRTMRs, nil
}

func attestationBundleDetails(bundle attestation.AttestationBundle) ([]byte, error) {
	if strings.ToUpper(bundle.TEEType) != "TDX" {
		return nil, fmt.Errorf("unsupported TEE type: %s", bundle.TEEType)
	}
	_, parsedQuote, _, err := parseTDXEvidence(bundle.Evidence)
	if err != nil {
		return nil, err
	}

	var details map[string]any
	switch r := parsedQuote.Report.(type) {
	case tdx.TdReport10:
		tdAttr := fmt.Sprintf("%x", r.TdAttributes[:])
		details = map[string]any{
			"mrtd":          fmt.Sprintf("%x", r.MrTd[:]),
			"rtmr":          []string{fmt.Sprintf("%x", r.Rtmr0[:]), fmt.Sprintf("%x", r.Rtmr1[:]), fmt.Sprintf("%x", r.Rtmr2[:]), fmt.Sprintf("%x", r.Rtmr3[:])},
			"td_attributes": tdAttr,
			"debug_enabled": debugFromTDAttributesHex(tdAttr),
		}
	case tdx.TdReport15:
		tdAttr := fmt.Sprintf("%x", r.TdAttributes[:])
		details = map[string]any{
			"mrtd":          fmt.Sprintf("%x", r.MrTd[:]),
			"rtmr":          []string{fmt.Sprintf("%x", r.Rtmr0[:]), fmt.Sprintf("%x", r.Rtmr1[:]), fmt.Sprintf("%x", r.Rtmr2[:]), fmt.Sprintf("%x", r.Rtmr3[:])},
			"td_attributes": tdAttr,
			"debug_enabled": debugFromTDAttributesHex(tdAttr),
		}
	default:
		details = map[string]any{}
	}
	return json.Marshal(details)
}

func debugFromTDAttributesHex(tdAttributesHex string) bool {
	if len(tdAttributesHex) >= 2 {
		if b, err := strconv.ParseUint(tdAttributesHex[:2], 16, 8); err == nil {
			return (b & 0x01) != 0
		}
	}
	return false
}
