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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
)

type stubTransparencyVerifier struct {
	verifyErr error
	calls     int
	url       string
}

func (s *stubTransparencyVerifier) Type() transparency.LogType {
	return transparency.LogTypeRekorV1
}

func (s *stubTransparencyVerifier) URL() string {
	return s.url
}

func (s *stubTransparencyVerifier) VerifyLogEntry(*transparency.ReleaseManifest, *transparency.LogEntry) error {
	s.calls++
	return s.verifyErr
}

// TestNewTransparencyServicesUsesDefault verifies an empty option recognizes both built-in Rekor trust baselines.
func TestNewTransparencyServicesUsesDefault(t *testing.T) {
	services, err := newTransparencyServices(&Options{})
	require.NoError(t, err)
	require.Len(t, services, 2)
	sigstoreID := transparencyServiceID{
		logType: transparency.LogTypeRekorV1,
		url:     transparency.SigstoreRekorV1LogURL,
	}
	openAnolisID := transparencyServiceID{
		logType: transparency.LogTypeRekorV1,
		url:     transparency.OpenAnolisRekorV1LogURL,
	}
	assert.Equal(t, transparency.SigstoreRekorV1LogURL, services[sigstoreID].URL())
	assert.Equal(t, transparency.OpenAnolisRekorV1LogURL, services[openAnolisID].URL())
}

// TestNewTransparencyServicesSupportsMultipleLogs verifies independently trusted Rekor instances can be configured.
func TestNewTransparencyServicesSupportsMultipleLogs(t *testing.T) {
	services, err := newTransparencyServices(&Options{
		TransparencyLogs: []TransparencyLogConfig{
			{Type: transparency.LogTypeRekorV1, Config: &transparency.RekorV1ServiceConfig{LogURL: "https://rekor-1.test"}},
			{Type: transparency.LogTypeRekorV1, Config: &transparency.RekorV1ServiceConfig{LogURL: "https://rekor-2.test"}},
		},
	})
	require.NoError(t, err)
	assert.Len(t, services, 2)
}

// TestNewTransparencyServicesRejectsDuplicateURL verifies one URL cannot have ambiguous trust configuration.
func TestNewTransparencyServicesRejectsDuplicateURL(t *testing.T) {
	_, err := newTransparencyServices(&Options{
		TransparencyLogs: []TransparencyLogConfig{
			{Type: transparency.LogTypeRekorV1, Config: &transparency.RekorV1ServiceConfig{LogURL: "https://rekor.test"}},
			{Type: transparency.LogTypeRekorV1, Config: &transparency.RekorV1ServiceConfig{LogURL: "https://rekor.test"}},
		},
	})
	assert.ErrorContains(t, err, "duplicate type")
}

// TestNewTransparencyServicesNormalizesURL verifies trailing slashes do not create distinct trust configurations.
func TestNewTransparencyServicesNormalizesURL(t *testing.T) {
	_, err := newTransparencyServices(&Options{
		TransparencyLogs: []TransparencyLogConfig{
			{Type: transparency.LogTypeRekorV1, Config: &transparency.RekorV1ServiceConfig{LogURL: "https://rekor.test"}},
			{Type: transparency.LogTypeRekorV1, Config: &transparency.RekorV1ServiceConfig{LogURL: "https://rekor.test/"}},
		},
	})
	assert.ErrorContains(t, err, "duplicate type")
}

// TestVerifyTransparencyLogEntriesRequiresKnownSuccess verifies all unknown entries cannot satisfy verification.
func TestVerifyTransparencyLogEntriesRequiresKnownSuccess(t *testing.T) {
	client := &Client{}
	err := client.verifyTransparencyLogEntries(&transparency.ReleaseManifest{}, []transparency.LogEntry{{
		Type: "future-log",
	}})
	assert.ErrorContains(t, err, "no supported transparency log entries verified")
}

// TestVerifyTransparencyLogEntriesSkipsUnknownAndAcceptsKnownSuccess verifies one recognized successful log is sufficient.
func TestVerifyTransparencyLogEntriesSkipsUnknownAndAcceptsKnownSuccess(t *testing.T) {
	verifier := &stubTransparencyVerifier{url: "https://rekor.test"}
	client := &Client{transparencyServices: map[transparencyServiceID]transparency.TranslogService{
		{logType: transparency.LogTypeRekorV1, url: "https://rekor.test"}: verifier,
	}}
	err := client.verifyTransparencyLogEntries(&transparency.ReleaseManifest{}, []transparency.LogEntry{
		{Type: "future-log", URL: "https://future.test"},
		{Type: string(transparency.LogTypeRekorV1), URL: "https://unconfigured.test"},
		{
			Type:          string(transparency.LogTypeRekorV1),
			URL:           "https://rekor.test",
			EntryVerifier: &transparency.VerificationMaterial{Type: "future-verifier"},
		},
		{Type: string(transparency.LogTypeRekorV1), URL: "https://rekor.test/"},
	})
	require.NoError(t, err)
	assert.Equal(t, 1, verifier.calls)
}

// TestVerifyTransparencyLogEntriesFailsOnRecognizedFailure verifies a configured known log failure fails the complete verification.
func TestVerifyTransparencyLogEntriesFailsOnRecognizedFailure(t *testing.T) {
	verifier := &stubTransparencyVerifier{verifyErr: assert.AnError, url: "https://rekor.test"}
	client := &Client{transparencyServices: map[transparencyServiceID]transparency.TranslogService{
		{logType: transparency.LogTypeRekorV1, url: "https://rekor.test"}: verifier,
	}}
	err := client.verifyTransparencyLogEntries(&transparency.ReleaseManifest{}, []transparency.LogEntry{{
		Type: string(transparency.LogTypeRekorV1),
		URL:  "https://rekor.test",
	}})
	assert.ErrorIs(t, err, assert.AnError)
}

// TestVerifyTransparencyLogEntriesAcceptsOneKnownSuccess verifies recognized log failures are aggregated with OR semantics.
func TestVerifyTransparencyLogEntriesAcceptsOneKnownSuccess(t *testing.T) {
	failed := &stubTransparencyVerifier{verifyErr: assert.AnError, url: "https://rekor-1.test"}
	succeeded := &stubTransparencyVerifier{url: "https://rekor-2.test"}
	client := &Client{transparencyServices: map[transparencyServiceID]transparency.TranslogService{
		{logType: transparency.LogTypeRekorV1, url: failed.url}:    failed,
		{logType: transparency.LogTypeRekorV1, url: succeeded.url}: succeeded,
	}}
	err := client.verifyTransparencyLogEntries(&transparency.ReleaseManifest{}, []transparency.LogEntry{
		{Type: string(transparency.LogTypeRekorV1), URL: failed.url},
		{Type: string(transparency.LogTypeRekorV1), URL: succeeded.url},
	})
	require.NoError(t, err)
	assert.Equal(t, 1, failed.calls)
	assert.Equal(t, 1, succeeded.calls)
}
