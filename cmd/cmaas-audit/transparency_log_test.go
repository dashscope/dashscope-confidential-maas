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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/pkg/attestation"
	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
)

// TestFetchRekorPublicKeyUsesCheckpointTreeID verifies audit key lookup is scoped to the signed checkpoint shard.
func TestFetchRekorPublicKeyUsesCheckpointTreeID(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	publicKeyPEM, err := utils.ConvertECDSAPubKeyToPEM(&key.PublicKey)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/log/publicKey", r.URL.Path)
		assert.Equal(t, "tree-123", r.URL.Query().Get("treeID"))
		_, writeErr := w.Write([]byte(publicKeyPEM))
		assert.NoError(t, writeErr)
	}))
	defer server.Close()

	actual, err := fetchRekorPublicKey(context.Background(), server.URL, "tree-123")
	require.NoError(t, err)
	assert.Equal(t, strings.TrimSpace(publicKeyPEM), actual)
}

// TestWarnOnRotatedAuditEntryKeyLogsWarning verifies a response entry key is compared with the local audit baseline.
func TestWarnOnRotatedAuditEntryKeyLogsWarning(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })

	warnOnRotatedAuditEntryKey(&transparency.LogEntry{
		URL: "https://rekor.test",
		EntryVerifier: &transparency.VerificationMaterial{
			Type:    transparency.VerificationMaterialTypePublicKey,
			Content: "invalid-key",
		},
	}, "")

	assert.Contains(t, output.String(), "[WARN]")
	assert.Contains(t, output.String(), "refresh trusted key material")
}

func TestVerifyTransparencyLogEntriesSkipsUntrustedURLBeforeNetwork(t *testing.T) {
	// A report-provided URL outside the explicit trust set must not trigger an HTTP request.
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	defer server.Close()

	data := &attestation.TransparencyData{
		LogEntries: []transparency.LogEntry{{
			Type:  string(transparency.LogTypeRekorV1),
			URL:   server.URL,
			Entry: json.RawMessage(`{}`),
		}},
	}
	_, err := verifyTransparencyLogEntries(
		context.Background(),
		data,
		"",
		"",
		map[string]struct{}{transparency.SigstoreRekorV1LogURL: {}},
	)

	assert.ErrorContains(t, err, "no supported transparency log entries verified")
	assert.False(t, called)
}

func TestRekorHTTPClientDoesNotFollowRedirects(t *testing.T) {
	// A trusted Rekor URL must not redirect audit requests to an untrusted target.
	targetCalled := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetCalled = true
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirect.Close()

	_, err := fetchRekorPublicKey(context.Background(), redirect.URL, "tree")
	assert.ErrorContains(t, err, "HTTP 302")
	assert.False(t, targetCalled)
}
