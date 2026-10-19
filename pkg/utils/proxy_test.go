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

package utils

import (
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHTTPProxyEnvironment checks default environment routing in a fresh process,
// because net/http caches environment proxy settings on first use.
func TestHTTPProxyEnvironment(t *testing.T) {
	if os.Getenv("CMAAS_TEST_PROXY_ENV") != "1" {
		t.Setenv("CMAAS_TEST_PROXY_ENV", "1")
		t.Setenv("HTTPS_PROXY", "http://secure-proxy.example:3128")
		t.Setenv("HTTP_PROXY", "http://plain-proxy.example:3128")
		t.Setenv("NO_PROXY", ".internal")
		output, err := exec.Command(os.Args[0], "-test.run=^TestHTTPProxyEnvironment$").CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	client, err := NewHTTPClientWithProxy("", time.Second)
	require.NoError(t, err)
	require.Nil(t, client.Transport)
	for target, expected := range map[string]string{
		"https://gateway.example":  "http://secure-proxy.example:3128",
		"http://gateway.example":   "http://plain-proxy.example:3128",
		"https://service.internal": "",
	} {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		require.NoError(t, err)
		proxyURL, err := http.DefaultTransport.(*http.Transport).Proxy(req)
		require.NoError(t, err)
		if expected == "" {
			assert.Nil(t, proxyURL)
		} else {
			require.NotNil(t, proxyURL)
			assert.Equal(t, expected, proxyURL.String())
		}
	}
}

// TestHTTPProxyValidation rejects invalid configuration without exposing credentials.
func TestHTTPProxyValidation(t *testing.T) {
	for _, raw := range []string{
		" ", "proxy.example:3128", "//proxy.example", "socks5://proxy.example",
		"http://", "http://user:secret@", "http://user:secret@%zz",
		"http://proxy.example:abc", "http://proxy.example:", "http://proxy.example:0",
		"http://proxy.example:65536", "http://proxy.example/path",
		"http://proxy.example?secret=value", "http://proxy.example?", "http://proxy.example#secret",
	} {
		client, err := NewHTTPClientWithProxy(raw, time.Second)
		require.Error(t, err)
		assert.Nil(t, client)
		assert.ErrorContains(t, err, "ProxyURL")
		assert.NotContains(t, err.Error(), "secret")
	}
}

// TestHTTPProxyTransportPreservesDefaults verifies explicit proxies are isolated and empty options retain defaults.
func TestHTTPProxyTransportPreservesDefaults(t *testing.T) {
	defaultClient, err := NewHTTPClientWithProxy("", time.Second)
	require.NoError(t, err)
	assert.Nil(t, defaultClient.Transport)
	assert.Equal(t, time.Second, defaultClient.Timeout)

	t.Setenv("NO_PROXY", "*")
	for _, raw := range []string{"http://user:secret@proxy.example:3128", "https://proxy.example", "http://[::1]:3128/"} {
		client, err := NewHTTPClientWithProxy(raw, time.Minute)
		require.NoError(t, err)
		transport := client.Transport.(*http.Transport)
		defer transport.CloseIdleConnections()
		assert.NotSame(t, http.DefaultTransport, transport)
		req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		proxyURL, err := transport.Proxy(req)
		require.NoError(t, err)
		assert.Equal(t, raw, proxyURL.String())
		assert.Equal(t, time.Minute, client.Timeout)
	}
}

type proxyTestRoundTripper struct{}

func (proxyTestRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	panic("unexpected network request")
}

// TestHTTPProxyCustomDefaultTransport verifies unsupported defaults fail clearly rather than panicking or ignoring the proxy.
func TestHTTPProxyCustomDefaultTransport(t *testing.T) {
	original := http.DefaultTransport
	http.DefaultTransport = proxyTestRoundTripper{}
	t.Cleanup(func() { http.DefaultTransport = original })
	client, err := NewHTTPClientWithProxy("", time.Second)
	require.NoError(t, err)
	assert.Nil(t, client.Transport)
	_, err = NewHTTPClientWithProxy("http://proxy.example", time.Second)
	assert.ErrorContains(t, err, "http.DefaultTransport")
}
