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

package proxy

import (
	"flag"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseConfigErrorClassification keeps parse errors distinct from help and startup validation.
func TestParseConfigErrorClassification(t *testing.T) {
	t.Setenv("DASHSCOPE_API_KEY", "")
	for _, mode := range []Mode{OpenAI, Anthropic, Combined} {
		t.Run(mode.command(), func(t *testing.T) {
			for _, args := range [][]string{{"--unknown"}, {"--max-concurrency=abc"}, {"--endpoint"}} {
				_, err := parseConfig(mode, args)
				assert.ErrorIs(t, err, ErrInvalidFlags)
			}
			_, err := parseConfig(mode, []string{"--help"})
			assert.ErrorIs(t, err, flag.ErrHelp)
			assert.NotErrorIs(t, err, ErrInvalidFlags)
			_, err = parseConfig(mode, nil)
			require.ErrorContains(t, err, "endpoint flag is required")
			assert.NotErrorIs(t, err, ErrInvalidFlags)
			_, err = parseConfig(mode, []string{"--endpoint", "https://example.invalid"})
			require.ErrorContains(t, err, "missing API key")
			assert.NotErrorIs(t, err, ErrInvalidFlags)
		})
	}
}

// TestParseModelNames covers comma lists, trimming, deduplication, and empty entries.
func TestParseModelNames(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"A", []string{"A"}},
		{" A, B,A ", []string{"A", "B"}},
		{"", nil}, {" ", nil}, {"A,", nil}, {",A", nil}, {"A,,B", nil},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := parseModelNames(tc.input)
			if tc.want == nil {
				require.ErrorContains(t, err, "empty model IDs")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestParseConfigModes keeps legacy flags on standalone commands and excludes them from the new command.
func TestParseConfigModes(t *testing.T) {
	t.Setenv("DASHSCOPE_API_KEY", "fixture-key")
	t.Setenv(debugEnv, "")
	t.Setenv(attestationFallbackEnv, "")
	for _, mode := range []Mode{OpenAI, Anthropic, Combined} {
		t.Run(mode.command(), func(t *testing.T) {
			c, err := parseConfig(mode, []string{"--endpoint", "https://example.invalid/api/v1/services"})
			require.NoError(t, err)
			assert.Equal(t, "127.0.0.1:8080", c.listen)
			assert.Equal(t, 8192, c.manager.SessionsPerModel)
			assert.Equal(t, 480*time.Second, c.manager.SessionTTL)
			assert.Equal(t, 12*time.Hour, c.manager.PubKeyCacheTTL)
			assert.Zero(t, c.maxConcurrency)
			assert.False(t, c.debug)
			assert.False(t, c.manager.AllowAttestationFallback)
			assert.False(t, c.manager.APIKeyPassthrough)
			assert.Equal(t, "fixture-key", c.manager.APIKey)
			for _, args := range [][]string{{"--model", "one"}, {"--served-model-name", "alias", "--model", "one"}, {"--workers", "3"}} {
				c, err = parseConfig(mode, append([]string{"--endpoint", "https://example.invalid"}, args...))
				if mode == Combined {
					require.ErrorContains(t, err, "flag provided but not defined")
				} else {
					require.NoError(t, err)
				}
			}
		})
	}
}

// TestParseConfigValidation verifies the shared parser preserves configuration errors and opt-in settings.
func TestParseConfigValidation(t *testing.T) {
	t.Setenv("DASHSCOPE_API_KEY", "")
	_, err := parseConfig(Combined, nil)
	require.EqualError(t, err, "endpoint flag is required")
	_, err = parseConfig(Combined, []string{"--endpoint", "https://example.invalid"})
	require.ErrorContains(t, err, "missing API key")
	t.Setenv(debugEnv, "true")
	t.Setenv(attestationFallbackEnv, "true")
	c, err := parseConfig(Combined, []string{"--endpoint", "https://example.invalid", "--api-key-passthrough", "--cache-ttl", "0", "--max-concurrency", "7", "--transparency-report-dir", "reports", "--no-prompt-in-transparency-report"})
	require.NoError(t, err)
	assert.True(t, c.manager.APIKeyPassthrough)
	assert.True(t, c.debug)
	assert.True(t, c.manager.AllowAttestationFallback)
	assert.Equal(t, time.Duration(-1), c.manager.PubKeyCacheTTL)
	assert.Equal(t, 7, c.maxConcurrency)
	assert.Equal(t, "reports", c.manager.TransparencyReportDir)
	assert.True(t, c.manager.NoPromptInTransparencyReport)
	for _, mode := range []Mode{OpenAI, Anthropic} {
		for _, tc := range []struct {
			args    []string
			message string
		}{
			{[]string{"--model", "one", "--model", "two"}, "--model may only be specified once"},
			{[]string{"--served-model-name", " "}, "--served-model-name must not be blank"},
			{[]string{"--served-model-name", "alias"}, "requires exactly one model"},
			{[]string{"--max-concurrency", "-1"}, "max-concurrency must not be negative"},
		} {
			_, err := parseConfig(mode, append([]string{"--endpoint", "https://example.invalid"}, tc.args...))
			require.ErrorContains(t, err, tc.message)
		}
	}
}

// TestParseConfigMultimodalEncryption verifies the image encryption switch across proxy commands.
func TestParseConfigMultimodalEncryption(t *testing.T) {
	t.Setenv("DASHSCOPE_API_KEY", "fixture-key")
	for _, mode := range []Mode{OpenAI, Anthropic, Combined} {
		t.Run(mode.command(), func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				args   []string
				legacy bool
			}{
				{name: "Default"},
				{name: "Legacy", args: []string{"--use-legacy-multimodal-encryption"}, legacy: true},
				{name: "V1", args: []string{"--use-legacy-multimodal-encryption=false"}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					c, err := parseConfig(mode, append([]string{"--endpoint", "https://example.invalid"}, tc.args...))
					require.NoError(t, err)
					assert.Equal(t, tc.legacy, c.manager.UseLegacyMultimodalEncryption)
				})
			}
		})
	}
}
