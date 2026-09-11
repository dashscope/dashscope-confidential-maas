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
	"errors"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMessageMarshalPreservesEmptyContent(t *testing.T) {
	raw, err := json.Marshal(Message{Role: "assistant", ToolCalls: []ToolCall{{Type: "function"}}})
	require.NoError(t, err)
	var wire map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &wire))
	content, ok := wire["content"]
	require.True(t, ok)
	assert.Equal(t, "", content)
}

// TestMessageMarshalPreservesEmptyTextContentPart verifies an empty text part retains its required text field.
func TestMessageMarshalPreservesEmptyTextContentPart(t *testing.T) {
	raw, err := json.Marshal(Message{
		Role:         "user",
		ContentParts: []ContentPart{{Type: "text", Text: ""}},
	})
	require.NoError(t, err)

	assert.JSONEq(t, `{"role":"user","content":[{"type":"text","text":""}]}`, string(raw))
}

// TestMessageMarshalOmitsTextFromImageContentPart verifies image parts do not gain an unrelated empty text field.
func TestMessageMarshalOmitsTextFromImageContentPart(t *testing.T) {
	raw, err := json.Marshal(Message{
		Role: "user",
		ContentParts: []ContentPart{{
			Type:     "image_url",
			ImageURL: &ImageURL{URL: "data:image/png;base64,aGVsbG8="},
		}},
	})
	require.NoError(t, err)

	assert.JSONEq(t, `{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8="}}]}`, string(raw))
}

func TestFunctionSchemaMarshalPreservesEmptyParameters(t *testing.T) {
	raw, err := json.Marshal(FunctionSchema{Name: "get_current_time", Parameters: map[string]interface{}{}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"get_current_time","parameters":{}}`, string(raw))
}

func TestAPIErrorImplementsErrorInterface(t *testing.T) {
	e := &APIError{StatusCode: 400, Message: "bad"}
	var err error = e
	assert.Equal(t, "bad", err.Error())
	var typed *APIError
	require.True(t, errors.As(err, &typed))
	assert.Equal(t, 400, typed.StatusCode)
}

// TestAPIErrorIncludesRequestID verifies gateway request ids are visible in CLI errors.
func TestAPIErrorIncludesRequestID(t *testing.T) {
	e := &APIError{StatusCode: 500, Message: "Receive batching backend response failed!", RequestID: "req-123"}
	var err error = e

	assert.Equal(t, "Receive batching backend response failed! (request_id: req-123)", err.Error())
}

func TestRequestIDErrorPreservesUnderlyingError(t *testing.T) {
	underlying := errors.New("local verification failed")
	err := withRequestID(underlying, "gateway-request-001")

	require.Error(t, err)
	assert.Equal(t, "local verification failed", err.Error())
	assert.ErrorIs(t, err, underlying)
	assert.Equal(t, "gateway-request-001", RequestIDFromError(err))
}

func TestRequestIDFromAPIError(t *testing.T) {
	err := &APIError{RequestID: "gateway-request-002", Message: "gateway failed"}

	assert.Equal(t, "gateway-request-002", RequestIDFromError(err))
}

func TestValidationErrorImplementsErrorInterface(t *testing.T) {
	e := &ValidationError{Message: "messages are required"}
	var err error = e
	assert.Equal(t, "messages are required", err.Error())
	var typed *ValidationError
	require.True(t, errors.As(err, &typed))
}
