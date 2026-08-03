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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
