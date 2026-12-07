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

package anthropic

import (
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// anthropicErrorType applies the CMaaS/ModelStudio compatibility contract used
// by the Anthropic endpoint. Explicit backend codes win; otherwise stable
// local codes are derived from the HTTP status.

func anthropicErrorType(status int, explicit string) string {
	if explicit != "" {
		return explicit
	}
	switch status {
	case http.StatusUnauthorized:
		return "InvalidApiKey"
	case http.StatusRequestEntityTooLarge:
		return "BadRequest.TooLarge"
	}
	if status >= http.StatusBadRequest && status < http.StatusInternalServerError {
		return "InvalidParameter"
	}
	return "api_error"
}

// writeAnthropicError writes an Anthropic error envelope. Pass errType="" to
// derive a stable local code from the HTTP status. The id and request_id sit at
// the top level so logs and responses share one correlation id.
func writeAnthropicError(w http.ResponseWriter, status int, errType, msg, requestID string) {
	errType = anthropicErrorType(status, errType)
	if requestID == "" {
		requestID = uuid.New().String()
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{
		"type":       "error",
		"error":      map[string]any{"type": errType, "message": msg},
		"id":         "msg_" + requestID,
		"request_id": requestID,
	})
}

// writeSDKError maps an SDK/transport error onto an Anthropic error envelope,
// mirroring openai-proxy's writeSDKError. ValidationError -> 400; APIError ->
// its own status code; everything else -> 500 api_error.
func writeSDKError(w http.ResponseWriter, err error, requestID string) {
	status, errType, message, gatewayID := anthropicSDKErrorDetails(err, "")
	if gatewayID != "" {
		w.Header()["x-request-id"] = []string{gatewayID}
		requestID = gatewayID
	}
	writeAnthropicError(w, status, errType, message, requestID)
}

func anthropicSDKErrorDetails(err error, requestID string) (int, string, string, string) {
	if gatewayRequestID := sdk.RequestIDFromError(err); gatewayRequestID != "" {
		requestID = gatewayRequestID
	}
	var valErr *sdk.ValidationError
	if errors.As(err, &valErr) {
		return http.StatusBadRequest, "InvalidParameter", valErr.Message, requestID
	}
	var apiErr *sdk.APIError
	if errors.As(err, &apiErr) {
		status := apiErr.StatusCode
		if status == 0 {
			status = http.StatusInternalServerError
		}
		return status, anthropicErrorType(status, apiErr.Code), apiErr.Message, requestID
	}
	return http.StatusInternalServerError, "api_error", "inference error: " + err.Error(), requestID
}
