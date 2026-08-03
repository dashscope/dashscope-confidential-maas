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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/dashscope/dashscope-confidential-maas/sdk"

	"github.com/google/uuid"
)

// openAIErrorContract maps HTTP status to the stable OpenAI-compatible error
// type and the CMaaS/ModelStudio default code. An explicit backend code wins.
func openAIErrorContract(status int, explicitCode string) (string, string) {
	errType := "api_error"
	defaultCode := "internal_error"
	switch status {
	case http.StatusUnauthorized:
		errType = "authentication_error"
		defaultCode = "invalid_api_key"
	case http.StatusForbidden:
		errType = "permission_error"
		defaultCode = "permission_denied"
	case http.StatusRequestEntityTooLarge:
		errType = "invalid_request_error"
		defaultCode = "request_body_too_large"
	case http.StatusTooManyRequests:
		errType = "rate_limit_error"
		defaultCode = "rate_limit_exceeded"
	default:
		if status >= http.StatusBadRequest && status < http.StatusInternalServerError {
			errType = "invalid_request_error"
			defaultCode = "invalid_parameter_error"
		}
	}
	if explicitCode != "" {
		return errType, explicitCode
	}
	return errType, defaultCode
}

// writeOpenAIError writes an OpenAI-shaped, ModelStudio-compatible error
// envelope. requestID is the backend request id when available; pass "" to
// generate one.
func writeOpenAIError(w http.ResponseWriter, status int, message, code, requestID string) {
	resp := newOpenAIErrorResponse(status, message, code, requestID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func newOpenAIErrorResponse(status int, message, code, requestID string) openAIErrorResponse {
	errType, code := openAIErrorContract(status, code)
	if requestID == "" {
		requestID = uuid.New().String()
	}
	return openAIErrorResponse{
		Error: openAIError{
			Message: message,
			Type:    errType,
			Param:   nil,
			Code:    code,
		},
		ID:        "chatcmpl-" + requestID,
		RequestID: requestID,
	}
}

func writeOpenAIModelNotFoundError(w http.ResponseWriter, model string) {
	requestID := uuid.New().String()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(struct {
		Error     openAIError `json:"error"`
		RequestID string      `json:"request_id"`
	}{
		Error: openAIError{
			Message: fmt.Sprintf("The model `%s` does not exist or you do not have access to it.", model),
			Type:    "invalid_request_error",
			Param:   nil,
			Code:    "model_not_found",
		},
		RequestID: requestID,
	})
}

func sdkErrorContract(err error, requestID string) (int, string, string, string) {
	if gatewayRequestID := sdk.RequestIDFromError(err); gatewayRequestID != "" {
		requestID = gatewayRequestID
	}
	var valErr *sdk.ValidationError
	if errors.As(err, &valErr) {
		return http.StatusBadRequest, valErr.Message, "", requestID
	}
	var apiErr *sdk.APIError
	if errors.As(err, &apiErr) {
		status := apiErr.StatusCode
		if status == 0 {
			status = http.StatusInternalServerError
		}
		if apiErr.RequestID != "" {
			requestID = apiErr.RequestID
		}
		return status, apiErr.Message, apiErr.Code, requestID
	}
	return http.StatusInternalServerError, "inference error: " + err.Error(), "", requestID
}

func writeSDKError(w http.ResponseWriter, err error, requestID string) {
	status, message, code, requestID := sdkErrorContract(err, requestID)
	writeOpenAIError(w, status, message, code, requestID)
}

// sdkErrorDetails is kept as the request-correlation compatibility view used
// by callers that do not need the backend error code.
func sdkErrorDetails(err error, requestID string) (int, string, string) {
	status, message, _, requestID := sdkErrorContract(err, requestID)
	return status, message, requestID
}

func writeSDKStreamError(w http.ResponseWriter, flusher http.Flusher, err error, responseID, requestID string) {
	status, message, code, requestID := sdkErrorContract(err, requestID)
	response := newOpenAIErrorResponse(status, message, code, requestID)
	response.ID = responseID
	data, _ := json.Marshal(response)
	_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
	flusher.Flush()
}

// jsonUnmarshalMessage rewrites Go's json decode errors into ModelStudio-style
// "Type of <field> should be <type>" diagnostics. Non-type errors fall back
// to the original error text.
func jsonUnmarshalMessage(err error) string {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) && typeErr.Field != "" {
		if typeErr.Field == "messages" {
			return "message must be json_object"
		}
		if typeErr.Field == "max_length" {
			return "max_length must be a positive integer"
		}
		if typeErr.Field == "temperature" {
			return "'temperature' must be Float"
		}
		return fmt.Sprintf("Type of %s should be %s", typeErr.Field, goTypeToModelStudio(typeErr.Type.String()))
	}
	return "invalid JSON: " + err.Error()
}

func goTypeToModelStudio(t string) string {
	switch t {
	case "float64", "float32":
		return "float"
	case "int", "int8", "int16", "int32", "int64",
		"uint", "uint8", "uint16", "uint32", "uint64":
		return "integer"
	case "bool":
		return "boolean"
	case "string":
		return "string"
	}
	return t
}
