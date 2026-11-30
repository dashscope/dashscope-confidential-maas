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
	"context"
	"encoding/base64"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBuildParametersIncludesChatTemplateKwargs verifies non-sensitive control parameters remain serialized.
func TestBuildParametersIncludesChatTemplateKwargs(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	reasoningEffort := "none"
	req := &ChatCompletionRequest{
		ThinkingTokenBudget: Int(20),
		ReasoningEffort:     &reasoningEffort,
		Logprobs:            Bool(true),
		TopLogprobs:         Int(2),
		ParallelToolCalls:   Bool(true),
		ChatTemplateKwargs: map[string]interface{}{
			"enable_thinking": false,
		},
	}

	params, err := buildParameters(req, sessionKey)
	require.NoError(t, err)

	kwargs, ok := params["chat_template_kwargs"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, false, kwargs["enable_thinking"])
	assert.Equal(t, float64(20), params["thinking_token_budget"])
	assert.Equal(t, "none", params["reasoning_effort"])
	assert.Equal(t, true, params["logprobs"])
	assert.Equal(t, float64(2), params["top_logprobs"])
	assert.Equal(t, true, params["parallel_tool_calls"])
}

// TestHandleStreamMessageStopsWhenConsumerContextIsCanceled verifies a blocked stream delivery does not retain the session key forever.
func TestHandleStreamMessageStopsWhenConsumerContextIsCanceled(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	encrypted, err := encryptContent("hello", sessionKey)
	require.NoError(t, err)
	output, err := json.Marshal(InferenceOutput{Choices: []InferenceChoice{{
		Delta: &ResponseMessage{Content: encrypted},
	}}})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = handleStreamMessage(
		ctx,
		&DashScopeMessage{Payload: DashScopePayload{Output: output}},
		sessionKey,
		&ChatCompletion{},
		make(chan ChatCompletionChunk),
	)
	assert.ErrorIs(t, err, context.Canceled)
}

// TestHandleStreamMessageEmitsOneChunkWithAllChoiceUpdates verifies text and tool fragments from one backend choice stay together.
func TestHandleStreamMessageEmitsOneChunkWithAllChoiceUpdates(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	content, err := encryptContent("checking weather", sessionKey)
	require.NoError(t, err)
	name, err := encryptContent("get_weather", sessionKey)
	require.NoError(t, err)
	arguments, err := encryptContent(`{"city":"Hangzhou"}`, sessionKey)
	require.NoError(t, err)
	toolIndex := 3
	output, err := json.Marshal(InferenceOutput{Choices: []InferenceChoice{{
		Index: 2,
		Delta: &ResponseMessage{
			Content: content,
			ToolCalls: []ToolCall{{
				Index: &toolIndex,
				ID:    "call-1",
				Type:  "function",
				Function: FunctionCall{
					Name:      name,
					Arguments: arguments,
				},
			}},
		},
	}}})
	require.NoError(t, err)

	chunks := make(chan ChatCompletionChunk, 1)
	done, delivered, err := handleStreamMessage(
		context.Background(),
		&DashScopeMessage{Payload: DashScopePayload{Output: output}},
		sessionKey,
		&ChatCompletion{},
		chunks,
	)
	require.NoError(t, err)
	assert.False(t, done)
	assert.True(t, delivered)

	chunk := <-chunks
	assert.Equal(t, 2, chunk.Index)
	assert.Equal(t, "checking weather", chunk.Content)
	require.Len(t, chunk.ToolCalls, 1)
	assert.Equal(t, 3, chunk.ToolCalls[0].Index)
	assert.Equal(t, "call-1", chunk.ToolCalls[0].ID)
	assert.Equal(t, "get_weather", chunk.ToolCalls[0].Name)
	assert.JSONEq(t, `{"city":"Hangzhou"}`, chunk.ToolCalls[0].Arguments)
}

func TestDecryptMatchedStopDecryptsStringsAndPreservesTokenIDs(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	encrypted, err := encryptContent("private-stop", sessionKey)
	require.NoError(t, err)
	encryptedJSON, err := json.Marshal(encrypted)
	require.NoError(t, err)

	decrypted, err := decryptMatchedStop(encryptedJSON, sessionKey)
	require.NoError(t, err)
	assert.JSONEq(t, `"private-stop"`, string(decrypted))

	tokenID, err := decryptMatchedStop(json.RawMessage(`109266`), sessionKey)
	require.NoError(t, err)
	assert.JSONEq(t, `109266`, string(tokenID))
}

// TestBuildParametersEncryptsResponseFormat verifies structured-output schemas are protected on the wire.
func TestBuildParametersEncryptsResponseFormat(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	responseFormat := json.RawMessage(`{"type":"json_schema","json_schema":{"name":"private_schema"}}`)
	req := &ChatCompletionRequest{ResponseFormat: responseFormat}

	params, err := buildParameters(req, sessionKey)
	require.NoError(t, err)

	encrypted, ok := params["response_format"].(string)
	require.True(t, ok)
	assert.NotContains(t, encrypted, "private_schema")
	decrypted, err := decryptContent(encrypted, sessionKey)
	require.NoError(t, err)
	assert.JSONEq(t, string(responseFormat), decrypted)
}

// TestBuildParametersEncryptsToolsAndToolChoice verifies tool definitions and selection remain confidential.
func TestBuildParametersEncryptsToolsAndToolChoice(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	toolChoice := json.RawMessage(`{"type":"function","function":{"name":"get_weather"}}`)
	req := &ChatCompletionRequest{
		Tools: []Tool{{
			Type: "function",
			Function: FunctionSchema{
				Name:        "get_weather",
				Description: "private schema",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"city": map[string]interface{}{"type": "string"},
					},
				},
			},
		}},
		ToolChoice: toolChoice,
	}

	params, err := buildParameters(req, sessionKey)
	require.NoError(t, err)

	encryptedTools, ok := params["tools"].(string)
	require.True(t, ok)
	assert.NotContains(t, encryptedTools, "private schema")
	decryptedTools, err := decryptContent(encryptedTools, sessionKey)
	require.NoError(t, err)
	assert.Contains(t, decryptedTools, "private schema")

	encryptedChoice, ok := params["tool_choice"].(string)
	require.True(t, ok)
	assert.NotContains(t, encryptedChoice, "get_weather")
	decryptedChoice, err := decryptContent(encryptedChoice, sessionKey)
	require.NoError(t, err)
	assert.JSONEq(t, string(toolChoice), decryptedChoice)
}

func TestBuildParametersEncryptsStopFields(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	req := &ChatCompletionRequest{
		Stop:         []string{"private-stop"},
		StopTokenIDs: []int{109266},
	}

	params, err := buildParameters(req, sessionKey)
	require.NoError(t, err)

	encryptedStop, ok := params["stop"].(string)
	require.True(t, ok)
	assert.NotContains(t, encryptedStop, "private-stop")
	decryptedStop, err := decryptContent(encryptedStop, sessionKey)
	require.NoError(t, err)
	assert.JSONEq(t, `["private-stop"]`, decryptedStop)

	encryptedStopTokenIDs, ok := params["stop_token_ids"].(string)
	require.True(t, ok)
	decryptedStopTokenIDs, err := decryptContent(encryptedStopTokenIDs, sessionKey)
	require.NoError(t, err)
	assert.JSONEq(t, `[109266]`, decryptedStopTokenIDs)
}

func TestEncryptOutboundMessagesEncryptsToolCallNameAndArguments(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	toolCallIndex := 2
	messages := []Message{{
		Role: "assistant",
		ToolCalls: []ToolCall{{
			Index: &toolCallIndex,
			ID:    "call_1",
			Type:  "function",
			Function: FunctionCall{
				Name:      "get_weather",
				Arguments: `{"city":"hangzhou"}`,
			},
		}},
	}}

	encrypted, err := encryptOutboundMessages(context.Background(), cmaasMultimodalEncLegacy, messages, sessionKey)
	require.NoError(t, err)
	require.NotNil(t, encrypted[0].ToolCalls[0].Index)
	assert.Equal(t, 2, *encrypted[0].ToolCalls[0].Index)
	assert.Equal(t, "call_1", encrypted[0].ToolCalls[0].ID)
	assert.NotContains(t, encrypted[0].ToolCalls[0].Function.Name, "get_weather")
	assert.NotContains(t, encrypted[0].ToolCalls[0].Function.Arguments, "hangzhou")

	decrypted, err := decryptToolCalls(encrypted[0].ToolCalls, sessionKey)
	require.NoError(t, err)
	require.NotNil(t, decrypted[0].Index)
	assert.Equal(t, 2, *decrypted[0].Index)
	assert.Equal(t, "get_weather", decrypted[0].Function.Name)
	assert.JSONEq(t, `{"city":"hangzhou"}`, decrypted[0].Function.Arguments)
}

// TestEncryptOutboundMessagesEncryptsMultimodalContent verifies multimodal text and image data stay encrypted on the wire.
func TestEncryptOutboundMessagesEncryptsMultimodalContent(t *testing.T) {
	for _, role := range []string{"user", "tool"} {
		t.Run(role, func(t *testing.T) {
			toolCallID := ""
			if role == "tool" {
				toolCallID = "call-image"
			}
			sessionKey := []byte("0123456789abcdef0123456789abcdef")
			imageDataURL := "data:image/png;base64,iVBORw0KGgo="
			messages := []Message{{
				Role:       role,
				ToolCallID: toolCallID,
				ContentParts: []ContentPart{
					{Type: "text", Text: "describe private image"},
					{Type: "image_url", ImageURL: &ImageURL{URL: imageDataURL, Detail: "auto"}},
				},
			}}

			encrypted, err := encryptOutboundMessages(context.Background(), cmaasMultimodalEncLegacy, messages, sessionKey)
			require.NoError(t, err)
			require.Len(t, encrypted, 1)
			require.Len(t, encrypted[0].ContentParts, 2)

			assert.Equal(t, role, encrypted[0].Role)
			assert.Equal(t, toolCallID, encrypted[0].ToolCallID)
			assert.Equal(t, imageDataURL, messages[0].ContentParts[1].ImageURL.URL)
			assert.Empty(t, encrypted[0].Content)
			assert.NotContains(t, encrypted[0].ContentParts[0].Text, "describe private image")
			assert.NotContains(t, encrypted[0].ContentParts[1].ImageURL.URL, "data:image/png")

			decryptedText, err := decryptContent(encrypted[0].ContentParts[0].Text, sessionKey)
			require.NoError(t, err)
			assert.Equal(t, "describe private image", decryptedText)

			decryptedImage, err := decryptContent(encrypted[0].ContentParts[1].ImageURL.URL, sessionKey)
			require.NoError(t, err)
			assert.Equal(t, imageDataURL, decryptedImage)
			assert.Equal(t, "auto", encrypted[0].ContentParts[1].ImageURL.Detail)
		})
	}
}

// TestEncryptOutboundMessagesPreservesEmptyTextContentPart verifies an explicit empty text part survives transport unchanged.
func TestEncryptOutboundMessagesPreservesEmptyTextContentPart(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	messages := []Message{{
		Role: "user",
		ContentParts: []ContentPart{
			{Type: "text", Text: ""},
			{Type: "text", Text: "private prompt"},
		},
	}}

	encrypted, err := encryptOutboundMessages(context.Background(), cmaasMultimodalEncLegacy, messages, sessionKey)
	require.NoError(t, err)
	require.Len(t, encrypted, 1)
	require.Len(t, encrypted[0].ContentParts, 2)
	assert.Empty(t, encrypted[0].ContentParts[0].Text)
	assert.NotEqual(t, messages[0].ContentParts[1].Text, encrypted[0].ContentParts[1].Text)
	assert.Equal(t, "private prompt", messages[0].ContentParts[1].Text)
	assert.Empty(t, messages[0].ContentParts[0].Text)

	plaintext, err := decryptContent(encrypted[0].ContentParts[1].Text, sessionKey)
	require.NoError(t, err)
	assert.Equal(t, "private prompt", plaintext)

	raw, err := json.Marshal(encrypted[0])
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"content":[{"type":"text","text":""}`)
}

func TestInferenceOutputPreservesStreamToolCallIndex(t *testing.T) {
	var output InferenceOutput
	err := json.Unmarshal([]byte(`{
		"choices": [{
			"index": 0,
			"delta": {
				"tool_calls": [{
					"index": 3,
					"id": "call_3",
					"type": "function",
					"function": {"name": "cipher-name", "arguments": "cipher-args"}
				}]
			}
		}]
	}`), &output)
	require.NoError(t, err)
	require.Len(t, output.Choices, 1)
	require.Len(t, output.Choices[0].Delta.ToolCalls, 1)
	require.NotNil(t, output.Choices[0].Delta.ToolCalls[0].Index)
	assert.Equal(t, 3, *output.Choices[0].Delta.ToolCalls[0].Index)
}

func TestExtractResponseContentIncludesReasoningAliases(t *testing.T) {
	output := InferenceOutput{
		Choices: []InferenceChoice{
			{
				Message: &ResponseMessage{
					Role:             "assistant",
					Content:          "cipher-content",
					ReasoningContent: "cipher-reasoning-content",
					Reasoning:        "cipher-reasoning",
				},
			},
		},
	}
	outputJSON, err := json.Marshal(output)
	if err != nil {
		t.Fatalf("marshal output: %v", err)
	}

	resp := &DashScopeMessage{
		Payload: DashScopePayload{
			Output: outputJSON,
			Usage:  json.RawMessage(`{"input_tokens":1,"output_tokens":2,"total_tokens":3,"output_tokens_details":{"reasoning_tokens":1,"text_tokens":1}}`),
		},
	}

	parsedOutput, usage, err := parseInferenceResponse(resp)
	if err != nil {
		t.Fatalf("extract response message: %v", err)
	}
	if len(parsedOutput.Choices) != 1 {
		t.Fatalf("choices mismatch: %#v", parsedOutput.Choices)
	}
	first := parsedOutput.Choices[0]
	if first.Message.Content != "cipher-content" {
		t.Fatalf("content mismatch: %q", first.Message.Content)
	}
	if first.Message.ReasoningContent != "cipher-reasoning-content" {
		t.Fatalf("reasoning_content mismatch: %q", first.Message.ReasoningContent)
	}
	if first.Message.Reasoning != "cipher-reasoning" {
		t.Fatalf("reasoning mismatch: %q", first.Message.Reasoning)
	}
	if len(first.Logprobs) != 0 {
		t.Fatalf("logprobs mismatch: %s", string(first.Logprobs))
	}
	if usage.PromptTokens != 1 || usage.CompletionTokens != 2 || usage.TotalTokens != 3 {
		t.Fatalf("usage mismatch: %#v", usage)
	}
	if usage.CompletionTokensDetails["reasoning_tokens"] != float64(1) {
		t.Fatalf("completion_tokens_details mismatch: %#v", usage.CompletionTokensDetails)
	}
	if usage.ReasoningTokens == nil || *usage.ReasoningTokens != 1 {
		t.Fatalf("reasoning_tokens normalization mismatch: %#v", usage.ReasoningTokens)
	}
}

// TestInferenceUsageCompatibility exercises gateway JSON on both SDK response paths.
func TestInferenceUsageCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, details, expected string
	}{
		{"TextOnly", `"prompt_tokens_details":{"cached_tokens":32}`, `{"cached_tokens":32}`},
		{"LegacyImage", `"prompt_tokens_details":{"cached_tokens":32,"image_tokens":500}`, `{"cached_tokens":32,"image_tokens":500}`},
		{"VL", `"prompt_tokens_details":{"cached_tokens":32,"image_tokens":500},"input_tokens_details":{"image_tokens":500,"text_tokens":100},"image_tokens":500`, `{"cached_tokens":32,"image_tokens":500,"text_tokens":100}`},
		{"CanonicalOnly", `"input_tokens_details":{"image_tokens":500,"text_tokens":100}`, `{"image_tokens":500,"text_tokens":100}`},
		{"CanonicalPreferred", `"prompt_tokens_details":{"cached_tokens":32,"image_tokens":499},"input_tokens_details":{"image_tokens":500,"text_tokens":100}`, `{"cached_tokens":32,"image_tokens":500,"text_tokens":100}`},
		{"ModalityMerge", `"prompt_tokens_details":{"cached_tokens":32,"image_tokens":20},"input_tokens_details":{"image_tokens":20,"text_tokens":580}`, `{"cached_tokens":32,"image_tokens":20,"text_tokens":580}`},
		{"XDetails", `"input_tokens_details":{"cached_tokens":32},"x_details":[{"input_tokens":600,"output_tokens":2,"total_tokens":602,"input_tokens_details":{"image_tokens":500,"text_tokens":100},"output_tokens_details":{"text_tokens":1,"reasoning_tokens":1},"x_billing_type":"response_api"},{"input_tokens":0,"output_tokens":0,"total_tokens":0,"input_tokens_details":{"image_tokens":0},"x_billing_type":"response_api"}]`, `{"cached_tokens":32}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wireUsage := json.RawMessage(`{"input_tokens":600,"output_tokens":2,"total_tokens":602,"output_tokens_details":{"reasoning_tokens":1},` + tc.details + `}`)
			_, usage, err := parseInferenceResponse(&DashScopeMessage{Payload: DashScopePayload{
				Output: json.RawMessage(`{"choices":[{"index":0,"message":{"role":"assistant"},"finish_reason":"stop"}]}`),
				Usage:  wireUsage,
			}})
			require.NoError(t, err)
			assert.Equal(t, 600, usage.PromptTokens)
			assert.Equal(t, 2, usage.CompletionTokens)
			assert.Equal(t, 602, usage.TotalTokens)
			assert.Equal(t, Int(1), usage.ReasoningTokens)
			details, err := json.Marshal(usage.PromptTokensDetails)
			require.NoError(t, err)
			assert.JSONEq(t, tc.expected, string(details))
			var gatewayUsage struct {
				InputTokensDetails map[string]interface{}   `json:"input_tokens_details"`
				XDetails           []map[string]interface{} `json:"x_details"`
			}
			require.NoError(t, json.Unmarshal(wireUsage, &gatewayUsage))
			assert.Equal(t, gatewayUsage.InputTokensDetails, usage.InputTokensDetails, "preserve gateway details separately from the legacy cache map")
			assert.Equal(t, gatewayUsage.XDetails, usage.XDetails)
			encodedUsage, err := json.Marshal(usage)
			require.NoError(t, err)
			var roundTrip TokenUsage
			require.NoError(t, json.Unmarshal(encodedUsage, &roundTrip))
			assert.Equal(t, usage.XDetails, roundTrip.XDetails)
			completion := &ChatCompletion{}
			chunks := make(chan ChatCompletionChunk, 1)
			response := &DashScopeMessage{Payload: DashScopePayload{
				Output: json.RawMessage(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
				Usage:  wireUsage,
			}}
			done, _, err := handleStreamMessage(context.Background(), response, nil, completion, chunks)
			require.NoError(t, err)
			assert.False(t, done)
			assert.Equal(t, TokenUsage{}, completion.Usage, "intermediate packets must not publish final usage")
			response.Payload.Output = json.RawMessage(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`)
			done, _, err = handleStreamMessage(context.Background(), response, nil, completion, chunks)
			require.NoError(t, err)
			assert.True(t, done)
			assert.Equal(t, usage, completion.Usage)
		})
	}
}

func TestDecryptLogprobs(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	rawLogprobs := `{"content":[{"token":"hello","logprob":-0.1}]}`
	encrypted, err := encryptContent(rawLogprobs, sessionKey)
	if err != nil {
		t.Fatalf("encrypt logprobs: %v", err)
	}

	decrypted, err := decryptLogprobs(json.RawMessage(`"`+encrypted+`"`), sessionKey)
	if err != nil {
		t.Fatalf("decrypt logprobs: %v", err)
	}
	if string(decrypted) != rawLogprobs {
		t.Fatalf("logprobs mismatch: %s", string(decrypted))
	}

	decryptedNull, err := decryptLogprobs(json.RawMessage(`null`), sessionKey)
	if err != nil {
		t.Fatalf("decrypt null logprobs: %v", err)
	}
	if string(decryptedNull) != "null" {
		t.Fatalf("null logprobs mismatch: %s", string(decryptedNull))
	}
}

func TestResponseErrorReadsEncryptedStatusMessage(t *testing.T) {
	sessionKey := make([]byte, 32)
	encrypted, err := encryptContent("top_k must be 0 (disable), or at least 1, got -2.", sessionKey)
	require.NoError(t, err)

	resp := &DashScopeMessage{
		Header: DashScopeHeader{
			ErrorMessage: encryptedBackendErrorStatusPrefix + encrypted,
		},
	}

	got := responseError(resp, sessionKey)
	var apiErr *APIError
	require.ErrorAs(t, got, &apiErr)
	assert.Equal(t, 0, apiErr.StatusCode)
	assert.Equal(t, "top_k must be 0 (disable), or at least 1, got -2.", apiErr.Message)
}

func TestResponseErrorEncryptedStatusDecryptFailureReturnsDecryptError(t *testing.T) {
	resp := &DashScopeMessage{
		Header: DashScopeHeader{
			StatusCode:    400,
			StatusMessage: encryptedBackendErrorStatusPrefix + "not-valid-ciphertext",
		},
	}

	got := responseError(resp, make([]byte, 32))
	require.Error(t, got)
	assert.Contains(t, got.Error(), "failed to decrypt error message")
}

func TestResponseErrorFallsBackToHeaderMessage(t *testing.T) {
	resp := &DashScopeMessage{
		Header: DashScopeHeader{
			StatusCode:    500,
			StatusMessage: "An internal error has occured",
		},
	}
	got := responseError(resp, nil)
	var apiErr *APIError
	require.ErrorAs(t, got, &apiErr)
	assert.Equal(t, 500, apiErr.StatusCode)
	assert.Equal(t, "An internal error has occured", apiErr.Message)
}

func TestWebSocketResponseErrorMapsGatewayErrorCodeWhenStatusCodeMissing(t *testing.T) {
	tests := []struct {
		name       string
		code       string
		statusCode int
	}{
		{name: "invalid parameter", code: "InvalidParameter", statusCode: http.StatusBadRequest},
		{name: "unprocessable entity", code: "UnprocessableEntity", statusCode: http.StatusUnprocessableEntity},
		{name: "session key unavailable", code: "SessionKeyUnavailable", statusCode: http.StatusUnprocessableEntity},
		{name: "session key limit exceeded", code: "SessionKeyLimitExceeded", statusCode: http.StatusTooManyRequests},
		{name: "internal error", code: "InternalError", statusCode: http.StatusInternalServerError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := webSocketResponseError(&DashScopeMessage{Header: DashScopeHeader{
				Event:        "task-failed",
				ErrorCode:    tt.code,
				ErrorMessage: "request failed",
			}}, nil)

			var apiErr *APIError
			require.ErrorAs(t, got, &apiErr)
			assert.Equal(t, tt.statusCode, apiErr.StatusCode)
			assert.Equal(t, tt.code, apiErr.Code)
		})
	}
}

// TestResponseErrorDoesNotInferTransportStatusCode verifies shared envelope parsing does not invent transport metadata.
func TestResponseErrorDoesNotInferTransportStatusCode(t *testing.T) {
	got := responseError(&DashScopeMessage{Header: DashScopeHeader{
		Event:        "task-failed",
		ErrorCode:    "InvalidParameter",
		ErrorMessage: "request failed",
	}}, nil)

	var apiErr *APIError
	require.ErrorAs(t, got, &apiErr)
	assert.Equal(t, 0, apiErr.StatusCode)
	assert.Equal(t, "InvalidParameter", apiErr.Code)
}

func TestResponseErrorWithoutStatusOrCodeLeavesStatusCodeUnset(t *testing.T) {
	resp := &DashScopeMessage{
		Header: DashScopeHeader{
			ErrorMessage: "Required parameter(s) missing or invalid, please check the request parameters.",
		},
	}
	got := responseError(resp, nil)
	var apiErr *APIError
	require.ErrorAs(t, got, &apiErr)
	assert.Equal(t, 0, apiErr.StatusCode)
	assert.Equal(t, "Required parameter(s) missing or invalid, please check the request parameters.", apiErr.Message)
}

func TestIsErrorResponseDetectsStatusCode(t *testing.T) {
	assert.True(t, isErrorResponse(&DashScopeMessage{Header: DashScopeHeader{StatusCode: 400}}))
	assert.True(t, isErrorResponse(&DashScopeMessage{Header: DashScopeHeader{Event: "task-failed"}}))
	assert.True(t, isErrorResponse(&DashScopeMessage{Header: DashScopeHeader{StatusName: "InvalidParameter"}}))
	assert.False(t, isErrorResponse(&DashScopeMessage{Header: DashScopeHeader{StatusCode: 200, StatusName: "Success"}}))
	assert.False(t, isErrorResponse(&DashScopeMessage{}))
}

func TestIsLegacyUnsupportedFinishTaskError(t *testing.T) {
	assert.True(t, isLegacyUnsupportedFinishTaskError(&APIError{
		StatusCode: 400,
		Message:    "Required parameter(s) missing or invalid, please check the request parameters.",
	}))
	assert.False(t, isLegacyUnsupportedFinishTaskError(&APIError{
		StatusCode: 400,
		Message:    "unknown action type",
	}))
	assert.False(t, isLegacyUnsupportedFinishTaskError(&APIError{
		StatusCode: 400,
		Message:    "InvalidParameter",
	}))
	assert.False(t, isLegacyUnsupportedFinishTaskError(&APIError{
		StatusCode: 500,
		Message:    "internal error",
	}))
	assert.False(t, isLegacyUnsupportedFinishTaskError(assert.AnError))
}

const testReasoningHistory = "先检查实现。\nThen call the tool.  "

func TestReasoningHistorySerializationAndEncryption(t *testing.T) {
	// Preserve exact assistant history through JSON, snapshots and encryption without mutating input.
	var message Message
	require.NoError(t, json.Unmarshal([]byte(`{"role":"assistant","content":null,"reasoning_content":"先检查实现。\nThen call the tool.  ","tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{}"}}]}`), &message))
	assert.Equal(t, testReasoningHistory, message.ReasoningContent)
	key := []byte("01234567890123456789012345678901")
	encrypted, err := encryptOutboundMessages(context.Background(), cmaasMultimodalEncLegacy, []Message{message}, key)
	require.NoError(t, err)
	raw, err := json.Marshal(encrypted)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "Then call the tool")
	assert.NotContains(t, string(raw), "lookup")
	var wire []Message
	require.NoError(t, json.Unmarshal(raw, &wire))
	plain, err := decryptContent(wire[0].ReasoningContent, key)
	require.NoError(t, err)
	assert.Equal(t, testReasoningHistory, plain)
	assert.Equal(t, testReasoningHistory, message.ReasoningContent)
	assert.Equal(t, "call_1", wire[0].ToolCalls[0].ID)
	req := &ChatCompletionRequest{Messages: []Message{message}}
	snapshot, err := snapshotHTTPStreamRequest(req)
	require.NoError(t, err)
	req.Messages[0].ReasoningContent = "changed"
	assert.Equal(t, testReasoningHistory, snapshot.Messages[0].ReasoningContent)
	for _, content := range []string{`""`, `null`} {
		require.NoError(t, json.Unmarshal([]byte(`{"role":"assistant","content":"","reasoning_content":`+content+`}`), &message))
		raw, err = json.Marshal(message)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), "reasoning_content")
	}
	for _, content := range []string{`null`, `"answer"`, `[{"type":"text","text":"answer"}]`} {
		var original Message
		require.NoError(t, json.Unmarshal([]byte(`{"role":"assistant","content":`+content+`,"reasoning_content":"history"}`), &original))
		raw, err := json.Marshal(original)
		require.NoError(t, err)
		var decoded Message
		require.NoError(t, json.Unmarshal(raw, &decoded))
		assert.Equal(t, original, decoded)
		assert.Equal(t, "history", decoded.ReasoningContent)
	}
	_, err = encryptOutboundMessages(context.Background(), cmaasMultimodalEncLegacy, []Message{{Role: "tool", ReasoningContent: "invalid"}}, key)
	var validation *ValidationError
	assert.ErrorAs(t, err, &validation)
}

// TestEncryptOutboundMessagesAcceptsImageFormatsAndLargeInput verifies image transport does not impose model-specific format or size limits.
func TestEncryptOutboundMessagesAcceptsImageFormatsAndLargeInput(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef")
	for _, mediaType := range []string{"image/png", "image/jpeg", "image/webp", "image/gif", "image/bmp", "image/tiff", "image/heic", "image/avif"} {
		t.Run(mediaType, func(t *testing.T) {
			dataURL := "data:" + mediaType + ";base64,aGVsbG8="
			messages := []Message{{Role: "user", ContentParts: []ContentPart{{Type: "image_url", ImageURL: &ImageURL{URL: dataURL}}}}}
			encrypted, err := encryptOutboundMessages(context.Background(), cmaasMultimodalEncLegacy, messages, sessionKey)
			require.NoError(t, err)
			ciphertext := encrypted[0].ContentParts[0].ImageURL.URL
			assert.NotContains(t, ciphertext, "data:image/")
			plaintext, err := decryptContent(ciphertext, sessionKey)
			require.NoError(t, err)
			assert.Equal(t, dataURL, plaintext)
			assert.Equal(t, dataURL, messages[0].ContentParts[0].ImageURL.URL)
		})
	}
	t.Run("AboveFormer20MiBLimit", func(t *testing.T) {
		dataURL := "data:image/tiff;base64," + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 20*1024*1024+1)))
		messages := []Message{{Role: "user", ContentParts: []ContentPart{{Type: "image_url", ImageURL: &ImageURL{URL: dataURL}}}}}
		encrypted, err := encryptOutboundMessages(context.Background(), cmaasMultimodalEncLegacy, messages, sessionKey)
		require.NoError(t, err)
		plaintext, err := decryptContent(encrypted[0].ContentParts[0].ImageURL.URL, sessionKey)
		require.NoError(t, err)
		assert.True(t, dataURL == plaintext, "the full Data URL must survive encryption without truncation")
		encrypted, err = encryptOutboundMessages(context.Background(), cmaasMultimodalEncV1, messages, sessionKey)
		require.NoError(t, err)
		object, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encrypted[0].ContentParts[0].ImageURL.URL, utils.CmaasDataURLPrefix))
		require.NoError(t, err)
		mime, raw, err := utils.DecryptImage(object, sessionKey)
		require.NoError(t, err)
		assert.Equal(t, "image/tiff", mime)
		assert.Equal(t, 20*1024*1024+1, len(raw))
		assert.True(t, string(raw) == strings.Repeat("x", 20*1024*1024+1), "raw bytes must survive encryption without truncation")
	})
}

// TestEncryptOutboundMessagesRejectsMalformedImageInput verifies image validation still fails before encryption.
func TestEncryptOutboundMessagesRejectsMalformedImageInput(t *testing.T) {
	for _, encryptionMode := range []multimodalEncryptionMode{cmaasMultimodalEncLegacy, cmaasMultimodalEncV1} {
		for _, dataURL := range []string{
			"data:image/png;base64,%%%",
			"data:image/png;base64",
			"data:image/png,hello",
			"data:text/plain;base64,aGVsbG8=",
			"data:image/;base64,aGVsbG8=",
		} {
			t.Run(dataURL, func(t *testing.T) {
				messages := []Message{{Role: "user", ContentParts: []ContentPart{{Type: "image_url", ImageURL: &ImageURL{URL: dataURL}}}}}
				encrypted, err := encryptOutboundMessages(context.Background(), encryptionMode, messages, []byte("0123456789abcdef0123456789abcdef"))
				var validationErr *ValidationError
				require.ErrorAs(t, err, &validationErr)
				assert.Nil(t, encrypted)
			})
		}
	}
}

// TestEncryptOutboundMessagesRejectsRemoteImageInput verifies no URL or local path can reach a download path.
func TestEncryptOutboundMessagesRejectsRemoteImageInput(t *testing.T) {
	for _, encryptionMode := range []multimodalEncryptionMode{cmaasMultimodalEncLegacy, cmaasMultimodalEncV1} {
		for _, input := range []string{"https://example.com/a.png", "http://example.com/a.png", "https://127.0.0.1/a.png", "file:///tmp/a.png", "/images/a.png", "data:image/png;base64,", "data:image/png;base64junk,aGVsbG8="} {
			t.Run(input, func(t *testing.T) {
				_, err := encryptContentParts(context.Background(), encryptionMode, 0, []ContentPart{{Type: "image_url", ImageURL: &ImageURL{URL: input}}}, []byte("0123456789abcdef0123456789abcdef"))
				require.Error(t, err)
			})
		}
	}
}

// TestEncryptOutboundMessagesRejectsConflictingContent rejects unencrypted extra fields before building an outbound message.
func TestEncryptOutboundMessagesRejectsConflictingContent(t *testing.T) {
	for _, encryptionMode := range []multimodalEncryptionMode{cmaasMultimodalEncLegacy, cmaasMultimodalEncV1} {
		for _, part := range []ContentPart{
			{Type: "text", Text: "private-text", ImageURL: &ImageURL{URL: "data:image/png;base64,aGVsbG8="}},
			{Type: "text", ImageURL: &ImageURL{}},
			{Type: "image_url", Text: "private-text", ImageURL: &ImageURL{URL: "data:image/png;base64,aGVsbG8="}},
			{Type: "image_url", Text: " ", ImageURL: &ImageURL{URL: "data:image/png;base64,aGVsbG8="}},
		} {
			t.Run(part.Type+part.Text, func(t *testing.T) {
				for _, role := range []string{"user", "tool"} {
					messages := []Message{{Role: role, ContentParts: []ContentPart{part}}}
					encrypted, err := encryptOutboundMessages(context.Background(), encryptionMode, messages, []byte("0123456789abcdef0123456789abcdef"))
					var validationErr *ValidationError
					require.ErrorAs(t, err, &validationErr)
					assert.Nil(t, encrypted)
					assert.Contains(t, err.Error(), "separate content parts")
					assert.NotContains(t, err.Error(), "private-text")
					assert.NotContains(t, err.Error(), "aGVsbG8=")
					assert.Equal(t, part, messages[0].ContentParts[0])
				}
			})
		}
	}
}

// TestBuildInferenceRequestMultimodalEncryption separates HTTP raw objects from unchanged WebSocket ciphertext.
func TestBuildInferenceRequestMultimodalEncryption(t *testing.T) {
	assert.Equal(t, "data:application/octet-stream;base64,", utils.CmaasDataURLPrefix)
	key := []byte("0123456789abcdef0123456789abcdef")
	original := "data:IMAGE/PNG;name=sample;base64,aGVs\r\nbG8="
	request := &ChatCompletionRequest{Messages: []Message{{Role: "user", ContentParts: []ContentPart{
		{Type: "text", Text: "describe"}, {Type: "image_url", ImageURL: &ImageURL{URL: original}},
	}}}}
	for _, encryptionMode := range []multimodalEncryptionMode{cmaasMultimodalEncLegacy, cmaasMultimodalEncV1} {
		built, err := buildInferenceRequest(context.Background(), encryptionMode, key, "key-id", "model", modelRoute{}, request)
		require.NoError(t, err)
		messages := built.Payload.Input["messages"].([]Message)
		text, err := decryptContent(messages[0].ContentParts[0].Text, key)
		require.NoError(t, err)
		assert.Equal(t, "describe", text)
		encoded := messages[0].ContentParts[1].ImageURL.URL
		if encryptionMode == cmaasMultimodalEncV1 {
			require.True(t, strings.HasPrefix(encoded, utils.CmaasDataURLPrefix))
			object, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, utils.CmaasDataURLPrefix))
			require.NoError(t, err)
			require.Greater(t, len(object), 21)
			assert.Equal(t, "CMAASENC\x01", string(object[:9]))
			rebuilt, err := buildInferenceRequest(context.Background(), encryptionMode, key, "key-id", "model", modelRoute{}, request)
			require.NoError(t, err)
			secondURL := rebuilt.Payload.Input["messages"].([]Message)[0].ContentParts[1].ImageURL.URL
			secondObject, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secondURL, utils.CmaasDataURLPrefix))
			require.NoError(t, err)
			require.Greater(t, len(secondObject), 21)
			assert.NotEqual(t, object[9:21], secondObject[9:21], "each encryption must use a fresh GCM nonce")
			media, data, err := utils.DecryptImage(object, key)
			require.NoError(t, err)
			assert.Equal(t, "image/png", media)
			assert.Equal(t, "hello", string(data))
			_, err = decryptContent(encoded, key)
			assert.Error(t, err)
		} else {
			actual, err := decryptContent(encoded, key)
			require.NoError(t, err)
			assert.Equal(t, original, actual)
		}
		assert.Equal(t, original, request.Messages[0].ContentParts[1].ImageURL.URL)
	}
	_, err := buildInferenceRequest(context.Background(), multimodalEncryptionMode(255), key, "key-id", "model", modelRoute{}, request)
	require.EqualError(t, err, "unsupported multimodal encryption mode: 255")
	for _, raw := range []string{"https://example.com/image.png", "data:image/png;base64,%%%", "data:image/" + strings.Repeat("x", 65536) + ";base64,eA=="} {
		_, err := encryptContentParts(context.Background(), cmaasMultimodalEncV1, 0, []ContentPart{{Type: "image_url", ImageURL: &ImageURL{URL: raw}}}, key)
		var invalid *ValidationError
		assert.ErrorAs(t, err, &invalid)
	}
}
