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

package openai

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// TestHandlerDebugLogging verifies the per-handler setting controls plaintext request logging.
func TestHandlerDebugLogging(t *testing.T) {
	previousLogOutput := log.Writer()
	t.Cleanup(func() {
		log.SetOutput(previousLogOutput)
	})

	tests := []struct {
		name          string
		enabled       bool
		expectLogging bool
	}{
		{name: "disabled", enabled: false, expectLogging: false},
		{name: "enabled", enabled: true, expectLogging: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			log.SetOutput(&logs)

			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"debug_marker":`))
			rr := httptest.NewRecorder()
			(&handler{debug: tt.enabled}).ServeHTTP(rr, req)

			if tt.expectLogging {
				assert.Contains(t, logs.String(), "debug_marker")
			} else {
				assert.NotContains(t, logs.String(), "debug_marker")
			}
		})
	}
}

func TestApplyChatParameters(t *testing.T) {
	body := []byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"stream": true,
		"max_tokens": 128,
		"max_completion_tokens": 64,
		"temperature": 0,
		"top_p": 0.9,
		"frequency_penalty": 0.1,
		"presence_penalty": 0.2,
		"top_k": 20,
		"stop": ["END", "STOP"],
			"seed": 7,
			"n": 1,
			"logprobs": true,
			"top_logprobs": 2,
			"parallel_tool_calls": true,
		"stream_options": {"include_usage": true},
		"chat_template_kwargs": {"enable_thinking": false},
		"reasoning_effort": "none",
		"thinking_budget": 20
	}`)

	var req openAIChatRequest
	require.NoError(t, json.Unmarshal(body, &req))

	sdkReq := &sdk.ChatCompletionRequest{Stream: req.Stream}
	require.NoError(t, applyChatParameters(&req, sdkReq))

	require.NotNil(t, sdkReq.MaxTokens)
	assert.Equal(t, 64, *sdkReq.MaxTokens)
	require.NotNil(t, sdkReq.Temperature)
	assert.Equal(t, 0.0, *sdkReq.Temperature)
	require.NotNil(t, sdkReq.TopP)
	assert.Equal(t, 0.9, *sdkReq.TopP)
	require.NotNil(t, sdkReq.FrequencyPenalty)
	assert.Equal(t, 0.1, *sdkReq.FrequencyPenalty)
	require.NotNil(t, sdkReq.PresencePenalty)
	assert.Equal(t, 0.2, *sdkReq.PresencePenalty)
	require.NotNil(t, sdkReq.TopK)
	assert.Equal(t, 20, *sdkReq.TopK)
	assert.Equal(t, []string{"END", "STOP"}, sdkReq.Stop)
	require.NotNil(t, sdkReq.Seed)
	assert.Equal(t, 7, *sdkReq.Seed)
	require.NotNil(t, sdkReq.N)
	assert.Equal(t, 1, *sdkReq.N)
	require.NotNil(t, sdkReq.Logprobs)
	assert.True(t, *sdkReq.Logprobs)
	require.NotNil(t, sdkReq.TopLogprobs)
	assert.Equal(t, 2, *sdkReq.TopLogprobs)
	require.NotNil(t, sdkReq.ParallelToolCalls)
	assert.True(t, *sdkReq.ParallelToolCalls)
	require.NotNil(t, sdkReq.StreamOptions)
	assert.True(t, sdkReq.StreamOptions.IncludeUsage)
	require.NotNil(t, sdkReq.ThinkingTokenBudget)
	assert.Equal(t, 20, *sdkReq.ThinkingTokenBudget)
	require.NotNil(t, sdkReq.ReasoningEffort)
	assert.Equal(t, "none", *sdkReq.ReasoningEffort)
	assert.Equal(t, false, sdkReq.ChatTemplateKwargs["enable_thinking"])
	assert.NotContains(t, sdkReq.ChatTemplateKwargs, "reasoning_effort")
}

func TestApplyChatParametersPrefersTopLevelReasoningEffort(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"reasoning_effort": "high",
		"chat_template_kwargs": {"reasoning_effort": "high"}
	}`), &req))

	var sdkReq sdk.ChatCompletionRequest
	require.NoError(t, applyChatParameters(&req, &sdkReq))
	require.NotNil(t, sdkReq.ReasoningEffort)
	assert.Equal(t, "high", *sdkReq.ReasoningEffort)
	assert.NotContains(t, sdkReq.ChatTemplateKwargs, "reasoning_effort")
}

func TestChatCompletionsRejectsMissingMessages(t *testing.T) {
	h := &handler{}
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{
		"model": "backend-model"
	}`))
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), "you must provide a messages parameter")
}

func TestChatCompletionsRejectsInvalidCompatibilityParameters(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"seed", `"seed":-1`, "Range of seed"},
		{"top logprobs", `"top_logprobs":6`, "Range of top_logprobs"},
		{"mixed stop", `"stop":["END",109266]`, "must not mix strings and token ids"},
		{
			"empty historical tool name",
			`"messages":[{"role":"assistant","tool_calls":[{"function":{"name":"","arguments":"{}"}}]}]`,
			"function.name must be a non-empty string",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := `{"model":"backend-model","messages":[{"role":"user","content":"hi"}],` + tt.body + `}`
			if strings.HasPrefix(tt.body, `"messages"`) {
				body = `{"model":"backend-model",` + tt.body + `}`
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
			rr := httptest.NewRecorder()

			(&handler{}).ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Contains(t, rr.Body.String(), tt.want)
		})
	}
}

func TestCompletionsTypeErrorsPreserveErrorContract(t *testing.T) {
	// Both completion endpoints retain their error contract for field type errors.
	endpoints := []struct{ path, input string }{
		{"/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`},
		{"/v1/completions", `"prompt":"hi"`},
	}
	cases := []struct{ name, field, message string }{
		{"temperature", `"temperature":"bad"`, "'temperature' must be Float"},
		{"max tokens", `"max_tokens":1.5`, "Type of max_tokens should be integer"},
		{"top p", `"top_p":{}`, "Type of top_p should be float"},
	}
	for _, endpoint := range endpoints {
		for _, stream := range []bool{false, true} {
			for _, tc := range cases {
				t.Run(fmt.Sprintf("%s/stream=%t/%s", endpoint.path, stream, tc.name), func(t *testing.T) {
					body := fmt.Sprintf(`{"model":"test-model",%s,"stream":%t,%s}`, endpoint.input, stream, tc.field)
					rr := httptest.NewRecorder()
					(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, endpoint.path, strings.NewReader(body)))

					require.Equal(t, http.StatusBadRequest, rr.Code)
					assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
					var envelope openAIErrorResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope))
					assert.Equal(t, "invalid_parameter_error", envelope.Error.Code)
					assert.Equal(t, "invalid_request_error", envelope.Error.Type)
					assert.Equal(t, tc.message, envelope.Error.Message)
					assert.Nil(t, envelope.Error.Param)
					assert.NotEmpty(t, envelope.RequestID)
					assert.Equal(t, "chatcmpl-"+envelope.RequestID, envelope.ID)
				})
			}
		}
	}
}

func TestApplyChatParametersStopString(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{"stop":"END"}`), &req))

	sdkReq := &sdk.ChatCompletionRequest{}
	require.NoError(t, applyChatParameters(&req, sdkReq))

	assert.Equal(t, []string{"END"}, sdkReq.Stop)
}

func TestApplyChatParametersStopTokenIDs(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{"stop":[109266]}`), &req))

	sdkReq := &sdk.ChatCompletionRequest{}
	require.NoError(t, applyChatParameters(&req, sdkReq))

	assert.Empty(t, sdkReq.Stop)
	assert.Equal(t, []int{109266}, sdkReq.StopTokenIDs)
}

func TestStopValueRejectsInvalidTokenIDs(t *testing.T) {
	for _, body := range []string{
		`{"stop":-10}`,
		`{"stop":[1,-10]}`,
	} {
		var req openAIChatRequest
		err := json.Unmarshal([]byte(body), &req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "stop token id must not be negative")
	}
}

func TestStopValueRejectsMixedStringsAndTokenIDs(t *testing.T) {
	var req openAIChatRequest
	err := json.Unmarshal([]byte(`{"stop":["END",109266]}`), &req)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "must not mix strings and token ids")
}

func TestApplyChatParametersMapsMaxLengthAlias(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{"max_length":5}`), &req))

	sdkReq := &sdk.ChatCompletionRequest{}
	require.NoError(t, applyChatParameters(&req, sdkReq))

	require.NotNil(t, sdkReq.MaxTokens)
	assert.Equal(t, 5, *sdkReq.MaxTokens)
}

func TestApplyChatParametersPrefersStandardMaxTokens(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{"max_tokens":7,"max_length":5}`), &req))

	sdkReq := &sdk.ChatCompletionRequest{}
	require.NoError(t, applyChatParameters(&req, sdkReq))

	require.NotNil(t, sdkReq.MaxTokens)
	assert.Equal(t, 7, *sdkReq.MaxTokens)
}

func TestApplyChatParametersMapsTopLevelEnableThinking(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{"enable_thinking":false}`), &req))

	sdkReq := &sdk.ChatCompletionRequest{}
	require.NoError(t, applyChatParameters(&req, sdkReq))

	require.NotNil(t, sdkReq.ChatTemplateKwargs)
	assert.Equal(t, false, sdkReq.ChatTemplateKwargs["enable_thinking"])
}

func TestApplyChatParametersAllowsMatchingEnableThinking(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"enable_thinking": false,
		"chat_template_kwargs": {"enable_thinking": false}
	}`), &req))

	sdkReq := &sdk.ChatCompletionRequest{}
	require.NoError(t, applyChatParameters(&req, sdkReq))
	assert.Equal(t, false, sdkReq.ChatTemplateKwargs["enable_thinking"])
}

func TestApplyChatParametersRejectsConflictingEnableThinking(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"enable_thinking": true,
		"chat_template_kwargs": {"enable_thinking": false}
	}`), &req))

	err := applyChatParameters(&req, &sdk.ChatCompletionRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "conflicts")
}

func TestApplyChatParametersIgnoresZeroNAndTopLogprobsWithoutLogprobs(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"n": 0,
		"top_p": 0,
		"logprobs": false,
		"top_logprobs": 2
	}`), &req))

	sdkReq := &sdk.ChatCompletionRequest{}
	require.NoError(t, applyChatParameters(&req, sdkReq))
	assert.Nil(t, sdkReq.N)
	require.NotNil(t, sdkReq.Logprobs)
	assert.False(t, *sdkReq.Logprobs)
	assert.Nil(t, sdkReq.TopLogprobs)
	assert.Nil(t, sdkReq.TopP)
}

func TestValidateChatRequestSemanticsRejectsNonPositiveN(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"n": 0
	}`), &req))

	err := validateChatRequestSemantics(&req)
	require.Error(t, err)
	var fieldErr *requestFieldError
	require.ErrorAs(t, err, &fieldErr)
	assert.Equal(t, "integer_below_min_value", fieldErr.Code)
	assert.Equal(t, "n must be a positive integer", fieldErr.Message)
}

func TestValidateChatRequestSemanticsRejectsMultipleChoicesWithLogprobs(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"n": 2,
		"logprobs": true,
		"top_logprobs": 5
	}`), &req))

	err := validateChatRequestSemantics(&req)
	require.Error(t, err)
	var fieldErr *requestFieldError
	require.ErrorAs(t, err, &fieldErr)
	assert.Equal(t, "n", fieldErr.Field)
	assert.Equal(t, "<400> InternalError.Algo.InvalidParameter: The n parameter must be 1", fieldErr.Message)
}

func TestConvertOpenAIMessagesPreservesHistoryWithoutUser(t *testing.T) {
	msgs := convertOpenAIMessagesToSDK([]openAIMessage{
		{Role: "system", Content: "You are helpful."},
	})

	require.Len(t, msgs, 1)
	assert.Equal(t, "system", msgs[0].Role)
	assert.Equal(t, "You are helpful.", msgs[0].Content)
}

func TestConvertOpenAIMessagesDoesNotCreateUserForEmptyInput(t *testing.T) {
	assert.Empty(t, convertOpenAIMessagesToSDK(nil))
}

func TestConvertOpenAIMessagesKeepsExistingUser(t *testing.T) {
	msgs := convertOpenAIMessagesToSDK([]openAIMessage{
		{Role: "system", Content: "You are helpful."},
		{Role: "user", Content: "hi"},
	})

	require.Len(t, msgs, 2)
	assert.Equal(t, "user", msgs[1].Role)
	assert.Equal(t, "hi", msgs[1].Content)
}

func TestNormalizedReasoningContent(t *testing.T) {
	assert.Equal(t, "standard", normalizedReasoningContent(&sdk.ChatCompletion{
		ReasoningContent: "standard",
		Reasoning:        "alias",
	}))
	assert.Equal(t, "alias", normalizedReasoningContent(&sdk.ChatCompletion{Reasoning: "alias"}))
}

func TestValidateChatRequestFieldsAllowsSupportedAndPlatformFields(t *testing.T) {
	body := []byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"temperature": 0,
		"logprobs": false,
		"top_logprobs": 2,
		"enable_thinking": false,
		"chat_template_kwargs": {"enable_thinking": false},
		"dashscope_custom": {},
		"debug": true,
		"head_response_per_tokens": 1,
		"include_chunk_usage": true,
		"incremental_output": true,
		"max_input_tokens": 100000,
		"max_length": 2048,
		"output_in_full": true,
		"output_tokens_per_response": 10,
		"parallel_tool_calls ": true,
		"prompt": "legacy prompt",
		"result_format": "message",
	"task_group": "aigc",
	"length_penalty": 1.0,
	"do_sample": false,
	"greedy": true
}`)

	_, err := validateChatRequestFields(body)
	assert.NoError(t, err)
}

func TestValidateChatRequestFieldsDropsUseRawPrompt(t *testing.T) {
	normalized, err := validateChatRequestFields([]byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"use_raw_prompt": true,
		"prompt": "raw prompt"
	}`))

	require.NoError(t, err)
	assert.NotContains(t, string(normalized), "use_raw_prompt")
	assert.NotContains(t, string(normalized), `"prompt"`)
}

func TestApplyChatParametersConvertsLegacyStopWords(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"stop": ["END", "你好"],
		"stop_words": [
			{"stop_str": "你好", "mode": "exclude"},
			{"stop_str": "再见", "mode": "exclude"}
		]
	}`), &req))

	var sdkReq sdk.ChatCompletionRequest
	require.NoError(t, applyChatParameters(&req, &sdkReq))
	assert.Equal(t, []string{"END", "你好", "再见"}, sdkReq.Stop)
}

func TestApplyChatParametersRejectsUnsupportedStopWordsMode(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"stop_words": [{"stop_str": "你好", "mode": "include"}]
	}`), &req))

	err := applyChatParameters(&req, &sdk.ChatCompletionRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `stop_words.0.mode must be "exclude"`)
}

func TestApplyChatParametersRejectsEmptyLegacyStopWord(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"stop_words": [{"stop_str": "", "mode": "exclude"}]
	}`), &req))

	err := applyChatParameters(&req, &sdk.ChatCompletionRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "stop_words.0.stop_str must be a non-empty string")
}

func TestNormalizeSystemMessagesMovesAndMergesText(t *testing.T) {
	messages := []openAIMessage{
		{Role: "user", Content: "first"},
		{Role: "system", Content: "instruction one"},
		{Role: "assistant", Content: "reply"},
		{Role: "system", ContentParts: []openAIContentPart{
			{Type: "text", Text: "instruction two"},
		}},
		{Role: "user", Content: "second"},
	}

	normalized, err := normalizeSystemMessages(messages)
	require.NoError(t, err)
	require.Len(t, normalized, 4)
	assert.Equal(t, "system", normalized[0].Role)
	assert.Equal(t, "instruction one\n\ninstruction two", normalized[0].Content)
	assert.Equal(t, "user", normalized[1].Role)
	assert.Equal(t, "assistant", normalized[2].Role)
	assert.Equal(t, "user", normalized[3].Role)
}

func TestNormalizeSystemMessagesDoesNotDuplicateArrayContent(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"messages": [{
			"role": "system",
			"content": [
				{"type": "text", "text": "hello"},
				{"type": "text", "text": "world"}
			]
		}]
	}`), &req))

	normalized, err := normalizeSystemMessages(req.Messages)
	require.NoError(t, err)
	require.Len(t, normalized, 1)
	assert.Equal(t, "system", normalized[0].Role)
	assert.Equal(t, "hello\n\nworld", normalized[0].Content)
}

func TestNormalizeSystemMessagesRejectsNonTextPart(t *testing.T) {
	_, err := normalizeSystemMessages([]openAIMessage{{
		Role: "system",
		ContentParts: []openAIContentPart{{
			Type:     "image_url",
			ImageURL: &sdk.ImageURL{URL: "https://example.com/a.png"},
		}},
	}})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "system content part must be text")
}

func TestValidateChatRequestFieldsTrimsNames(t *testing.T) {
	body := []byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"parallel_tool_calls ": false
	}`)

	normalized, err := validateChatRequestFields(body)
	require.NoError(t, err)

	var req openAIChatRequest
	require.NoError(t, json.Unmarshal(normalized, &req))
	require.NotNil(t, req.ParallelToolCalls)
	assert.False(t, *req.ParallelToolCalls)
}

func TestValidateChatRequestFieldsRejectsTrimmedDuplicates(t *testing.T) {
	_, err := validateChatRequestFields([]byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"parallel_tool_calls": false,
		"parallel_tool_calls ": true
	}`))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate request field")
}

func TestValidateInboundToolCallsRejectsInvalidFunctionNames(t *testing.T) {
	for _, body := range []string{
		`{"messages":[{"role":"assistant","tool_calls":[{"function":{"name":null,"arguments":"{}"}}]}]}`,
		`{"messages":[{"role":"assistant","tool_calls":[{"function":{"name":"","arguments":"{}"}}]}]}`,
	} {
		msgs, _ := parseInboundMessages([]byte(body))
		err := validateInboundToolCalls(msgs)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "function.name must be a non-empty string")
	}
}

func TestOpenAILogprobs(t *testing.T) {
	assert.Nil(t, openAILogprobs(nil, nil))
	assert.Nil(t, openAILogprobs(json.RawMessage(`null`), nil))

	value := openAILogprobs(json.RawMessage(`{"content":[{"token":"hello","logprob":-0.1}]}`), nil)
	asMap, ok := value.(map[string]interface{})
	require.True(t, ok)
	content, ok := asMap["content"].([]interface{})
	require.True(t, ok)
	require.Len(t, content, 1)
}

func TestOpenAILogprobsSortsAndTruncatesTopLogprobsWithoutDroppingSampledToken(t *testing.T) {
	limit := 2
	value := openAILogprobs(json.RawMessage(`{
		"content": [{
			"token": "是一座",
			"logprob": -2.400865316390991,
			"bytes": [230, 152, 175, 228, 184, 128, 229, 186, 167],
			"top_logprobs": [
				{"token": "是一座", "logprob": -2.400865316390991, "bytes": [230, 152, 175, 228, 184, 128, 229, 186, 167]},
				{"token": "是", "logprob": -0.275865375995636, "bytes": [230, 152, 175]},
				{"token": "是一", "logprob": -1.000000000000000, "bytes": [230, 152, 175, 228, 184, 128]}
			]
		}]
	}`), &limit)

	asMap, ok := value.(map[string]interface{})
	require.True(t, ok)
	content := asMap["content"].([]interface{})
	first := content[0].(map[string]interface{})
	top := first["top_logprobs"].([]interface{})

	require.Len(t, top, 2)
	assert.Equal(t, "是", top[0].(map[string]interface{})["token"])
	assert.Equal(t, "是一座", top[1].(map[string]interface{})["token"])
}

func TestWriteResponseUsesCompletionFinishReason(t *testing.T) {
	completion := &sdk.ChatCompletion{
		Content:      "hello",
		FinishReason: "length",
		Usage: sdk.TokenUsage{
			PromptTokens:     1,
			CompletionTokens: 2,
			TotalTokens:      3,
			CompletionTokensDetails: map[string]interface{}{
				"reasoning_tokens": 1,
				"text_tokens":      1,
			},
		},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeResponse(rr, completion, "chatcmpl-test", 123, "main", false, false, false, nil)

	var resp openAIResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.Len(t, resp.Choices, 1)
	require.NotNil(t, resp.Choices[0].FinishReason)
	assert.Equal(t, "length", *resp.Choices[0].FinishReason)
	assert.Equal(t, "hello", resp.Choices[0].Message.Content)
	assert.Nil(t, resp.Choices[0].Logprobs)
	assert.Equal(t, 1, resp.Usage.PromptTokens)
	assert.Equal(t, 2, resp.Usage.CompletionTokens)
	assert.Equal(t, 3, resp.Usage.TotalTokens)
	assert.Equal(t, float64(1), resp.Usage.CompletionTokensDetails["reasoning_tokens"])
	assert.Equal(t, float64(1), resp.Usage.CompletionTokensDetails["text_tokens"])
}

func TestWriteResponseTruncatesTopLogprobs(t *testing.T) {
	limit := 2
	completion := &sdk.ChatCompletion{
		Content: "hello",
		Logprobs: json.RawMessage(`{
			"content": [{
				"token": "hello",
				"logprob": -0.1,
				"top_logprobs": [
					{"token": "hello", "logprob": -0.1},
					{"token": "hi", "logprob": -0.2},
					{"token": "hey", "logprob": -0.3}
				]
			}]
		}`),
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeResponse(rr, completion, "chatcmpl-test", 123, "main", false, false, false, &limit)

	var resp openAIResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.Len(t, resp.Choices, 1)
	logprobs := resp.Choices[0].Logprobs.(map[string]interface{})
	content := logprobs["content"].([]interface{})
	token := content[0].(map[string]interface{})
	require.Len(t, token["top_logprobs"], 2)
}

func TestWriteResponseLeavesMissingFinishReasonNull(t *testing.T) {
	completion := &sdk.ChatCompletion{Content: "hello"}

	rr := httptest.NewRecorder()
	(&handler{}).writeResponse(rr, completion, "chatcmpl-test", 123, "main", false, false, false, nil)

	var resp openAIResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.Len(t, resp.Choices, 1)
	assert.Nil(t, resp.Choices[0].FinishReason)
}

func TestWriteResponseUsesCompletionChoices(t *testing.T) {
	completion := &sdk.ChatCompletion{
		Choices: []sdk.ChatCompletionChoice{
			{Index: 0, Content: "first", FinishReason: "stop", Logprobs: json.RawMessage(`null`)},
			{Index: 1, Content: "second", Reasoning: "thinking", FinishReason: "length"},
		},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeResponse(rr, completion, "chatcmpl-test", 123, "main", false, false, false, nil)

	var resp openAIResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.Len(t, resp.Choices, 2)
	assert.Equal(t, 0, resp.Choices[0].Index)
	assert.Equal(t, "first", resp.Choices[0].Message.Content)
	require.NotNil(t, resp.Choices[0].FinishReason)
	assert.Equal(t, "stop", *resp.Choices[0].FinishReason)
	assert.Nil(t, resp.Choices[0].Logprobs)
	assert.Equal(t, 1, resp.Choices[1].Index)
	assert.Equal(t, "second", resp.Choices[1].Message.Content)
	assert.Equal(t, "thinking", resp.Choices[1].Message.ReasoningContent)
	require.NotNil(t, resp.Choices[1].FinishReason)
	assert.Equal(t, "length", *resp.Choices[1].FinishReason)
}

func TestWriteResponseMapsLegacyFunctionCallFinishReason(t *testing.T) {
	completion := &sdk.ChatCompletion{
		ToolCalls: []sdk.ToolCall{{
			ID:   "call_1",
			Type: "function",
			Function: sdk.FunctionCall{
				Name:      "lookup",
				Arguments: `{"q":"hi"}`,
			},
		}},
		FinishReason: "tool_calls",
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeResponse(rr, completion, "chatcmpl-test", 123, "main", false, true, false, nil)

	var resp openAIResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.Len(t, resp.Choices, 1)
	require.NotNil(t, resp.Choices[0].Message.FunctionCall)
	require.NotNil(t, resp.Choices[0].FinishReason)
	assert.Equal(t, "function_call", *resp.Choices[0].FinishReason)
}

func TestWriteResponseToolChoiceNoneSuppressesToolFinishReason(t *testing.T) {
	completion := &sdk.ChatCompletion{
		ToolCalls: []sdk.ToolCall{{
			ID:   "call_1",
			Type: "function",
			Function: sdk.FunctionCall{
				Name:      "lookup",
				Arguments: `{"q":"hi"}`,
			},
		}},
		FinishReason: "tool_calls",
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeResponse(rr, completion, "chatcmpl-test", 123, "main", true, false, false, nil)

	var resp openAIResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.Len(t, resp.Choices, 1)
	assert.Empty(t, resp.Choices[0].Message.ToolCalls)
	require.NotNil(t, resp.Choices[0].FinishReason)
	assert.Equal(t, "stop", *resp.Choices[0].FinishReason)
}

func TestValidateChatRequestFieldsDropsUnsupportedSemanticField(t *testing.T) {
	normalized, err := validateChatRequestFields([]byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"audio": {}
	}`))

	require.NoError(t, err)
	assert.NotContains(t, string(normalized), `"audio"`)
}

func TestValidateChatRequestFieldsDropsUnsupportedStandardFields(t *testing.T) {
	for _, field := range []string{"metadata", "service_tier"} {
		t.Run(field, func(t *testing.T) {
			normalized, err := validateChatRequestFields([]byte(fmt.Sprintf(`{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"%s": "value"
			}`, field)))

			require.NoError(t, err)
			assert.NotContains(t, string(normalized), field)
		})
	}
}

func TestValidateChatRequestFieldsDropsUnsupportedExtensionFields(t *testing.T) {
	for _, field := range []string{"enable_serach"} {
		t.Run(field, func(t *testing.T) {
			normalized, err := validateChatRequestFields([]byte(fmt.Sprintf(`{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"%s": true
			}`, field)))

			require.NoError(t, err)
			assert.NotContains(t, string(normalized), field)
		})
	}
}

// TestValidateChatRequestFieldsForwardsSupportedAndDropsOtherFields verifies only implemented top-level fields survive normalization.
func TestValidateChatRequestFieldsForwardsSupportedAndDropsOtherFields(t *testing.T) {
	body := []byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"user": "user_123",
		"repetition_penalty": 1.1,
		"thinking_budget": 20
	}`)

	normalized, err := validateChatRequestFields(body)
	require.NoError(t, err)

	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(normalized, &fields))
	assert.Contains(t, fields, "repetition_penalty")
	assert.Contains(t, fields, "thinking_budget")
	assert.NotContains(t, fields, "user")
}

func TestValidateChatRequestFieldsAcceptsLogitBiasAsNoOp(t *testing.T) {
	normalized, err := validateChatRequestFields([]byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"logit_bias": {"32": -100}
	}`))
	require.NoError(t, err)

	var req openAIChatRequest
	require.NoError(t, json.Unmarshal(normalized, &req))
	forwarded, err := json.Marshal(req)
	require.NoError(t, err)
	assert.NotContains(t, string(forwarded), "logit_bias")
}

func TestValidateChatRequestFieldsDropsUnknownField(t *testing.T) {
	normalized, err := validateChatRequestFields([]byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"future_sensitive_field": true
	}`))

	require.NoError(t, err)
	assert.NotContains(t, string(normalized), "future_sensitive_field")
}

func TestUnsupportedCompatibilityFieldsAreSilentlyIgnored(t *testing.T) {
	body := []byte(`{
		"model": "main",
		"messages": [{
			"role": "user",
			"cache_control": {"type": "unsupported"},
			"content": [{
				"type": "text",
				"text": "hi",
				"cache_control": {"type": "unsupported"}
			}]
		}],
		"head_response_per_tokens": 5.555,
		"cache_control": {"type": "unsupported"}
	}`)

	normalized, err := validateChatRequestFields(body)
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(normalized, &fields))
	assert.NotContains(t, fields, "head_response_per_tokens")
	assert.NotContains(t, fields, "cache_control")
	msgs, _ := parseInboundMessages(normalized)
	assert.NoError(t, validateInboundMessageContent(msgs))
}

func TestValidateChatRequestSemanticsRejectsInvalidCombinations(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "missing model",
			body: `{
				"messages": [{"role": "user", "content": "hi"}]
			}`,
			want: "required model is missing",
		},
		{
			name: "missing messages",
			body: `{
				"model": "main"
			}`,
			want: "you must provide a messages parameter",
		},
		{
			name: "invalid role",
			body: `{
				"model": "main",
				"messages": [{"role": "xxx", "content": "hi"}]
			}`,
			want: "['system', 'assistant', 'user', 'tool', 'function']",
		},
		{
			name: "n must be positive",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"n": 0
			}`,
			want: "n must be a positive integer",
		},
		{
			name: "max tokens must be positive",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"max_tokens": -1
			}`,
			want: "max_tokens must be a positive integer",
		},
		{
			name: "max length below one",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"max_length": 0
			}`,
			want: "max_length must be a positive integer",
		},
		{
			name: "max completion tokens below one",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"max_completion_tokens": 0
			}`,
			want: "max_completion_tokens must be a positive integer",
		},
		{
			name: "thinking budget below one",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"thinking_budget": -1
			}`,
			want: "thinking_budget must be a positive integer",
		},
		{
			name: "seed below minimum",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"seed": -10
			}`,
			want: "Range of seed should be [0, 2147483647]",
		},
		{
			name: "seed above maximum",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"seed": 2147483648
			}`,
			want: "Range of seed should be [0, 2147483647]",
		},
		{
			name: "top k must be non-negative",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"top_k": -1
			}`,
			want: "top_k must be a non-negative integer",
		},
		{
			name: "top logprobs below minimum",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"top_logprobs": -1
			}`,
			want: "Range of top_logprobs should be [0, 5]",
		},
		{
			name: "top logprobs above maximum",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"top_logprobs": 6
			}`,
			want: "Range of top_logprobs should be [0, 5]",
		},
		{
			name: "negative stop token ID",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"stop": [-1]
			}`,
			want: "stop token id must not be negative",
		},
		{
			name: "temperature outside accepted range",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"temperature": 4
			}`,
			want: "temperature must be between 0 and 2",
		},
		{
			name: "top p below zero",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"top_p": -0.1
			}`,
			want: "'top_p' must be in (0.0, 1.0]",
		},
		{
			name: "top p above one",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"top_p": 1.1
			}`,
			want: "'top_p' must be in (0.0, 1.0]",
		},
		{
			name: "stream options without stream",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"stream_options": {"include_usage": true}
			}`,
			want: "stream_options can only be set when stream is true",
		},
		{
			name: "thinking with multiple choices",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"enable_thinking": true,
				"n": 2
			}`,
			want: "<400> InternalError.Algo.InvalidParameter: The n parameter must be 1 when enable_thinking is true",
		},
		{
			name: "thinking budget must leave output budget",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"enable_thinking": true,
				"max_completion_tokens": 100,
				"thinking_budget": 100
			}`,
			want: "max_completion_tokens must be greater than thinking_budget",
		},
		{
			name: "thinking budget must leave legacy max tokens budget",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"enable_thinking": true,
				"max_tokens": 100,
				"thinking_budget": 100
			}`,
			want: "max_tokens must be greater than thinking_budget",
		},
		{
			name: "thinking budget must leave max length budget",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"enable_thinking": true,
				"max_length": 100,
				"thinking_budget": 100
			}`,
			want: "max_length must be greater than thinking_budget",
		},
		{
			name: "thinking mode rejects required tool choice",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"enable_thinking": true,
				"tool_choice": "required"
			}`,
			want: "tool_choice parameter does not support",
		},
		{
			name: "thinking mode rejects object tool choice",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"enable_thinking": true,
				"tool_choice": {"type":"function","function":{"name":"lookup"}}
			}`,
			want: "tool_choice parameter does not support",
		},
		{
			name: "response format must be object",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
			"response_format": "json_object"
		}`,
			want: "<400> InternalError.Algo.InvalidParameter: Unknown format of response_format, response_format should be a dict, includes 'type' and an optional key 'json_schema'. The response_format type from user is <class 'str'>.",
		},
		{
			name: "json object cannot carry schema",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "output JSON"}],
				"response_format": {"type": "json_object", "json_schema": {"name": "x"}}
			}`,
			want: "<400> InternalError.Algo.InvalidParameter: Unknown parameter: 'response_format.json_schema'. 'response_format.json_schema' cannot be provided when 'response_format.type' is 'json_object'.",
		},
		{
			name: "json object requires json instruction",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"response_format": {"type": "json_object"}
			}`,
			want: "must contain the word 'json'",
		},
		{
			name: "unknown response format type",
			body: `{
				"model": "main",
				"messages": [{"role": "user", "content": "hi"}],
				"response_format": {"type": "aaa"}
			}`,
			want: "<400> InternalError.Algo.InvalidParameter: 'response_format.type' Invalid value: 'aaa'. Supported values are: 'json_object' and 'text'.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var req openAIChatRequest
			if err := json.Unmarshal([]byte(tt.body), &req); err != nil {
				assert.Contains(t, err.Error(), tt.want)
				return
			}
			err := validateChatRequestSemantics(&req)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestValidateChatRequestSemanticsAllowsValidCombinations(t *testing.T) {
	body := []byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "please output JSON"}],
		"stream": true,
		"stream_options": {"include_usage": true},
		"temperature": 1.9,
		"logprobs": false,
		"top_logprobs": 2,
		"enable_thinking": true,
		"n": 1,
		"response_format": {"type": "json_object"}
	}`)

	var req openAIChatRequest
	require.NoError(t, json.Unmarshal(body, &req))
	assert.NoError(t, validateChatRequestSemantics(&req))
}

func TestValidateChatRequestSemanticsAllowsDocumentedIntegerBoundaries(t *testing.T) {
	body := []byte(`{
		"model": "main",
		"messages": [{"role": "user", "content": "hi"}],
		"n": 5,
		"temperature": 2,
		"top_p": 1,
		"top_k": 0,
		"top_logprobs": 0,
		"thinking_budget": 1
	}`)

	var req openAIChatRequest
	require.NoError(t, json.Unmarshal(body, &req))
	assert.NoError(t, validateChatRequestSemantics(&req))
}

// TestWriteResponseImageUsage preserves normalized SDK image details in both response modes.
func TestWriteResponseImageUsage(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("Stream=%t", stream), func(t *testing.T) {
			completion := &sdk.ChatCompletion{Usage: sdk.TokenUsage{
				PromptTokens: 600, CompletionTokens: 2, TotalTokens: 602,
				PromptTokensDetails: map[string]interface{}{"cached_tokens": 32, "image_tokens": 500, "text_tokens": 100},
			}}
			rr := httptest.NewRecorder()
			var usage openAIUsage
			if stream {
				chunks := make(chan sdk.ChatCompletionChunk)
				close(chunks)
				completion.Chunks = chunks
				(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", true, false, false, false, nil)
				events := streamDataEvents(rr.Body.String())
				require.NotEmpty(t, events)
				var chunk openAIChunk
				require.NoError(t, json.Unmarshal([]byte(events[len(events)-1]), &chunk))
				require.NotNil(t, chunk.Usage)
				assert.Empty(t, chunk.Choices)
				usage = *chunk.Usage
			} else {
				(&handler{}).writeResponse(rr, completion, "chatcmpl-test", 123, "main", false, false, false, nil)
				var response struct {
					Usage openAIUsage `json:"usage"`
				}
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
				usage = response.Usage
			}
			assert.Equal(t, 600, usage.PromptTokens)
			assert.Equal(t, 2, usage.CompletionTokens)
			assert.Equal(t, 602, usage.TotalTokens)
			assert.Equal(t, map[string]interface{}{"cached_tokens": float64(32), "image_tokens": float64(500), "text_tokens": float64(100)}, usage.PromptTokensDetails)
		})
	}
}

func TestWriteStreamSendsSeparateUsageChunk(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{Content: "hello"}
	close(chunks)

	completion := &sdk.ChatCompletion{
		Chunks: chunks,
		Usage: sdk.TokenUsage{
			PromptTokens:     1,
			CompletionTokens: 2,
			TotalTokens:      3,
			CompletionTokensDetails: map[string]interface{}{
				"reasoning_tokens": 1,
				"text_tokens":      1,
			},
		},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", true, false, false, false, nil)

	assert.Equal(t, "text/event-stream; charset=utf-8", rr.Header().Get("Content-Type"))

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 4)

	var roleChunk map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(events[0]), &roleChunk))
	assertChoiceHasNullLogprobs(t, roleChunk, 0)
	assertStreamChoiceOmitsMessage(t, roleChunk, 0)
	roleChoices := roleChunk["choices"].([]interface{})
	roleDelta := roleChoices[0].(map[string]interface{})["delta"].(map[string]interface{})
	assert.Equal(t, "assistant", roleDelta["role"])
	assert.Equal(t, "", roleDelta["content"])

	var contentChunk map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(events[1]), &contentChunk))
	assertChoiceHasNullLogprobs(t, contentChunk, 0)
	assertStreamChoiceOmitsMessage(t, contentChunk, 0)

	var finishChunk openAIChunk
	require.NoError(t, json.Unmarshal([]byte(events[2]), &finishChunk))
	require.Len(t, finishChunk.Choices, 1)
	require.Nil(t, finishChunk.Usage)
	require.NotNil(t, finishChunk.Choices[0].FinishReason)
	assert.Equal(t, "stop", *finishChunk.Choices[0].FinishReason)

	var usageChunk openAIChunk
	require.NoError(t, json.Unmarshal([]byte(events[3]), &usageChunk))
	assert.Empty(t, usageChunk.Choices)
	require.NotNil(t, usageChunk.Usage)
	assert.Equal(t, 1, usageChunk.Usage.PromptTokens)
	assert.Equal(t, 2, usageChunk.Usage.CompletionTokens)
	assert.Equal(t, 3, usageChunk.Usage.TotalTokens)
	assert.Equal(t, float64(1), usageChunk.Usage.CompletionTokensDetails["reasoning_tokens"])
	assert.Equal(t, float64(1), usageChunk.Usage.CompletionTokensDetails["text_tokens"])
}

func TestWriteStreamOmitsUsageChunkWhenNotRequested(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	close(chunks)

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{Chunks: chunks}, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)

	var finishChunk openAIChunk
	require.NoError(t, json.Unmarshal([]byte(events[1]), &finishChunk))
	require.Len(t, finishChunk.Choices, 1)
	assert.Nil(t, finishChunk.Usage)
}

func TestWriteStreamSendsSeparateFinishChunksForMultipleChoices(t *testing.T) {
	completion := &sdk.ChatCompletion{
		FinishChoices: []sdk.ChatCompletionChoice{
			{Index: 0, FinishReason: "stop"},
			{Index: 1, FinishReason: "stop"},
			{Index: 2, FinishReason: "stop"},
		},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 4)

	for i := 0; i < 3; i++ {
		var finishChunk openAIChunk
		require.NoError(t, json.Unmarshal([]byte(events[i+1]), &finishChunk))
		require.Len(t, finishChunk.Choices, 1)
		assert.Equal(t, i, finishChunk.Choices[0].Index)
		require.NotNil(t, finishChunk.Choices[0].FinishReason)
		assert.Equal(t, "stop", *finishChunk.Choices[0].FinishReason)
	}
}

func TestWriteStreamUsesChunksWithLogprobs(t *testing.T) {
	limit := 2
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{
		Content: "hello",
		Logprobs: json.RawMessage(`{
			"content": [{
				"token": "hello",
				"logprob": -0.1,
				"top_logprobs": [
					{"token": "hello", "logprob": -0.1},
					{"token": "hi", "logprob": -0.2},
					{"token": "hey", "logprob": -0.3}
				]
			}]
		}`),
	}
	close(chunks)

	completion := &sdk.ChatCompletion{
		Chunks:         chunks,
		FinishReason:   "stop",
		FinishLogprobs: json.RawMessage(`null`),
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, false, false, &limit)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 3)

	var contentChunk map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(events[1]), &contentChunk))
	choices := contentChunk["choices"].([]interface{})
	choice := choices[0].(map[string]interface{})
	assert.NotContains(t, choice, "message")
	delta := choice["delta"].(map[string]interface{})
	assert.NotContains(t, delta, "role")
	logprobs := choice["logprobs"].(map[string]interface{})
	content := logprobs["content"].([]interface{})
	token := content[0].(map[string]interface{})
	require.Len(t, token["top_logprobs"], 2)

	var finishChunk map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(events[2]), &finishChunk))
	assertChoiceHasNullLogprobs(t, finishChunk, 0)
}

func TestWriteStreamSkipsEmptyNullLogprobsChunks(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 2)
	chunks <- sdk.ChatCompletionChunk{Logprobs: json.RawMessage(`null`)}
	chunks <- sdk.ChatCompletionChunk{Content: "hello"}
	close(chunks)

	completion := &sdk.ChatCompletion{
		Chunks:       chunks,
		FinishReason: "stop",
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 3)

	var contentChunk map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(events[1]), &contentChunk))
	choices := contentChunk["choices"].([]interface{})
	choice := choices[0].(map[string]interface{})
	delta := choice["delta"].(map[string]interface{})
	assert.Equal(t, "hello", delta["content"])
}

func TestWriteStreamPreservesBackendToolCallFinishReason(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_1", Type: "function", Name: "lookup", Arguments: `{"q":"hi"}`}}}
	close(chunks)

	completion := &sdk.ChatCompletion{
		Chunks:        chunks,
		FinishChoices: []sdk.ChatCompletionChoice{{Index: 0, FinishReason: "stop"}},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)

	var toolChunk map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(events[0]), &toolChunk))
	choices := toolChunk["choices"].([]interface{})
	choice := choices[0].(map[string]interface{})
	delta := choice["delta"].(map[string]interface{})
	assert.Equal(t, "assistant", delta["role"])
	assert.Contains(t, delta, "tool_calls")

	var finishChunk openAIChunk
	require.NoError(t, json.Unmarshal([]byte(events[len(events)-1]), &finishChunk))
	require.Len(t, finishChunk.Choices, 1)
	require.NotNil(t, finishChunk.Choices[0].FinishReason)
	assert.Equal(t, "stop", *finishChunk.Choices[0].FinishReason)
}

// TestWriteStreamToolCallFirstUsesSSEHeaders verifies a tool-only first chunk commits the streaming response headers.
func TestWriteStreamToolCallFirstUsesSSEHeaders(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{ServiceTier: "ptu_fast", ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_1", Type: "function", Name: "lookup", Arguments: `{}`}}}
	close(chunks)

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{
		Chunks:        chunks,
		ServiceTier:   "ptu_fast",
		FinishChoices: []sdk.ChatCompletionChoice{{Index: 0, FinishReason: "tool_calls"}},
	}, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	result := rr.Result()
	defer result.Body.Close()
	assert.Equal(t, http.StatusOK, result.StatusCode)
	assert.Equal(t, "text/event-stream; charset=utf-8", result.Header.Get("Content-Type"))
	assert.Equal(t, "no-cache", result.Header.Get("Cache-Control"))
	assert.Equal(t, "keep-alive", result.Header.Get("Connection"))
	assert.Equal(t, "no", result.Header.Get("X-Accel-Buffering"))

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)
	assert.Contains(t, events[0], `"x_service_tier":"ptu_fast"`)
	assert.Contains(t, events[0], `"tool_calls"`)
}

// TestWriteStreamEmitsTextAndToolsFromOneChunk verifies one backend choice update is fully represented in OpenAI SSE output.
func TestWriteStreamEmitsTextAndToolsFromOneChunk(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{
		Index:   0,
		Content: "checking",
		ToolCalls: []sdk.ToolCallDelta{{
			Index:     0,
			ID:        "call_1",
			Type:      "function",
			Name:      "get_weather",
			Arguments: `{"city":"Hangzhou"}`,
		}},
	}
	close(chunks)

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{
		Chunks:        chunks,
		FinishChoices: []sdk.ChatCompletionChoice{{Index: 0, FinishReason: "tool_calls"}},
	}, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 4)
	for _, event := range events {
		var chunk openAIChunk
		require.NoError(t, json.Unmarshal([]byte(event), &chunk))
		require.Len(t, chunk.Choices, 1)
		assert.Equal(t, 0, chunk.Choices[0].Index)
	}
	assert.Contains(t, events[1], `"content":"checking"`)
	assert.Contains(t, events[2], `"tool_calls"`)
	assert.Contains(t, events[2], `"name":"get_weather"`)
	assert.Contains(t, events[2], `"arguments":"{\"city\":\"Hangzhou\"}"`)
}

func TestWriteStreamSkipsEmptyToolCallFragments(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 2)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_1", Type: "function", Name: "lookup", Arguments: `{"q":"hi"}`}}}
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0}}}
	close(chunks)

	completion := &sdk.ChatCompletion{
		Chunks:        chunks,
		FinishChoices: []sdk.ChatCompletionChoice{{Index: 0, FinishReason: "tool_calls"}},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)

	var toolChunk map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(events[0]), &toolChunk))
	choices := toolChunk["choices"].([]interface{})
	choice := choices[0].(map[string]interface{})
	delta := choice["delta"].(map[string]interface{})
	toolCalls := delta["tool_calls"].([]interface{})
	require.Len(t, toolCalls, 1)
	tc := toolCalls[0].(map[string]interface{})
	assert.Contains(t, tc, "function")
}

func TestWriteStreamMapsLegacyFunctionCallFinishReason(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_1", Type: "function", Name: "lookup", Arguments: `{"q":"hi"}`}}}
	close(chunks)

	completion := &sdk.ChatCompletion{
		Chunks:        chunks,
		FinishChoices: []sdk.ChatCompletionChoice{{Index: 0, FinishReason: "tool_calls"}},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, true, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)

	var functionChunk map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(events[0]), &functionChunk))
	choices := functionChunk["choices"].([]interface{})
	choice := choices[0].(map[string]interface{})
	delta := choice["delta"].(map[string]interface{})
	assert.Equal(t, "assistant", delta["role"])
	assert.Contains(t, delta, "function_call")

	var finishChunk openAIChunk
	require.NoError(t, json.Unmarshal([]byte(events[len(events)-1]), &finishChunk))
	require.Len(t, finishChunk.Choices, 1)
	require.NotNil(t, finishChunk.Choices[0].FinishReason)
	assert.Equal(t, "function_call", *finishChunk.Choices[0].FinishReason)
}

// TestWriteStreamLegacyFunctionCallFirstUsesSSEHeaders verifies the legacy function-call path initializes the stream too.
func TestWriteStreamLegacyFunctionCallFirstUsesSSEHeaders(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{ServiceTier: "ptu_fast", ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_1", Type: "function", Name: "lookup", Arguments: `{}`}}}
	close(chunks)

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, &sdk.ChatCompletion{
		Chunks:        chunks,
		ServiceTier:   "ptu_fast",
		FinishChoices: []sdk.ChatCompletionChoice{{Index: 0, FinishReason: "tool_calls"}},
	}, "chatcmpl-test", 123, "main", false, false, true, false, nil)

	result := rr.Result()
	defer result.Body.Close()
	assert.Equal(t, "text/event-stream; charset=utf-8", result.Header.Get("Content-Type"))
	assert.Equal(t, "no-cache", result.Header.Get("Cache-Control"))
	assert.Equal(t, "keep-alive", result.Header.Get("Connection"))
	assert.Equal(t, "no", result.Header.Get("X-Accel-Buffering"))

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)
	assert.Contains(t, events[0], `"x_service_tier":"ptu_fast"`)
	assert.Contains(t, events[0], `"function_call"`)
}

func TestWriteStreamToolChoiceNoneSuppressesToolFinishReason(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_1", Type: "function", Name: "lookup", Arguments: `{"q":"hi"}`}}}
	close(chunks)

	completion := &sdk.ChatCompletion{
		Chunks:        chunks,
		FinishChoices: []sdk.ChatCompletionChoice{{Index: 0, FinishReason: "tool_calls"}},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, true, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)

	var finishChunk openAIChunk
	require.NoError(t, json.Unmarshal([]byte(events[len(events)-1]), &finishChunk))
	require.Len(t, finishChunk.Choices, 1)
	require.NotNil(t, finishChunk.Choices[0].FinishReason)
	assert.Equal(t, "stop", *finishChunk.Choices[0].FinishReason)
}

func TestWriteStreamPreservesChoiceIndexes(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 3)
	chunks <- sdk.ChatCompletionChunk{Index: 0, Content: "hello"}
	chunks <- sdk.ChatCompletionChunk{Index: 1, Content: "hi"}
	chunks <- sdk.ChatCompletionChunk{Index: 2, Content: "hey"}
	close(chunks)

	completion := &sdk.ChatCompletion{
		Chunks: chunks,
		FinishChoices: []sdk.ChatCompletionChoice{
			{Index: 0, FinishReason: "stop"},
			{Index: 1, FinishReason: "stop"},
			{Index: 2, FinishReason: "stop"},
		},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 9)

	for i := 0; i < 3; i++ {
		var finishChunk openAIChunk
		require.NoError(t, json.Unmarshal([]byte(events[6+i]), &finishChunk))
		require.Len(t, finishChunk.Choices, 1)
		assert.Equal(t, i, finishChunk.Choices[0].Index)
		require.NotNil(t, finishChunk.Choices[0].FinishReason)
		assert.Equal(t, "stop", *finishChunk.Choices[0].FinishReason)
	}
}

func TestWriteStreamErrorBeforeFirstChunkWritesOpenAIError(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	close(chunks)

	completion := &sdk.ChatCompletion{
		RequestID: "gateway-err",
		Chunks:    chunks,
		Error:     &sdk.APIError{StatusCode: 400, Message: "when using `top_logprobs`, `logprobs` must be set to true"},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	assert.Equal(t, 400, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	assert.NotContains(t, rr.Body.String(), "data:")

	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "gateway-err", env.RequestID)
	assert.Equal(t, "invalid_request_error", env.Error.Type)
	assert.Equal(t, "invalid_parameter_error", env.Error.Code)
	assert.Contains(t, env.Error.Message, "top_logprobs")
}

// TestWriteStreamHTTPErrorUsesGatewayRequestID verifies HTTP errors never fall back to the SDK task id.
func TestWriteStreamHTTPErrorUsesGatewayRequestID(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	close(chunks)

	completion := &sdk.ChatCompletion{
		RequestID: "gateway-request-id",
		TaskID:    "local-task-id",
		Chunks:    chunks,
		Error:     &sdk.APIError{StatusCode: http.StatusInternalServerError, Message: "backend failed"},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "gateway-request-id", env.RequestID)
	assert.Equal(t, []string{"gateway-request-id"}, rr.Result().Header["x-request-id"])
}

func TestWriteStreamHTTPUsesRetriedGatewayRequestID(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	completion := &sdk.ChatCompletion{
		RequestID:    "initial-request-id",
		Chunks:       chunks,
		FinishReason: "stop",
	}

	go func() {
		completion.RequestID = "retry-request-id"
		chunks <- sdk.ChatCompletionChunk{Content: "hello"}
		close(chunks)
	}()

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-initial-request-id", 123, "main", false, false, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 3)
	assert.Equal(t, []string{"retry-request-id"}, rr.Result().Header["x-request-id"])
	for _, event := range events {
		var chunk openAIChunk
		require.NoError(t, json.Unmarshal([]byte(event), &chunk))
		assert.Equal(t, "chatcmpl-retry-request-id", chunk.ID)
	}
}

func TestWriteStreamHTTPUsesInitialGatewayRequestIDWithoutRecovery(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{Content: "hello"}
	close(chunks)
	completion := &sdk.ChatCompletion{
		RequestID:    "gateway-request-id",
		Chunks:       chunks,
		FinishReason: "stop",
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-local-id", 123, "main", false, false, false, false, nil)

	for _, event := range streamDataEvents(rr.Body.String()) {
		var chunk openAIChunk
		require.NoError(t, json.Unmarshal([]byte(event), &chunk))
		assert.Equal(t, "chatcmpl-gateway-request-id", chunk.ID)
	}
}

func TestWriteStreamHTTPErrorUsesRetriedGatewayRequestID(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	completion := &sdk.ChatCompletion{
		RequestID: "initial-request-id",
		Chunks:    chunks,
	}

	go func() {
		completion.RequestID = "retry-request-id"
		completion.Error = &sdk.APIError{StatusCode: http.StatusInternalServerError, Message: "retry failed"}
		close(chunks)
	}()

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-initial-request-id", 123, "main", false, false, false, false, nil)

	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "chatcmpl-retry-request-id", env.ID)
	assert.Equal(t, "retry-request-id", env.RequestID)
}

func TestWriteStreamHTTPErrorBeforeFirstChunkUsesErrorRequestID(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	close(chunks)
	completion := &sdk.ChatCompletion{
		RequestID: "initial-request-id",
		Chunks:    chunks,
		Error: &sdk.APIError{
			StatusCode: http.StatusBadGateway,
			Message:    "retry stream failed to open",
			RequestID:  "retry-request-id",
		},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-local-id", 123, "main", false, false, false, false, nil)

	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "chatcmpl-retry-request-id", env.ID)
	assert.Equal(t, "retry-request-id", env.RequestID)
	assert.Equal(t, []string{"retry-request-id"}, rr.Result().Header["x-request-id"])
}

func TestWriteStreamHTTPEmptySuccessUsesLatestGatewayRequestID(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	completion := &sdk.ChatCompletion{RequestID: "initial-request-id", Chunks: chunks}
	go func() {
		completion.RequestID = "retry-request-id"
		close(chunks)
	}()

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-local-id", 123, "main", false, false, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)
	assert.Equal(t, []string{"retry-request-id"}, rr.Result().Header["x-request-id"])
	for _, event := range events {
		var chunk openAIChunk
		require.NoError(t, json.Unmarshal([]byte(event), &chunk))
		assert.Equal(t, "chatcmpl-retry-request-id", chunk.ID)
	}
}

func TestWriteStreamHTTPErrorAfterChunkUsesRetriedGatewayRequestID(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	completion := &sdk.ChatCompletion{
		RequestID: "initial-request-id",
		Chunks:    chunks,
	}

	go func() {
		completion.RequestID = "retry-request-id"
		chunks <- sdk.ChatCompletionChunk{Content: "partial"}
		completion.Error = errors.New("stream reset")
		close(chunks)
	}()

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-initial-request-id", 123, "main", false, false, false, false, nil)

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 3)
	for _, event := range events {
		var payload map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(event), &payload))
		assert.Equal(t, "chatcmpl-retry-request-id", payload["id"])
	}
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal([]byte(events[2]), &env))
	assert.Equal(t, "retry-request-id", env.RequestID)
	assert.Equal(t, []string{"retry-request-id"}, rr.Result().Header["x-request-id"])
}

func TestWriteCompletionsStreamHTTPUsesRetriedGatewayRequestID(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	completion := &sdk.ChatCompletion{
		RequestID: "initial-request-id",
		Chunks:    chunks,
	}

	go func() {
		completion.RequestID = "retry-request-id"
		chunks <- sdk.ChatCompletionChunk{Content: "hello"}
		close(chunks)
	}()

	rr := httptest.NewRecorder()
	(&handler{}).writeCompletionsStream(rr, completion, "cmpl-initial-request-id", 123, "main")

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)
	for _, event := range events {
		var chunk openAIChunk
		require.NoError(t, json.Unmarshal([]byte(event), &chunk))
		assert.Equal(t, "cmpl-retry-request-id", chunk.ID)
	}
}

func TestWriteCompletionsStreamHTTPErrorAfterChunkUsesRetriedGatewayRequestID(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk)
	completion := &sdk.ChatCompletion{RequestID: "initial-request-id", Chunks: chunks}
	go func() {
		completion.RequestID = "retry-request-id"
		chunks <- sdk.ChatCompletionChunk{Content: "partial"}
		completion.Error = errors.New("stream reset")
		close(chunks)
	}()

	rr := httptest.NewRecorder()
	(&handler{}).writeCompletionsStream(rr, completion, "cmpl-local-id", 123, "main")

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)
	for _, event := range events {
		var payload map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(event), &payload))
		assert.Equal(t, "cmpl-retry-request-id", payload["id"])
	}
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal([]byte(events[1]), &env))
	assert.Equal(t, "retry-request-id", env.RequestID)
}

// TestWriteCompletionsStreamErrorAfterFirstChunkStopsWithoutSuccess verifies legacy completions streams use the same terminal error behavior.
func TestWriteCompletionsStreamErrorAfterFirstChunkStopsWithoutSuccess(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{Content: "partial"}
	close(chunks)
	completion := &sdk.ChatCompletion{
		RequestID: "gateway-request-id",
		Chunks:    chunks,
		Error:     &sdk.APIError{StatusCode: http.StatusInternalServerError, Message: "backend failed"},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeCompletionsStream(rr, completion, "cmpl-gateway-request-id", 123, "main")

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), `"message":"backend failed"`)
	assert.NotContains(t, rr.Body.String(), `"finish_reason":"stop"`)
	assert.NotContains(t, rr.Body.String(), "data: [DONE]")
}

func TestWriteStreamErrorAfterFirstChunkUsesOpenAIErrorEvent(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{Content: "partial"}
	close(chunks)

	completion := &sdk.ChatCompletion{
		RequestID: "gateway-request-id",
		Chunks:    chunks,
		Error: &sdk.APIError{
			StatusCode: http.StatusTooManyRequests,
			Code:       "Throttling",
			Message:    "rate limited",
		},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), "data: [DONE]")
	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 3)

	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal([]byte(events[2]), &env))
	assert.Equal(t, "rate_limit_error", env.Error.Type)
	assert.Equal(t, "Throttling", env.Error.Code)
	assert.Equal(t, "gateway-request-id", env.RequestID)
	assert.NotContains(t, rr.Body.String(), `"finish_reason":"stop"`)
}

// TestWriteStreamErrorAfterToolCallUsesOpenAIErrorEvent verifies a tool-first stream remains in SSE mode when it later fails.
func TestWriteStreamErrorAfterToolCallUsesOpenAIErrorEvent(t *testing.T) {
	chunks := make(chan sdk.ChatCompletionChunk, 1)
	chunks <- sdk.ChatCompletionChunk{ToolCalls: []sdk.ToolCallDelta{{Index: 0, ID: "call_1", Type: "function", Name: "lookup", Arguments: `{}`}}}
	close(chunks)

	completion := &sdk.ChatCompletion{
		RequestID: "gateway-request-id",
		Chunks:    chunks,
		Error: &sdk.APIError{
			StatusCode: http.StatusTooManyRequests,
			Code:       "Throttling",
			Message:    "rate limited",
		},
	}

	rr := httptest.NewRecorder()
	(&handler{}).writeStream(rr, completion, "chatcmpl-test", 123, "main", false, false, false, false, nil)

	result := rr.Result()
	defer result.Body.Close()
	assert.Equal(t, http.StatusOK, result.StatusCode)
	assert.Equal(t, "text/event-stream; charset=utf-8", result.Header.Get("Content-Type"))
	assert.Contains(t, rr.Body.String(), "data: [DONE]")

	events := streamDataEvents(rr.Body.String())
	require.Len(t, events, 2)
	assert.Contains(t, events[0], `"tool_calls"`)
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal([]byte(events[1]), &env))
	assert.Equal(t, "rate_limit_error", env.Error.Type)
	assert.Equal(t, "Throttling", env.Error.Code)
	assert.Equal(t, "gateway-request-id", env.RequestID)
}

func TestWriteOpenAIErrorModelStudioEnvelope4xx(t *testing.T) {
	rr := httptest.NewRecorder()
	writeOpenAIError(rr, 400, "Type of presence_penalty should be float", "", "")

	assert.Equal(t, 400, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))

	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "Type of presence_penalty should be float", env.Error.Message)
	assert.Equal(t, "invalid_request_error", env.Error.Type)
	assert.Equal(t, "invalid_parameter_error", env.Error.Code)
	assert.Nil(t, env.Error.Param)
	assert.NotEmpty(t, env.RequestID)
	assert.Equal(t, "chatcmpl-"+env.RequestID, env.ID)

	// Param must serialize as JSON null (not omitted).
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
	var errObj map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw["error"], &errObj))
	assert.Equal(t, "null", string(errObj["param"]))
}

func TestWriteOpenAIErrorModelStudioEnvelope5xx(t *testing.T) {
	rr := httptest.NewRecorder()
	writeOpenAIError(rr, 500, "boom", "", "")

	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "api_error", env.Error.Type)
	assert.Equal(t, "internal_error", env.Error.Code)
}

func TestWriteOpenAIErrorCustomCode(t *testing.T) {
	rr := httptest.NewRecorder()
	writeOpenAIError(rr, 429, "rate limit", "rate_limit_exceeded", "")

	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "rate_limit_exceeded", env.Error.Code)
	assert.Equal(t, "rate_limit_error", env.Error.Type)
}

func TestOpenAIErrorContractByStatus(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		wantType string
		wantCode string
	}{
		{name: "bad request", status: http.StatusBadRequest, wantType: "invalid_request_error", wantCode: "invalid_parameter_error"},
		{name: "authentication", status: http.StatusUnauthorized, wantType: "authentication_error", wantCode: "invalid_api_key"},
		{name: "permission", status: http.StatusForbidden, wantType: "permission_error", wantCode: "permission_denied"},
		{name: "body too large", status: http.StatusRequestEntityTooLarge, wantType: "invalid_request_error", wantCode: "request_body_too_large"},
		{name: "rate limit", status: http.StatusTooManyRequests, wantType: "rate_limit_error", wantCode: "rate_limit_exceeded"},
		{name: "server", status: http.StatusInternalServerError, wantType: "api_error", wantCode: "internal_error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotType, gotCode := openAIErrorContract(tt.status, "")
			assert.Equal(t, tt.wantType, gotType)
			assert.Equal(t, tt.wantCode, gotCode)
		})
	}
}

func TestOpenAIErrorContractPreservesExplicitCode(t *testing.T) {
	gotType, gotCode := openAIErrorContract(http.StatusTooManyRequests, "Throttling")
	assert.Equal(t, "rate_limit_error", gotType)
	assert.Equal(t, "Throttling", gotCode)
}

func TestWriteOpenAIErrorUsesPassedRequestID(t *testing.T) {
	rr := httptest.NewRecorder()
	writeOpenAIError(rr, 400, "x", "", "fixed-task-id")

	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "fixed-task-id", env.RequestID)
	assert.Equal(t, "chatcmpl-fixed-task-id", env.ID)
}

func TestWriteSDKErrorUsesAPIErrorRequestID(t *testing.T) {
	rr := httptest.NewRecorder()
	writeSDKError(rr, &sdk.APIError{StatusCode: http.StatusInternalServerError, Message: "backend failed", RequestID: "gateway-req-001"}, "local-req")

	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "gateway-req-001", env.RequestID)
	assert.Equal(t, "chatcmpl-gateway-req-001", env.ID)
}

func TestSDKErrorDetailsKeepsLocalErrorStatusAndGatewayRequestID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"request_id":"gateway-key-neg-001","output":{"protocol_version":999}}`))
	}))
	defer server.Close()

	client, err := sdk.NewClient(&sdk.Options{
		Endpoint:                  server.URL + "/api/v1/services",
		APIKey:                    "test-api-key",
		Model:                     "test-model",
		DisableTransparencyReport: true,
	})
	require.NoError(t, err)
	defer client.Close()

	_, err = client.Chat(context.Background(), &sdk.ChatCompletionRequest{
		Messages: []sdk.Message{{Role: "user", Content: "hello"}},
	})
	require.Error(t, err)

	status, message, requestID := sdkErrorDetails(err, "proxy-local-id")
	assert.Equal(t, http.StatusInternalServerError, status)
	assert.Contains(t, message, "unsupported protocol_version")
	assert.Equal(t, "gateway-key-neg-001", requestID)
}

func TestJSONUnmarshalMessageRewritesTypeError(t *testing.T) {
	var req openAIChatRequest
	err := json.Unmarshal([]byte(`{"presence_penalty":"a"}`), &req)
	require.Error(t, err)
	assert.Equal(t, "Type of presence_penalty should be float", jsonUnmarshalMessage(err))
}

func TestJSONUnmarshalMessageRewritesMaxLengthTypeError(t *testing.T) {
	var req openAIChatRequest
	err := json.Unmarshal([]byte(`{"max_length":"a"}`), &req)
	require.Error(t, err)
	assert.Equal(t, "max_length must be a positive integer", jsonUnmarshalMessage(err))
}

func TestJSONUnmarshalMessageRewritesTemperatureTypeError(t *testing.T) {
	var req openAIChatRequest
	err := json.Unmarshal([]byte(`{"temperature":"4.0"}`), &req)
	require.Error(t, err)
	assert.Equal(t, "'temperature' must be Float", jsonUnmarshalMessage(err))
}

func TestJSONUnmarshalMessageRejectsFractionalIntegerParameters(t *testing.T) {
	for _, field := range []string{
		"n",
		"max_tokens",
		"max_completion_tokens",
		"max_length",
		"top_k",
		"top_logprobs",
		"thinking_budget",
	} {
		t.Run(field, func(t *testing.T) {
			var req openAIChatRequest
			err := json.Unmarshal([]byte(fmt.Sprintf(`{"%s":5.555}`, field)), &req)
			require.Error(t, err)
			assert.Contains(t, jsonUnmarshalMessage(err), "integer")
		})
	}
}

func TestJSONUnmarshalMessageRewritesMessagesTypeError(t *testing.T) {
	var req openAIChatRequest
	err := json.Unmarshal([]byte(`{"messages":"[{\"role\":\"user\",\"content\":\"hi\"}]"}`), &req)
	require.Error(t, err)
	assert.Equal(t, "message must be json_object", jsonUnmarshalMessage(err))
}

func TestJSONUnmarshalMessageRewritesContentObjectError(t *testing.T) {
	msgs, _ := parseInboundMessages([]byte(`{"messages":[
		{"role":"system","content":"hi"},
		{"role":"user","content":{"type":"text","text":"hi"}}
	]}`))
	err := validateInboundMessageContent(msgs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "messages.1.content")
	assert.Contains(t, err.Error(), "input should be a valid string or list")
}

func TestValidateInboundMessageContentAcceptsStringListItems(t *testing.T) {
	msgs, _ := parseInboundMessages([]byte(`{"messages":[
		{"role":"user","content":"hi"},
		{"role":"assistant","content":["id","choices"]}
	]}`))
	err := validateInboundMessageContent(msgs)
	require.NoError(t, err)
}

func TestValidateInboundMessageContentRejectsOtherScalarListItems(t *testing.T) {
	msgs, _ := parseInboundMessages([]byte(`{"messages":[
		{"role":"assistant","content":[42]}
	]}`))
	err := validateInboundMessageContent(msgs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "if content is list. item must be dict")
}

func TestConvertOpenAIMessagesToSDKNormalizesStringContentPart(t *testing.T) {
	var req openAIChatRequest
	err := json.Unmarshal([]byte(`{
		"model":"main",
		"messages":[{
			"role":"user",
			"content":[
				{"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8="}},
				"describe it"
			]
		}]
	}`), &req)
	require.NoError(t, err)

	messages := convertOpenAIMessagesToSDK(req.Messages)
	require.Len(t, messages, 1)
	require.Len(t, messages[0].ContentParts, 2)
	assert.Equal(t, "text", messages[0].ContentParts[1].Type)
	assert.Equal(t, "describe it", messages[0].ContentParts[1].Text)
}

// TestConvertOpenAIMessagesToSDKPreservesImageURLContent verifies OpenAI image parts reach the SDK layer.
func TestConvertOpenAIMessagesToSDKPreservesImageURLContent(t *testing.T) {
	var req openAIChatRequest
	err := json.Unmarshal([]byte(`{
		"model":"main",
		"messages":[{
			"role":"user",
			"content":[
				{"type":"text","text":"describe it"},
				{"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8=","detail":"auto"}}
			]
		}]
	}`), &req)
	require.NoError(t, err)

	messages := convertOpenAIMessagesToSDK(req.Messages)
	require.Len(t, messages, 1)
	require.Len(t, messages[0].ContentParts, 2)
	assert.Empty(t, messages[0].Content)
	assert.Equal(t, "text", messages[0].ContentParts[0].Type)
	assert.Equal(t, "describe it", messages[0].ContentParts[0].Text)
	require.NotNil(t, messages[0].ContentParts[1].ImageURL)
	assert.Equal(t, "data:image/png;base64,aGVsbG8=", messages[0].ContentParts[1].ImageURL.URL)
	assert.Equal(t, "auto", messages[0].ContentParts[1].ImageURL.Detail)
}

func TestOpenAIToolCallAcceptsStringIndex(t *testing.T) {
	var tc openAIToolCall
	err := json.Unmarshal([]byte(`{
		"id":"call_1",
		"index":"0",
		"type":"function",
		"function":{"name":"lookup","arguments":"{}"}
	}`), &tc)
	require.NoError(t, err)
	require.NotNil(t, tc.Index)
	assert.Equal(t, 0, *tc.Index)
	assert.Equal(t, "call_1", tc.ID)
	assert.Equal(t, "function", tc.Type)
	assert.Equal(t, "lookup", tc.Function.Name)
}

func TestOpenAIToolCallRejectsNonNumericStringIndex(t *testing.T) {
	var tc openAIToolCall
	err := json.Unmarshal([]byte(`{
		"id":"call_1",
		"index":"bad",
		"type":"function",
		"function":{"name":"lookup","arguments":"{}"}
	}`), &tc)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "index must be integer")
}

func TestWriteSDKErrorMapsValidationErrorTo400(t *testing.T) {
	rr := httptest.NewRecorder()
	writeSDKError(rr, &sdk.ValidationError{Message: "messages are required"}, "task-1")

	assert.Equal(t, 400, rr.Code)
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "messages are required", env.Error.Message)
	assert.Equal(t, "invalid_request_error", env.Error.Type)
	assert.Equal(t, "invalid_parameter_error", env.Error.Code)
	assert.Equal(t, "task-1", env.RequestID)
	assert.NotContains(t, rr.Result().Header, "x-request-id")
}

func TestWriteSDKErrorMapsAPIErrorWithStatusCode(t *testing.T) {
	rr := httptest.NewRecorder()
	writeSDKError(rr, &sdk.APIError{StatusCode: 400, Message: "Type of presence_penalty should be float"}, "task-x")

	assert.Equal(t, 400, rr.Code)
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "Type of presence_penalty should be float", env.Error.Message)
	assert.Equal(t, "invalid_parameter_error", env.Error.Code)
	assert.Equal(t, "task-x", env.RequestID)
}

func TestWriteSDKErrorPreservesBackendCode(t *testing.T) {
	rr := httptest.NewRecorder()
	writeSDKError(rr, &sdk.APIError{
		StatusCode: http.StatusTooManyRequests,
		Code:       "Throttling",
		Message:    "rate limited",
	}, "task-x")

	assert.Equal(t, http.StatusTooManyRequests, rr.Code)
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "Throttling", env.Error.Code)
	assert.Equal(t, "task-x", env.RequestID)
}

func TestWriteSDKErrorFallsBackTo500ForUnknownError(t *testing.T) {
	rr := httptest.NewRecorder()
	writeSDKError(rr, fmt.Errorf("ws closed"), "")
	assert.Equal(t, 500, rr.Code)
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "api_error", env.Error.Type)
	assert.Equal(t, "internal_error", env.Error.Code)
}

// TestWriteSDKErrorFallsBackTo500WhenAPIStatusMissing locks the existing gateway-error fallback and request-id propagation behavior.
func TestWriteSDKErrorFallsBackTo500WhenAPIStatusMissing(t *testing.T) {
	rr := httptest.NewRecorder()
	writeSDKError(rr, &sdk.APIError{
		Code:      "InternalError",
		Message:   "backend failed",
		RequestID: "gateway-request-id",
	}, "local-request-id")

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	var env openAIErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
	assert.Equal(t, "api_error", env.Error.Type)
	assert.Equal(t, "InternalError", env.Error.Code)
	assert.Equal(t, "backend failed", env.Error.Message)
	assert.Equal(t, "gateway-request-id", env.RequestID)
}

func TestJSONUnmarshalMessageFallsBackToOriginal(t *testing.T) {
	var req openAIChatRequest
	err := json.Unmarshal([]byte(`not json`), &req)
	require.Error(t, err)
	assert.Contains(t, jsonUnmarshalMessage(err), "invalid JSON: ")
}

func streamDataEvents(body string) []string {
	var events []string
	for _, block := range strings.Split(body, "\n\n") {
		block = strings.TrimSpace(block)
		if !strings.HasPrefix(block, "data: ") {
			continue
		}
		data := strings.TrimPrefix(block, "data: ")
		if data == "[DONE]" {
			continue
		}
		events = append(events, data)
	}
	return events
}

func assertChoiceHasNullLogprobs(t *testing.T, chunk map[string]interface{}, index int) {
	t.Helper()

	choices, ok := chunk["choices"].([]interface{})
	require.True(t, ok)
	require.Greater(t, len(choices), index)

	choice, ok := choices[index].(map[string]interface{})
	require.True(t, ok)
	require.Contains(t, choice, "logprobs")
	assert.Nil(t, choice["logprobs"])
}

func assertStreamChoiceOmitsMessage(t *testing.T, chunk map[string]interface{}, index int) {
	t.Helper()

	choices, ok := chunk["choices"].([]interface{})
	require.True(t, ok)
	require.Greater(t, len(choices), index)

	choice, ok := choices[index].(map[string]interface{})
	require.True(t, ok)
	assert.NotContains(t, choice, "message")
}

func TestReadRequestBodyRejectsOversizedBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("12345"))
	rr := httptest.NewRecorder()

	body, err := readRequestBodyWithLimit(rr, req, 4)

	require.ErrorIs(t, err, errRequestBodyTooLarge)
	assert.Nil(t, body)

	writeRequestBodyError(rr, err)
	assert.Equal(t, http.StatusRequestEntityTooLarge, rr.Code)
}

func TestHTTPConcurrencyLimitReturnsRateLimit(t *testing.T) {
	h := &handler{inferenceSlots: make(chan struct{}, 1)}
	require.True(t, h.acquireInferenceSlot(httptest.NewRecorder(), "request-1"))
	defer h.releaseInferenceSlot()

	recorder := httptest.NewRecorder()
	assert.False(t, h.acquireInferenceSlot(recorder, "request-2"))
	assert.Equal(t, http.StatusTooManyRequests, recorder.Code)
	assert.Contains(t, recorder.Body.String(), `"code":"rate_limit_exceeded"`)
}

func TestReasoningHistoryProxyPreservesSuppliedHistory(t *testing.T) {
	// Supplied history is preserved without a separate flag and absent history remains omitted.
	var request openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{"messages":[{"role":"user","content":"question"},{"role":"assistant","content":null,"reasoning_content":"plan\n  ","tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":"result"}]}`), &request))
	enabled := convertOpenAIMessagesToSDK(request.Messages)
	assert.Equal(t, "plan\n  ", enabled[1].ReasoningContent)
	assert.Equal(t, "call_1", enabled[1].ToolCalls[0].ID)
	assert.Equal(t, "call_1", enabled[2].ToolCallID)
	assert.Equal(t, "plan\n  ", request.Messages[1].ReasoningContent)
	request.Messages[1].ReasoningContent = ""
	omitted, err := json.Marshal(convertOpenAIMessagesToSDK(request.Messages))
	require.NoError(t, err)
	assert.NotContains(t, string(omitted), "reasoning_content")
}

func TestReasoningHistoryProxyRejectsNonAssistantHistory(t *testing.T) {
	// Replay must reject invalid roles before system normalization can discard the field.
	for _, role := range []string{"system", "user", "tool"} {
		t.Run(role, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"test","messages":[{"role":"`+role+`","content":"text","reasoning_content":"invalid"}]}`))
			(&handler{}).ServeHTTP(recorder, req)
			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Contains(t, recorder.Body.String(), "reasoning_content")
		})
	}
}

// TestRequestsPassThroughAPIKey verifies both inference endpoints propagate the request credential and gateway errors.
func TestRequestsPassThroughAPIKey(t *testing.T) {
	t.Setenv("CMAAS_GATEWAY_EXTRA_HEADERS", "")
	calls := make(chan struct{}, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- struct{}{}
		assert.Equal(t, "Bearer request-key", r.Header.Get("Authorization"))
		assert.Empty(t, r.Header.Get("X-Untrusted"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"code":"AccessDenied","message":"model permission denied","request_id":"gateway-auth-id"}`)
	}))
	defer server.Close()
	mgr, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
		Options: sdk.Options{
			Endpoint: server.URL + "/api/v1/services", APIKey: "must-not-be-used",
			DisableTransparencyReport: true,
		},
		APIKeyPassthrough: true,
	})
	require.NoError(t, err)
	defer mgr.Close()
	h := &handler{manager: mgr}
	for _, endpoint := range []struct{ path, body string }{
		{"/v1/chat/completions", `{"model":"model","messages":[{"role":"user","content":"hello"}],"stream":%t}`},
		{"/v1/completions", `{"model":"model","prompt":"hello","stream":%t}`},
	} {
		for _, stream := range []bool{false, true} {
			for _, authorization := range []string{"", "Basic secret", "Bearer request-key"} {
				req := httptest.NewRequest(http.MethodPost, endpoint.path, strings.NewReader(fmt.Sprintf(endpoint.body, stream)))
				req.Header.Set("Authorization", authorization)
				req.Header.Set("X-Untrusted", "not-forwarded")
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, req)
				var response openAIErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
				if authorization == "Bearer request-key" {
					assert.Equal(t, http.StatusForbidden, rr.Code)
					assert.Equal(t, "AccessDenied", response.Error.Code)
					assert.Equal(t, "gateway-auth-id", response.RequestID)
				} else {
					assert.Equal(t, http.StatusUnauthorized, rr.Code)
					assert.Equal(t, "invalid_api_key", response.Error.Code)
				}
				assert.NotContains(t, rr.Body.String(), "secret")
				assert.NotContains(t, rr.Body.String(), "request-key")
			}
		}
	}
	assert.Len(t, calls, 4, "invalid credentials must not trigger negotiation")
}

// TestRequestsForwardModel checks the model sent by each handler, stopping at key negotiation.
func TestRequestsForwardModel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Model string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"code": "AccessDenied", "message": request.Model, "request_id": "gateway-id",
		})
	}))
	t.Cleanup(server.Close)
	mgr, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
		Options: sdk.Options{
			Endpoint: server.URL + "/api/v1/services", APIKey: "test-only",
			DisableTransparencyReport: true,
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { mgr.Close() })
	for _, tc := range []struct {
		name                   string
		models                 []string
		alias, requested, want string
	}{
		{name: "no configuration", requested: "C", want: "C"},
		{name: "outside single model", models: []string{"A"}, requested: "C", want: "C"},
		{name: "outside model list", models: []string{"A", "B"}, requested: "C", want: "C"},
		{name: "alias", models: []string{"A"}, alias: "alias-A", requested: "alias-A", want: "A"},
		{name: "real alias target", models: []string{"A"}, alias: "alias-A", requested: "A", want: "A"},
		{name: "outside alias", models: []string{"A"}, alias: "alias-A", requested: "C", want: "C"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &handler{manager: mgr, models: tc.models, servedModelName: tc.alias}
			for _, endpoint := range []struct{ path, body string }{
				{"/v1/chat/completions", `{"model":%q,"messages":[{"role":"user","content":"hello"}]}`},
				{"/v1/completions", `{"model":%q,"prompt":"hello"}`},
			} {
				body := fmt.Sprintf(endpoint.body, tc.requested)
				req := httptest.NewRequest(http.MethodPost, endpoint.path, strings.NewReader(body))
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, req)
				require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
				var response struct {
					Error struct {
						Message string `json:"message"`
					} `json:"error"`
					RequestID string `json:"request_id"`
				}
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
				assert.Equal(t, tc.want, response.Error.Message)
				assert.Equal(t, "gateway-id", response.RequestID)
			}
		})
	}
}

// TestStaticModelLists covers both paths, empty arrays, multiple models, and alias presentation.
func TestStaticModelLists(t *testing.T) {
	for _, tc := range []struct {
		h    handler
		want []string
	}{
		{},
		{h: handler{models: []string{"A"}}, want: []string{"A"}},
		{h: handler{models: []string{"A", "B"}}, want: []string{"A", "B"}},
		{h: handler{models: []string{"A"}, servedModelName: "alias"}, want: []string{"alias"}},
	} {
		for _, path := range []string{"/v1/models", "/models"} {
			rr := httptest.NewRecorder()
			tc.h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
			require.Equal(t, http.StatusOK, rr.Code)
			var resp struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			require.NotNil(t, resp.Data)
			require.Len(t, resp.Data, len(tc.want))
			for i, name := range tc.want {
				assert.Equal(t, name, resp.Data[i].ID)
			}

		}
	}
}

// TestRequestsRejectEmptyModel checks every inference entry point before any backend call.
func TestRequestsRejectEmptyModel(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", "/v1/completions"} {
		for _, value := range []string{"", "   "} {
			body := fmt.Sprintf(`{"model":%q,"stream":%t,"messages":[{"role":"user","content":"hello"}],"prompt":"hello","max_tokens":16}`, value, false)
			rr := httptest.NewRecorder()
			(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Contains(t, rr.Body.String(), "model")
		}
	}
}

// TestChatCompletionsRequiresImageURL reports a missing image URL before SDK initialization.
func TestChatCompletionsRequiresImageURL(t *testing.T) {
	for _, part := range []string{
		`{"type":"image_url"}`,
		`{"type":"image_url","image_url":null}`,
		`{"type":"image_url","image_url":{}}`,
		`{"type":"image_url","image_url":{"url":null}}`,
		`{"type":"image_url","image_url":{"url":""}}`,
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", part, stream), func(t *testing.T) {
				body := fmt.Sprintf(`{"model":"test-model","stream":%t,"messages":[{"role":"user","content":[%s]}]}`, stream, part)
				rr := httptest.NewRecorder()
				(&handler{}).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body)))
				assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var env openAIErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
				assert.Equal(t, "invalid_parameter_error", env.Error.Code)
				assert.Equal(t, "messages[0].content[0].image_url.url is required", env.Error.Message)
			})
		}
	}
}

// TestChatCompletionsRejectsRemoteImages rejects external image sources before SDK initialization.
func TestChatCompletionsRejectsRemoteImages(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, url := range []string{"https://example.com/a.png", "http://127.0.0.1/a.png", "file:///image.png"} {
			body, err := json.Marshal(map[string]interface{}{
				"model": "test-model", "stream": stream,
				"messages": []map[string]interface{}{{"role": "user", "content": []map[string]interface{}{
					{"type": "image_url", "image_url": map[string]interface{}{"url": url}},
				}}},
			})
			require.NoError(t, err)
			recorder := httptest.NewRecorder()
			(&handler{}).ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body)))
			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Contains(t, recorder.Body.String(), "messages[0].content[0].image_url.url")
			assert.Contains(t, recorder.Body.String(), "remote URLs are not supported")
		}
	}
}

// TestChatCompletionsRejectsConflictingContent rejects conflicting fields before initializing the SDK for either response mode.
func TestChatCompletionsRejectsConflictingContent(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, content := range []string{
			`{"type":"text","text":"private-text","image_url":{"url":"data:image/png;base64,aGVsbG8="}}`,
			`{"type":"text","text":"","image_url":{}}`,
			`{"type":"image_url","text":"private-text","image_url":{"url":"data:image/png;base64,aGVsbG8="}}`,
			`{"type":"image_url","text":" ","image_url":{"url":"data:image/png;base64,aGVsbG8="}}`,
		} {
			body := fmt.Sprintf(`{"model":"test-model","stream":%t,"messages":[{"role":"user","content":[%s]}]}`, stream, content)
			recorder := httptest.NewRecorder()
			(&handler{}).ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body)))
			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Contains(t, recorder.Body.String(), "messages[0].content[0]")
			assert.Contains(t, recorder.Body.String(), "separate content parts")
			assert.NotContains(t, recorder.Body.String(), "private-text")
			assert.NotContains(t, recorder.Body.String(), "aGVsbG8=")
		}
	}
}

// TestChatRequestAllowsSeparateContent keeps mixed text/image parts, empty text and unrelated extension fields valid.
func TestChatRequestAllowsSeparateContent(t *testing.T) {
	var req openAIChatRequest
	require.NoError(t, json.Unmarshal([]byte(`{"model":"test-model","messages":[{"role":"user","content":[{"type":"text","text":"","image_url":null},{"type":"image_url","text":"","image_url":{"url":"data:image/png;base64,aGVsbG8="},"max_pixels":65536}]}]}`), &req))
	assert.NoError(t, validateChatRequestSemantics(&req))
}

// TestChatCompletionsServiceTier checks the customer JSON and SSE through the HTTP SessionManager.
func TestChatCompletionsServiceTier(t *testing.T) {
	for _, tier := range []string{"ptu_default", ""} {
		for _, mode := range []string{"json", "sse-default", "sse-usage", "sse-no-usage"} {
			t.Run(tier+"/"+mode, func(t *testing.T) {
				backend := newFakeBackend(t, "hello")
				backend.serviceTier = tier
				if tier != "" {
					backend.usageRaw = json.RawMessage(`{"input_tokens":100,"output_tokens":10,"total_tokens":110,"prompt_tokens_details":{"provisioned_tokens":80},"output_tokens_details":{"provisioned_tokens":10}}`)
				}
				h, cleanup := newSessionManagerHandler(t, backend)
				defer cleanup()
				body := map[string]any{"model": "test-model", "messages": []map[string]string{{"role": "user", "content": "hi"}}}
				if mode != "json" {
					body["stream"] = true
				}
				if mode == "sse-usage" || mode == "sse-no-usage" {
					body["stream_options"] = map[string]bool{"include_usage": mode == "sse-usage"}
				}
				raw, err := json.Marshal(body)
				require.NoError(t, err)
				rr := httptest.NewRecorder()
				h.chatCompletions(rr, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(raw)))
				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				events := []string{rr.Body.String()}
				if mode != "json" {
					require.True(t, strings.HasSuffix(rr.Body.String(), "data: [DONE]\n\n"))
					events = streamDataEvents(rr.Body.String())
					require.GreaterOrEqual(t, len(events), 3)
				}
				usageEvents := 0
				for i, event := range events {
					var frame map[string]json.RawMessage
					require.NoError(t, json.Unmarshal([]byte(event), &frame))
					assert.NotContains(t, frame, "service_tier")
					if tier != "" {
						assert.JSONEq(t, `"ptu_default"`, string(frame["x_service_tier"]))
					} else {
						assert.NotContains(t, frame, "x_service_tier")
					}
					if usage, ok := frame["usage"]; ok {
						usageEvents++
						assert.Equal(t, len(events)-1, i)
						if tier != "" {
							assert.JSONEq(t, `{"prompt_tokens":100,"completion_tokens":10,"total_tokens":110,"prompt_tokens_details":{"provisioned_tokens":80},"completion_tokens_details":{"provisioned_tokens":10}}`, string(usage))
						} else {
							assert.NotContains(t, string(usage), "provisioned_tokens")
						}
					}
				}
				if mode == "sse-no-usage" {
					assert.Zero(t, usageEvents)
				} else {
					assert.Equal(t, 1, usageEvents)
				}
			})
		}
	}
}
