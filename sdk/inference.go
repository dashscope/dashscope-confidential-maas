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
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"net/http"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/pkg/protocol"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
)

type multimodalEncryptionMode uint8

const (
	// cmaasMultimodalEncLegacy encrypts the complete Data URL without a CMAASENC header.
	cmaasMultimodalEncLegacy multimodalEncryptionMode = iota
	// cmaasMultimodalEncV1 uses the CMAASENC version 1 format written by utils.EncryptImage.
	cmaasMultimodalEncV1
)

const encryptedBackendErrorStatusPrefix = "cmaas_encrypted_error:v1:"

// buildParameters serializes ChatCompletionRequest into the final CMaaS
// parameters map. Fields tagged with omitempty are omitted by JSON encoding;
// sensitive fields are then replaced with encrypted payloads for the
// SDK -> secure-proxy hop.
func buildParameters(req *ChatCompletionRequest, sessionKey []byte) (map[string]interface{}, error) {
	data, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal parameters: %w", err)
	}
	params := make(map[string]interface{})
	if err := json.Unmarshal(data, &params); err != nil {
		return nil, fmt.Errorf("failed to unmarshal parameters: %w", err)
	}
	if len(req.Tools) > 0 {
		raw, err := json.Marshal(req.Tools)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal tools: %w", err)
		}
		encrypted, err := encryptContent(string(raw), sessionKey)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt tools: %w", err)
		}
		params["tools"] = encrypted
	}
	if len(req.ToolChoice) > 0 {
		encrypted, err := encryptContent(string(req.ToolChoice), sessionKey)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt tool_choice: %w", err)
		}
		params["tool_choice"] = encrypted
	}
	if len(req.ResponseFormat) > 0 {
		encrypted, err := encryptContent(string(req.ResponseFormat), sessionKey)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt response_format: %w", err)
		}
		params["response_format"] = encrypted
	}
	if len(req.Stop) > 0 {
		raw, err := json.Marshal(req.Stop)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal stop: %w", err)
		}
		encrypted, err := encryptContent(string(raw), sessionKey)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt stop: %w", err)
		}
		params["stop"] = encrypted
	}
	if len(req.StopTokenIDs) > 0 {
		raw, err := json.Marshal(req.StopTokenIDs)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal stop_token_ids: %w", err)
		}
		encrypted, err := encryptContent(string(raw), sessionKey)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt stop_token_ids: %w", err)
		}
		params["stop_token_ids"] = encrypted
	}
	return params, nil
}

// encryptOutboundMessages copies the request messages and encrypts the
// session-key-protected fields: Message.Content, Message.ReasoningContent and every
// Message.ToolCalls[].Function.{Name,Arguments}. Role, ToolCallID,
// ToolCall.Index, ToolCall.ID and ToolCall.Type remain plaintext refs.
func encryptOutboundMessages(ctx context.Context, encryptionMode multimodalEncryptionMode, in []Message, sessionKey []byte) ([]Message, error) {
	out := make([]Message, len(in))
	for i, msg := range in {
		out[i] = Message{
			Role:       msg.Role,
			ToolCallID: msg.ToolCallID,
		}
		if len(msg.ContentParts) > 0 {
			parts, err := encryptContentParts(ctx, encryptionMode, i, msg.ContentParts, sessionKey)
			if err != nil {
				return nil, err
			}
			out[i].ContentParts = parts
		} else if msg.Content != "" {
			encrypted, err := encryptContent(msg.Content, sessionKey)
			if err != nil {
				return nil, fmt.Errorf("failed to encrypt message %d content: %w", i, err)
			}
			out[i].Content = encrypted
		}
		if msg.ReasoningContent != "" {
			if msg.Role != "assistant" {
				return nil, &ValidationError{Message: fmt.Sprintf("messages[%d].reasoning_content is only supported for assistant messages", i)}
			}
			encrypted, err := encryptContent(msg.ReasoningContent, sessionKey)
			if err != nil {
				return nil, fmt.Errorf("failed to encrypt message %d reasoning_content: %w", i, err)
			}
			out[i].ReasoningContent = encrypted
		}
		if len(msg.ToolCalls) > 0 {
			out[i].ToolCalls = make([]ToolCall, len(msg.ToolCalls))
			for j, tc := range msg.ToolCalls {
				out[i].ToolCalls[j] = ToolCall{
					Index: tc.Index,
					ID:    tc.ID,
					Type:  tc.Type,
				}
				if tc.Function.Name != "" {
					encrypted, err := encryptContent(tc.Function.Name, sessionKey)
					if err != nil {
						return nil, fmt.Errorf("failed to encrypt message %d tool_call %d name: %w", i, j, err)
					}
					out[i].ToolCalls[j].Function.Name = encrypted
				}
				if tc.Function.Arguments != "" {
					encrypted, err := encryptContent(tc.Function.Arguments, sessionKey)
					if err != nil {
						return nil, fmt.Errorf("failed to encrypt message %d tool_call %d arguments: %w", i, j, err)
					}
					out[i].ToolCalls[j].Function.Arguments = encrypted
				}
			}
		}
	}
	return out, nil
}

func encryptContentParts(ctx context.Context, encryptionMode multimodalEncryptionMode, messageIndex int, in []ContentPart, sessionKey []byte) ([]ContentPart, error) {
	out := make([]ContentPart, len(in))
	for i, part := range in {
		out[i] = part
		switch part.Type {
		case "text":
			if part.ImageURL != nil {
				return nil, &ValidationError{Message: fmt.Sprintf("messages[%d].content[%d]: text parts must not contain image_url; use separate content parts", messageIndex, i)}
			}
			if part.Text == "" {
				continue
			}
			encrypted, err := encryptContent(part.Text, sessionKey)
			if err != nil {
				return nil, fmt.Errorf("failed to encrypt message %d content part %d text: %w", messageIndex, i, err)
			}
			out[i].Text = encrypted
		case "image_url":
			if part.Text != "" {
				return nil, &ValidationError{Message: fmt.Sprintf("messages[%d].content[%d]: image_url parts must not contain text; use separate content parts", messageIndex, i)}
			}
			if part.ImageURL == nil || part.ImageURL.URL == "" {
				return nil, &ValidationError{Message: fmt.Sprintf("messages[%d].content[%d].image_url.url is required", messageIndex, i)}
			}
			mediaType, data, err := utils.DecodeImageDataURL(part.ImageURL.URL)
			if err != nil {
				return nil, &ValidationError{Message: fmt.Sprintf("invalid messages[%d].content[%d].image_url.url: %v", messageIndex, i, err)}
			}
			var encrypted string
			switch encryptionMode {
			case cmaasMultimodalEncV1:
				if len(mediaType) > 65535 {
					return nil, &ValidationError{Message: fmt.Sprintf("messages[%d].content[%d].image_url.url: image media type is too long", messageIndex, i)}
				}
				var object []byte
				object, err = utils.EncryptImage(mediaType, data, sessionKey)
				if err == nil {
					encrypted = utils.CmaasDataURLPrefix + base64.StdEncoding.EncodeToString(object)
				}
			case cmaasMultimodalEncLegacy:
				encrypted, err = encryptContent(part.ImageURL.URL, sessionKey)
			default:
				return nil, fmt.Errorf("unsupported multimodal encryption mode: %d", encryptionMode)
			}
			if err != nil {
				return nil, fmt.Errorf("failed to encrypt message %d content part %d image_url.url: %w", messageIndex, i, err)
			}
			imageURL := *part.ImageURL
			imageURL.URL = encrypted
			out[i].ImageURL = &imageURL
		default:
			return nil, &ValidationError{Message: fmt.Sprintf("unsupported messages[%d].content[%d].type %q", messageIndex, i, part.Type)}
		}
	}
	return out, nil
}

// decryptToolCalls decrypts every Function.{Name,Arguments} in place. Errors short-circuit.
func decryptToolCalls(toolCalls []ToolCall, sessionKey []byte) ([]ToolCall, error) {
	if len(toolCalls) == 0 {
		return nil, nil
	}
	out := make([]ToolCall, len(toolCalls))
	for i, tc := range toolCalls {
		out[i] = tc
		if tc.Function.Name != "" {
			plaintext, err := decryptContent(tc.Function.Name, sessionKey)
			if err != nil {
				return nil, fmt.Errorf("failed to decrypt tool_call %d name: %w", i, err)
			}
			out[i].Function.Name = plaintext
		}
		if tc.Function.Arguments == "" {
			continue
		}
		plaintext, err := decryptContent(tc.Function.Arguments, sessionKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt tool_call %d arguments: %w", i, err)
		}
		out[i].Function.Arguments = plaintext
	}
	return out, nil
}

func isErrorResponse(resp *DashScopeMessage) bool {
	if resp.Header.Event == "task-failed" || resp.Header.ErrorName != "" {
		return true
	}
	if resp.Header.StatusCode >= 400 {
		return true
	}
	return resp.Header.StatusName != "" && resp.Header.StatusName != "Success"
}

// responseError converts a CMaaS error frame into APIError.
func responseError(resp *DashScopeMessage, sessionKey []byte) error {
	statusCode := resp.Header.StatusCode
	code := resp.Header.ErrorName
	if code == "" {
		code = resp.Header.ErrorCode
	}
	if code == "" {
		code = resp.Header.StatusName
	}

	message := resp.Header.ErrorMessage
	if message == "" {
		message = resp.Header.StatusMessage
	}
	if plaintext, ok, err := decryptEncryptedErrorStatus(message, sessionKey); ok {
		if err != nil {
			return fmt.Errorf("failed to decrypt error message: %w", err)
		}
		return &APIError{StatusCode: statusCode, Code: code, Message: plaintext}
	}
	return &APIError{StatusCode: statusCode, Code: code, Message: message}
}

func statusCodeForErrorCode(code string) int {
	switch code {
	case "InvalidParameter":
		return http.StatusBadRequest
	case "UnprocessableEntity", "SessionKeyUnavailable":
		return http.StatusUnprocessableEntity
	case "SessionKeyLimitExceeded":
		return http.StatusTooManyRequests
	case "InternalError":
		return http.StatusInternalServerError
	default:
		return 0
	}
}

func decryptEncryptedErrorStatus(message string, sessionKey []byte) (string, bool, error) {
	if !strings.HasPrefix(message, encryptedBackendErrorStatusPrefix) {
		return "", false, nil
	}
	encrypted := strings.TrimPrefix(message, encryptedBackendErrorStatusPrefix)
	plaintext, err := decryptContent(encrypted, sessionKey)
	return plaintext, true, err
}

func buildInferenceRequest(ctx context.Context, encryptionMode multimodalEncryptionMode, sessionKey []byte, sessionKeyID, model string, route modelRoute, req *ChatCompletionRequest) (*DashScopeMessage, error) {
	encryptedMessages, err := encryptOutboundMessages(ctx, encryptionMode, req.Messages, sessionKey)
	if err != nil {
		return nil, err
	}
	parameters, err := buildParameters(req, sessionKey)
	if err != nil {
		return nil, err
	}

	input := map[string]interface{}{
		"messages":         encryptedMessages,
		"action":           "inference",
		"protocol_version": protocol.CurrentProtocolVersion,
	}
	if sessionKeyID != "" {
		input["session_key_id"] = sessionKeyID
	}

	return &DashScopeMessage{
		Payload: DashScopePayload{
			TaskGroup:  route.taskGroup,
			Task:       route.task,
			Function:   route.function,
			Model:      model,
			Input:      input,
			Parameters: parameters,
		},
	}, nil
}

func decryptResponseChoices(choices []InferenceChoice, sessionKey []byte) ([]ChatCompletionChoice, error) {
	decryptedChoices := make([]ChatCompletionChoice, 0, len(choices))
	for _, choice := range choices {
		if choice.Message == nil {
			return nil, fmt.Errorf("no message in choice %d", choice.Index)
		}
		message := choice.Message

		var decryptedContent string
		if message.Content != "" {
			plaintext, err := decryptContent(message.Content, sessionKey)
			if err != nil {
				return nil, fmt.Errorf("failed to decrypt response choice %d: %w", choice.Index, err)
			}
			decryptedContent = plaintext
		}

		var decryptedReasoningContent string
		if message.ReasoningContent != "" {
			plaintext, err := decryptContent(message.ReasoningContent, sessionKey)
			if err != nil {
				return nil, fmt.Errorf("failed to decrypt reasoning response choice %d: %w", choice.Index, err)
			}
			decryptedReasoningContent = plaintext
		}

		var decryptedReasoning string
		if message.Reasoning != "" {
			plaintext, err := decryptContent(message.Reasoning, sessionKey)
			if err != nil {
				return nil, fmt.Errorf("failed to decrypt reasoning response choice %d: %w", choice.Index, err)
			}
			decryptedReasoning = plaintext
		}

		decryptedLogprobs, err := decryptLogprobs(choice.Logprobs, sessionKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt logprobs response choice %d: %w", choice.Index, err)
		}
		decryptedMatchedStop, err := decryptMatchedStop(choice.MatchedStop, sessionKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt matched_stop response choice %d: %w", choice.Index, err)
		}

		decryptedToolCalls, err := decryptToolCalls(message.ToolCalls, sessionKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt tool_calls response choice %d: %w", choice.Index, err)
		}

		decryptedChoices = append(decryptedChoices, ChatCompletionChoice{
			Index:            choice.Index,
			Content:          decryptedContent,
			ReasoningContent: decryptedReasoningContent,
			Reasoning:        decryptedReasoning,
			FinishReason:     choice.FinishReason,
			MatchedStop:      decryptedMatchedStop,
			Logprobs:         decryptedLogprobs,
			ToolCalls:        decryptedToolCalls,
		})
	}
	return decryptedChoices, nil
}

func completionFromInferenceResponse(output InferenceOutput, usage TokenUsage, sessionKey []byte, attestation *AttestationResult) (*ChatCompletion, error) {
	decryptedChoices, err := decryptResponseChoices(output.Choices, sessionKey)
	if err != nil {
		return nil, err
	}

	completion := &ChatCompletion{
		Choices:     decryptedChoices,
		Usage:       usage,
		Attestation: attestation,
	}
	if len(decryptedChoices) > 0 {
		first := decryptedChoices[0]
		completion.Content = first.Content
		completion.ReasoningContent = first.ReasoningContent
		completion.Reasoning = first.Reasoning
		completion.FinishReason = first.FinishReason
		completion.MatchedStop = first.MatchedStop
		completion.Logprobs = first.Logprobs
		completion.ToolCalls = first.ToolCalls
	}
	return completion, nil
}

// An overflow decision applies to the whole inference attempt, including later frames.
func (c *ChatCompletion) applyPTUMetadata(tier string, overflow bool) {
	if overflow {
		c.PTUOverflow = true
		c.ServiceTier = ""
	} else if !c.PTUOverflow && tier != "" {
		c.ServiceTier = tier
	}
}

func handleStreamMessage(ctx context.Context, resp *DashScopeMessage, sessionKey []byte, completion *ChatCompletion, chunks chan<- ChatCompletionChunk) (bool, bool, error) {
	if isErrorResponse(resp) {
		return false, false, responseError(resp, sessionKey)
	}

	completion.applyPTUMetadata(resp.Payload.ServiceTier, resp.Header.Attributes[dashScopeInnerPTUOverflowHeader] == "true")
	var output InferenceOutput
	if err := json.Unmarshal(resp.Payload.Output, &output); err != nil || len(output.Choices) == 0 {
		return false, false, nil
	}
	if output.ProtocolVersion != 0 && output.ProtocolVersion != protocol.CurrentProtocolVersion {
		return false, false, fmt.Errorf("unsupported protocol_version in inference response: %d", output.ProtocolVersion)
	}

	delivered := false
	for _, choice := range output.Choices {
		if choice.Delta == nil {
			continue
		}

		chunk, err := decryptStreamChunk(choice, sessionKey)
		if err != nil {
			return false, delivered, err
		}
		if len(chunk.ToolCalls) == 0 && chunk.Content == "" && chunk.ReasoningContent == "" && chunk.Reasoning == "" && (len(chunk.Logprobs) == 0 || strings.TrimSpace(string(chunk.Logprobs)) == "null") {
			continue
		}

		chunk.ServiceTier = completion.ServiceTier
		chunk.PTUOverflow = completion.PTUOverflow
		select {
		case chunks <- chunk:
			delivered = true
		case <-ctx.Done():
			return false, delivered, ctx.Err()
		}
	}

	if !allChoicesFinished(output.Choices) {
		return false, delivered, nil
	}

	finishChoices := make([]ChatCompletionChoice, 0, len(output.Choices))
	for _, choice := range output.Choices {
		finishLogprobs, err := decryptLogprobs(choice.Logprobs, sessionKey)
		if err != nil {
			return false, delivered, fmt.Errorf("failed to decrypt finish logprobs for choice %d: %w", choice.Index, err)
		}
		finishMatchedStop, err := decryptMatchedStop(choice.MatchedStop, sessionKey)
		if err != nil {
			return false, delivered, fmt.Errorf("failed to decrypt finish matched_stop for choice %d: %w", choice.Index, err)
		}
		finishChoices = append(finishChoices, ChatCompletionChoice{
			Index:        choice.Index,
			FinishReason: choice.FinishReason,
			MatchedStop:  finishMatchedStop,
			Logprobs:     finishLogprobs,
		})
	}
	completion.FinishChoices = finishChoices
	if len(finishChoices) > 0 {
		completion.FinishReason = finishChoices[0].FinishReason
		completion.FinishMatchedStop = finishChoices[0].MatchedStop
		completion.FinishLogprobs = finishChoices[0].Logprobs
	}
	if len(resp.Payload.Usage) > 0 {
		_ = json.Unmarshal(resp.Payload.Usage, &completion.Usage)
	}
	completion.Usage.normalizeTokenDetails()
	return true, true, nil
}

func allChoicesFinished(choices []InferenceChoice) bool {
	if len(choices) == 0 {
		return false
	}
	for _, choice := range choices {
		if choice.FinishReason == "" {
			return false
		}
	}
	return true
}

func parseInferenceResponse(resp *DashScopeMessage) (InferenceOutput, TokenUsage, error) {
	var output InferenceOutput
	if err := json.Unmarshal(resp.Payload.Output, &output); err != nil {
		return InferenceOutput{}, TokenUsage{}, fmt.Errorf("failed to parse output: %w", err)
	}

	if output.ProtocolVersion != 0 && output.ProtocolVersion != protocol.CurrentProtocolVersion {
		return InferenceOutput{}, TokenUsage{}, fmt.Errorf("unsupported protocol_version in inference response: %d", output.ProtocolVersion)
	}

	if len(output.Choices) == 0 {
		return InferenceOutput{}, TokenUsage{}, fmt.Errorf("no choices in response")
	}

	var usage TokenUsage
	if len(resp.Payload.Usage) > 0 {
		_ = json.Unmarshal(resp.Payload.Usage, &usage)
	}
	usage.normalizeTokenDetails()

	for _, choice := range output.Choices {
		if choice.Message == nil {
			return InferenceOutput{}, TokenUsage{}, fmt.Errorf("no message in choice %d", choice.Index)
		}
	}
	return output, usage, nil
}

func decryptStreamChunk(choice InferenceChoice, sessionKey []byte) (ChatCompletionChunk, error) {
	chunk := ChatCompletionChunk{Index: choice.Index}
	if choice.Delta.Content != "" {
		content, err := decryptContent(choice.Delta.Content, sessionKey)
		if err != nil {
			return chunk, fmt.Errorf("failed to decrypt chunk: %w", err)
		}
		chunk.Content = content
	}
	if choice.Delta.ReasoningContent != "" {
		reasoningContent, err := decryptContent(choice.Delta.ReasoningContent, sessionKey)
		if err != nil {
			return chunk, fmt.Errorf("failed to decrypt reasoning chunk: %w", err)
		}
		chunk.ReasoningContent = reasoningContent
	}
	if choice.Delta.Reasoning != "" {
		reasoning, err := decryptContent(choice.Delta.Reasoning, sessionKey)
		if err != nil {
			return chunk, fmt.Errorf("failed to decrypt reasoning chunk: %w", err)
		}
		chunk.Reasoning = reasoning
	}
	logprobs, err := decryptLogprobs(choice.Logprobs, sessionKey)
	if err != nil {
		return chunk, fmt.Errorf("failed to decrypt logprobs chunk: %w", err)
	}
	chunk.Logprobs = logprobs

	for i, tc := range choice.Delta.ToolCalls {
		toolCallIndex := i
		if tc.Index != nil {
			toolCallIndex = *tc.Index
		}
		toolCall := ToolCallDelta{
			Index: toolCallIndex,
			ID:    tc.ID,
			Type:  tc.Type,
		}
		if tc.Function.Name != "" {
			name, err := decryptContent(tc.Function.Name, sessionKey)
			if err != nil {
				return chunk, fmt.Errorf("failed to decrypt choice %d tool_call %d name: %w", choice.Index, toolCallIndex, err)
			}
			toolCall.Name = name
		}
		if tc.Function.Arguments != "" {
			arguments, err := decryptContent(tc.Function.Arguments, sessionKey)
			if err != nil {
				return chunk, fmt.Errorf("failed to decrypt choice %d tool_call %d arguments: %w", choice.Index, toolCallIndex, err)
			}
			toolCall.Arguments = arguments
		}
		if toolCall.Name == "" && toolCall.Arguments == "" {
			continue
		}
		chunk.ToolCalls = append(chunk.ToolCalls, toolCall)
	}
	return chunk, nil
}

func decryptLogprobs(raw json.RawMessage, sessionKey []byte) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if strings.TrimSpace(string(raw)) == "null" {
		return json.RawMessage("null"), nil
	}
	var encrypted string
	if err := json.Unmarshal(raw, &encrypted); err != nil {
		return nil, fmt.Errorf("logprobs must be encrypted string or null")
	}
	decrypted, err := decryptContent(encrypted, sessionKey)
	if err != nil {
		return nil, err
	}
	decryptedJSON := json.RawMessage(decrypted)
	if !json.Valid(decryptedJSON) {
		return nil, fmt.Errorf("decrypted logprobs is not valid JSON")
	}
	return decryptedJSON, nil
}

func decryptMatchedStop(raw json.RawMessage, sessionKey []byte) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if strings.TrimSpace(string(raw)) == "null" {
		return json.RawMessage("null"), nil
	}
	var encrypted string
	if err := json.Unmarshal(raw, &encrypted); err == nil {
		decrypted, err := decryptContent(encrypted, sessionKey)
		if err != nil {
			return nil, err
		}
		return json.Marshal(decrypted)
	}
	if !json.Valid(raw) {
		return nil, fmt.Errorf("matched_stop must be encrypted string, number, or null")
	}
	return append(json.RawMessage(nil), raw...), nil
}
