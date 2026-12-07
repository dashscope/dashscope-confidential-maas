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
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"github.com/dashscope/dashscope-confidential-maas/pkg/utils"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// isToolChoiceNone returns true when the serialized tool_choice value is
// the JSON string "none" (the canonical OpenAI shape after Anthropic's
// translation — `{type:"none"}` and `"none"` both collapse to `"none"`).
func isToolChoiceNone(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == "none"
	}
	return false
}

// ensureToolCallIDs returns a copy of the slice with any empty ID filled
// in. Anthropic's tool_use.id is required for the client to correlate the
// subsequent tool_result; missing ids would surface as schema violations
// in the official SDK.
func ensureToolCallIDs(calls []sdk.ToolCall) []sdk.ToolCall {
	if len(calls) == 0 {
		return nil
	}
	out := make([]sdk.ToolCall, len(calls))
	copy(out, calls)
	for i := range out {
		if out[i].ID == "" {
			out[i].ID = "toolu_" + uuid.New().String()
		}
	}
	return out
}

func convertMessagesRequest(req *anthropicRequest, sdkReq *sdk.ChatCompletionRequest) error {
	// Report tools errors at the first reference, or after messages and top_k as usual.
	tools, toolsErr := translateAnthropicTools(req.Tools)
	var byName map[string]*sdk.FunctionSchema
	lookupTool := func(name string) (*sdk.FunctionSchema, error) {
		if toolsErr != nil {
			return nil, toolsErr
		}
		if byName == nil {
			byName = make(map[string]*sdk.FunctionSchema, len(tools))
			for i := range tools {
				definition := &tools[i].Function
				byName[definition.Name] = definition
			}
		}
		return byName[name], nil
	}
	messages, err := buildSDKMessages(req.System, req.Messages, lookupTool)
	if err != nil {
		return err
	}
	if req.TopK != nil && *req.TopK < 0 {
		return fmt.Errorf("Parameter top_k must be a non-negative integer, got %d", *req.TopK)
	}
	if toolsErr != nil {
		return toolsErr
	}

	sdkReq.Messages = messages
	sdkReq.Tools = tools
	sdkReq.Stream = req.Stream
	sdkReq.MaxTokens = sdk.Int(req.MaxTokens)
	sdkReq.Temperature = req.Temperature
	sdkReq.TopP = req.TopP
	sdkReq.TopK = req.TopK
	if len(req.StopSequences) > 0 {
		sdkReq.Stop = req.StopSequences
	}

	if hasJSONValue(req.ToolChoice) {
		choice, err := translateAnthropicToolChoice(req.ToolChoice)
		if err != nil {
			return err
		}
		sdkReq.ToolChoice = choice
		// When tool_choice specifies a named tool, verify it exists in the
		// tools list.  The backend would reject it with a message that omits
		// "tool_choice", failing the test's substring check.
		if err := validateToolChoiceName(req.ToolChoice, req.Tools); err != nil {
			return err
		}
	}

	if hasJSONValue(req.OutputConfig) {
		cfg, err := parseOutputConfig(req.OutputConfig)
		if err != nil {
			return err
		}
		rf, err := convertOutputConfigToResponseFormat(cfg)
		if err != nil {
			return err
		}
		sdkReq.ResponseFormat = rf
		if cfg.Effort != "" {
			sdkReq.ReasoningEffort = &cfg.Effort
		}
	}

	if req.Thinking == nil {
		return nil
	}

	// Compatibility: some ModelStudio/CommonUT clients send an SGLang-style
	// small thinking budget together with Anthropic's adaptive mode. Treat a
	// budget on adaptive thinking as an explicit request for manual thinking,
	// preserving the caller's budget.
	legacyAdaptiveBudget := req.Thinking.Type == "adaptive" && req.Thinking.BudgetTokens != nil
	if legacyAdaptiveBudget {
		req.Thinking.Type = "enabled"
	}

	switch req.Thinking.Type {
	case "enabled":
		if req.Thinking.BudgetTokens == nil {
			return fmt.Errorf("thinking.budget_tokens is required when thinking.type is \"enabled\"")
		}
		if *req.Thinking.BudgetTokens <= 0 {
			return fmt.Errorf("thinking.budget_tokens must be a positive integer when thinking.type is \"enabled\", got %d", *req.Thinking.BudgetTokens)
		}
		if *req.Thinking.BudgetTokens < 1024 && !legacyAdaptiveBudget {
			return fmt.Errorf("thinking.budget_tokens must be at least 1024 when thinking.type is \"enabled\", got %d", *req.Thinking.BudgetTokens)
		}
		if sdkReq.ChatTemplateKwargs == nil {
			sdkReq.ChatTemplateKwargs = make(map[string]interface{}, 1)
		}
		sdkReq.ChatTemplateKwargs["thinking"] = true
		sdkReq.ChatTemplateKwargs["enable_thinking"] = true
		sdkReq.ThinkingTokenBudget = req.Thinking.BudgetTokens
	case "adaptive":
		if sdkReq.ChatTemplateKwargs == nil {
			sdkReq.ChatTemplateKwargs = make(map[string]interface{}, 1)
		}
		sdkReq.ChatTemplateKwargs["thinking"] = true
		sdkReq.ChatTemplateKwargs["enable_thinking"] = true
	case "disabled":
		if req.Thinking.BudgetTokens != nil {
			return fmt.Errorf("thinking.budget_tokens is not allowed when thinking.type is \"disabled\"")
		}
		if sdkReq.ChatTemplateKwargs == nil {
			sdkReq.ChatTemplateKwargs = make(map[string]interface{}, 1)
		}
		// Set both supported aliases explicitly so Anthropic's disabled switch
		// remains authoritative when other reasoning controls are present.
		sdkReq.ChatTemplateKwargs["thinking"] = false
		sdkReq.ChatTemplateKwargs["enable_thinking"] = false
	default:
		return fmt.Errorf("thinking.type must be in (enabled, adaptive, disabled), got %q", req.Thinking.Type)
	}
	return nil
}

// translateAnthropicTools converts Anthropic `tools` array into the
// OpenAI-style sdk.Tool slice expected by the CMaaS SDK.
//
//	Anthropic: {name, description, input_schema}
//	OpenAI:    {type:"function", function:{name, description, parameters}}
func translateAnthropicTools(raw json.RawMessage) ([]sdk.Tool, error) {
	if !hasJSONValue(raw) {
		return nil, nil
	}
	var in []struct {
		Type        json.RawMessage        `json:"type"`
		Name        string                 `json:"name"`
		Description string                 `json:"description"`
		InputSchema map[string]interface{} `json:"input_schema"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("tools must be an array of {name, description, input_schema} objects: %w", err)
	}
	out := make([]sdk.Tool, 0, len(in))
	for i, t := range in {
		if t.Name == "" {
			// A remote MCP toolset has no local Chat function to declare.
			var kind string
			if json.Unmarshal(t.Type, &kind) == nil && kind == "mcp_toolset" {
				continue
			}
			return nil, fmt.Errorf("tools[%d] missing name", i)
		}
		// Preserve an explicit empty Anthropic input_schema by normalizing it to
		// an equivalent non-empty JSON object schema.
		if len(t.InputSchema) == 0 {
			t.InputSchema = map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			}
		}
		out = append(out, sdk.Tool{
			Type: "function",
			Function: sdk.FunctionSchema{
				Name:        t.Name,
				Description: t.Description,
				Parameters:  t.InputSchema,
			},
		})
	}
	return out, nil
}

// translateAnthropicToolChoice converts Anthropic `tool_choice` to OpenAI's
// form. Anthropic accepts:
//   - "auto" / "any" / "none"  → OpenAI "auto" / "required" / "none"
//   - {"type":"tool", "name":"X"} → {"type":"function","function":{"name":"X"}}
//   - {"type":"auto"|"any"|"none"} (object form) → corresponding string
//
// `disable_parallel_tool_use` is dropped (no per-call equivalent in OpenAI).
func translateAnthropicToolChoice(raw json.RawMessage) (json.RawMessage, error) {
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		switch asString {
		case "auto", "none":
			return json.RawMessage(fmt.Sprintf("%q", asString)), nil
		case "any":
			return json.RawMessage(`"required"`), nil
		default:
			return nil, fmt.Errorf("tool_choice string must be one of: auto, any, none")
		}
	}
	var obj struct {
		Type string `json:"type"`
		Name string `json:"name,omitempty"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("tool_choice must be a string or object: %w", err)
	}
	switch obj.Type {
	case "auto", "none":
		return json.RawMessage(fmt.Sprintf("%q", obj.Type)), nil
	case "any":
		return json.RawMessage(`"required"`), nil
	case "tool":
		if obj.Name == "" {
			return nil, fmt.Errorf("tool_choice type=tool requires name")
		}
		out, _ := json.Marshal(map[string]any{
			"type":     "function",
			"function": map[string]any{"name": obj.Name},
		})
		return out, nil
	default:
		return nil, fmt.Errorf("tool_choice type %q is not supported", obj.Type)
	}
}

// validateToolChoiceName checks that when tool_choice uses {"type":"tool",
// "name":"X"}, the named tool exists in the provided tools array.  This
// produces an error mentioning "tool_choice" so clients can correlate the
// failure, rather than relying on the backend's generic "not found" message.
func validateToolChoiceName(toolChoiceRaw, toolsRaw json.RawMessage) error {
	if !hasJSONValue(toolChoiceRaw) || !hasJSONValue(toolsRaw) {
		return nil
	}
	var tc struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(toolChoiceRaw, &tc); err != nil || tc.Type != "tool" || tc.Name == "" {
		return nil
	}
	var tools []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(toolsRaw, &tools); err != nil {
		return nil
	}
	for _, t := range tools {
		if t.Name == tc.Name {
			return nil
		}
	}
	return fmt.Errorf("tool_choice references tool %q which is not in the tools list", tc.Name)
}

// hasJSONValue returns true when raw is non-empty and not the JSON literal null.
func hasJSONValue(raw json.RawMessage) bool {
	t := strings.TrimSpace(string(raw))
	return t != "" && t != "null"
}

// parsedContentBlock is a typed view of an Anthropic content block. The
// proxy preserves text and inline images, with tool_use only on assistant
// and tool_result only on user. System messages remain text-only.
type parsedContentBlock struct {
	BlockType string

	Text     string // Text from a text, document, or thinking block.
	ImageURL string // complete Data URL, encrypted by the SDK

	// tool_use (assistant emitting a function call as input context)
	ToolID    string
	ToolName  string
	ToolInput json.RawMessage // raw JSON object; passed through to OpenAI as Arguments string

	// tool_result (user feeding back a tool execution result)
	ToolUseID   string
	ResultParts []sdk.ContentPart // text and images in their original order
}

// extractText reads system-style content (string or array of text blocks)
// and returns concatenated text. Only text blocks are supported; tool_use
// or tool_result inside `system` would be a spec violation and is rejected.
func extractText(raw json.RawMessage, where string) (string, error) {
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		return asString, nil
	}
	blocks, err := parseContentBlocks(raw, where, "system", nil)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for j, b := range blocks {
		if b.BlockType != "text" {
			return "", fmt.Errorf("%s[%d] type %q is not supported here (only text blocks are supported)", where, j, b.BlockType)
		}
		sb.WriteString(b.Text)
	}
	return sb.String(), nil
}

// parseContentBlocks normalizes a string or block array into content blocks.
func parseContentBlocks(raw json.RawMessage, where, role string, lookupTool func(string) (*sdk.FunctionSchema, error)) ([]parsedContentBlock, error) {
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		return []parsedContentBlock{{BlockType: "text", Text: asString}}, nil
	}

	var rawBlocks []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawBlocks); err != nil {
		if len(raw) > 0 && raw[0] == '[' {
			return nil, fmt.Errorf("if content is list. item must be dict (%s)", where)
		}
		return nil, fmt.Errorf("%s must be a string or an array of content blocks", where)
	}

	out := make([]parsedContentBlock, 0, len(rawBlocks))
	for j, b := range rawBlocks {
		var btype string
		if err := json.Unmarshal(b["type"], &btype); err != nil {
			return nil, fmt.Errorf("%s[%d] missing block type", where, j)
		}
		switch btype {
		case "text":
			var text string
			if err := json.Unmarshal(b["text"], &text); err != nil {
				return nil, fmt.Errorf("%s[%d] missing text field", where, j)
			}
			out = append(out, parsedContentBlock{BlockType: "text", Text: text})
		case "thinking":
			// Ignore unusable thinking blocks so the rest of the message still reaches the model.
			var thinking string
			if role == "assistant" && json.Unmarshal(b["thinking"], &thinking) == nil && thinking != "" {
				out = append(out, parsedContentBlock{BlockType: "thinking", Text: thinking})
			}
		case "image":
			dataURL, err := parseImageSource(b["source"], fmt.Sprintf("%s[%d].source", where, j))
			if err != nil {
				return nil, err
			}
			out = append(out, parsedContentBlock{BlockType: "image", ImageURL: dataURL})
		case "tool_use":
			pb := parsedContentBlock{BlockType: "tool_use"}
			if err := json.Unmarshal(b["id"], &pb.ToolID); err != nil {
				return nil, fmt.Errorf("%s[%d] tool_use missing id", where, j)
			}
			if err := json.Unmarshal(b["name"], &pb.ToolName); err != nil {
				return nil, fmt.Errorf("%s[%d] tool_use missing name", where, j)
			}
			if strings.TrimSpace(pb.ToolName) == "" {
				return nil, fmt.Errorf("%s[%d] tool_use name must be a non-empty string", where, j)
			}
			if input, ok := b["input"]; ok && len(input) > 0 && string(input) != "null" {
				pb.ToolInput = input
			} else {
				pb.ToolInput = json.RawMessage("{}")
			}
			out = append(out, pb)
		case "tool_result":
			if role != "user" {
				return nil, fmt.Errorf("%s[%d] tool_result is only valid in user messages", where, j)
			}
			pb := parsedContentBlock{BlockType: "tool_result"}
			if err := json.Unmarshal(b["tool_use_id"], &pb.ToolUseID); err != nil {
				return nil, fmt.Errorf("%s[%d] tool_result missing tool_use_id", where, j)
			}
			parts, err := extractToolResultContent(b["content"], fmt.Sprintf("%s[%d].content", where, j), lookupTool)
			if err != nil {
				return nil, err
			}
			pb.ResultParts = parts
			out = append(out, pb)
		case "document":
			text, err := extractDocumentText(b, fmt.Sprintf("%s[%d]", where, j))
			if err != nil {
				return nil, err
			}
			out = append(out, parsedContentBlock{BlockType: "document", Text: text})
		case "tool_reference":
			return nil, fmt.Errorf("%s[%d] type %q is not supported here; place it inside tool_result.content", where, j, btype)
		default:
			return nil, fmt.Errorf("%s[%d] type %q is not supported", where, j, btype)
		}
	}
	return out, nil
}

// parseImageSource converts an inline Anthropic image to the SDK's Data URL.
// Image MIME and Base64 are validated here; supported formats remain a server policy.
func parseImageSource(raw json.RawMessage, where string) (string, error) {
	if !hasJSONValue(raw) {
		return "", fmt.Errorf("%s is required", where)
	}
	var source struct {
		Type      string `json:"type"`
		MediaType string `json:"media_type"`
		Data      string `json:"data"`
	}
	if err := json.Unmarshal(raw, &source); err != nil {
		return "", fmt.Errorf("%s must be an image source object", where)
	}
	if source.Type != "base64" {
		return "", fmt.Errorf("%s.type must be base64; URL and file sources are not supported", where)
	}
	if source.Data == "" {
		return "", fmt.Errorf("%s.data is required", where)
	}
	dataURL := "data:" + source.MediaType + ";base64," + source.Data
	if _, _, err := utils.DecodeImageDataURL(dataURL); err != nil {
		return "", fmt.Errorf("%s: %w", where, err)
	}
	return dataURL, nil
}

// extractToolResultContent preserves tool output order when converting content blocks to Chat parts.
func extractToolResultContent(raw json.RawMessage, where string, lookupTool func(string) (*sdk.FunctionSchema, error)) ([]sdk.ContentPart, error) {
	if !hasJSONValue(raw) {
		return nil, nil
	}
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		return []sdk.ContentPart{{Type: "text", Text: asString}}, nil
	}
	var rawBlocks []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawBlocks); err != nil {
		return nil, fmt.Errorf("%s must be a string or an array of content blocks", where)
	}
	parts := make([]sdk.ContentPart, 0, len(rawBlocks))
	for j, b := range rawBlocks {
		var btype string
		if err := json.Unmarshal(b["type"], &btype); err != nil {
			return nil, fmt.Errorf("%s[%d] missing block type", where, j)
		}
		switch btype {
		case "text":
			var text string
			if err := json.Unmarshal(b["text"], &text); err != nil {
				return nil, fmt.Errorf("%s[%d] missing text field", where, j)
			}
			parts = append(parts, sdk.ContentPart{Type: "text", Text: text})
		case "image":
			dataURL, err := parseImageSource(b["source"], fmt.Sprintf("%s[%d].source", where, j))
			if err != nil {
				return nil, err
			}
			parts = append(parts, sdk.ContentPart{Type: "image_url", ImageURL: &sdk.ImageURL{URL: dataURL}})
		case "document":
			var source struct {
				Type      string  `json:"type"`
				MediaType string  `json:"media_type"`
				Data      *string `json:"data"`
			}
			if err := json.Unmarshal(b["source"], &source); err != nil || source.Type != "text" || source.MediaType != "text/plain" || source.Data == nil {
				return nil, fmt.Errorf("%s[%d].source must be a text/plain document with type text and string data", where, j)
			}
			parts = append(parts, sdk.ContentPart{Type: "text", Text: documentTextWithTitle(b, *source.Data)})
		case "search_result":
			// Keep the retrieved data in the Chat tool reply, without citation or cache settings.
			result := make(map[string]json.RawMessage, 3)
			for _, field := range []string{"source", "title", "content"} {
				if value, ok := b[field]; ok {
					result[field] = value
				}
			}
			data, err := json.Marshal(result)
			if err != nil {
				return nil, err
			}
			parts = append(parts, sdk.ContentPart{Type: "text", Text: "\n" + string(data) + "\n"})
		case "tool_reference":
			if lookupTool == nil {
				return nil, fmt.Errorf("%s[%d] type %q is not supported here", where, j, btype)
			}
			var name string
			if err := json.Unmarshal(b["tool_name"], &name); err != nil || strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("%s[%d].tool_name must be a non-empty string", where, j)
			}
			definition, err := lookupTool(name)
			if err != nil {
				return nil, err
			}
			if definition == nil {
				return nil, fmt.Errorf("%s[%d].tool_name %q has no matching definition in tools", where, j, name)
			}
			data, err := json.Marshal(definition)
			if err != nil {
				return nil, err
			}
			parts = append(parts, sdk.ContentPart{Type: "text", Text: "\n" + string(data) + "\n"})
		default:
			return nil, fmt.Errorf("%s[%d] type %q is not supported in tool_result.content", where, j, btype)
		}
	}
	return parts, nil
}

// setMessageContent keeps text-only messages in their existing string form.
// Messages containing images retain all content parts in input order.
func setMessageContent(message *sdk.Message, parts []sdk.ContentPart) {
	var text strings.Builder
	for _, part := range parts {
		if part.Type == "image_url" {
			message.ContentParts = parts
			return
		}
		text.WriteString(part.Text)
	}
	message.Content = text.String()
}

// extractDocumentText flattens text and text-block sources in ordinary messages.
func extractDocumentText(block map[string]json.RawMessage, where string) (string, error) {
	source, ok := block["source"]
	if !ok || len(source) == 0 || string(source) == "null" {
		return "", fmt.Errorf("%s document missing source", where)
	}
	var src map[string]json.RawMessage
	if err := json.Unmarshal(source, &src); err != nil {
		return "", fmt.Errorf("%s document.source must be an object", where)
	}
	var srcType string
	if err := json.Unmarshal(src["type"], &srcType); err != nil {
		return "", fmt.Errorf("%s document.source missing type", where)
	}

	var text string
	switch srcType {
	case "text":
		var mediaType string
		if mt, ok := src["media_type"]; ok && len(mt) > 0 {
			_ = json.Unmarshal(mt, &mediaType)
		}
		if mediaType != "" && mediaType != "text/plain" {
			return "", fmt.Errorf("%s document.source media_type %q is not supported (only text/plain)", where, mediaType)
		}
		if err := json.Unmarshal(src["data"], &text); err != nil {
			return "", fmt.Errorf("%s document.source.text missing data field", where)
		}
	case "content":
		raw := src["content"]
		if !hasJSONValue(raw) || json.Unmarshal(raw, &text) == nil {
			break
		}
		var blocks []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &blocks); err != nil {
			return "", fmt.Errorf("%s.document.source.content must be a string or an array of text blocks", where)
		}
		var contentText strings.Builder
		for j, block := range blocks {
			var kind string
			if err := json.Unmarshal(block["type"], &kind); err != nil {
				return "", fmt.Errorf("%s.document.source.content[%d] missing block type", where, j)
			}
			if kind != "text" {
				return "", fmt.Errorf("%s.document.source.content[%d] type %q is not supported; document.source.content supports only text blocks", where, j, kind)
			}
			var part string
			if err := json.Unmarshal(block["text"], &part); err != nil {
				return "", fmt.Errorf("%s.document.source.content[%d] missing text field", where, j)
			}
			contentText.WriteString(part)
		}
		text = contentText.String()
	case "base64", "url":
		return "", fmt.Errorf("%s document.source type %q is not supported (PDF documents require text extraction unavailable in the proxy)", where, srcType)
	default:
		return "", fmt.Errorf("%s document.source type %q is not supported", where, srcType)
	}

	return documentTextWithTitle(block, text), nil
}

func documentTextWithTitle(block map[string]json.RawMessage, text string) string {
	var title string
	if json.Unmarshal(block["title"], &title) == nil && title != "" {
		return "Document: " + title + "\n\n" + text
	}
	return text
}

// buildSDKMessages converts the Anthropic system field plus messages array
// into the flat sdk.Message slice the CMaaS SDK expects (OpenAI shape).
//
// One Anthropic message can produce multiple sdk.Messages because Anthropic
// embeds tool_result blocks inside `user` messages, whereas OpenAI / the
// CMaaS protocol require a dedicated `role: "tool"` message per tool
// invocation. Order is preserved by flushing any pending text and images immediately
// before each tool_result expansion.
func buildSDKMessages(system json.RawMessage, in []anthropicMessage, lookupTool func(string) (*sdk.FunctionSchema, error)) ([]sdk.Message, error) {
	out := make([]sdk.Message, 0, len(in)+1)

	// Collect all system text (top-level system field + any system-role
	// messages) into a single system message. The CMaaS backend requires
	// system messages to be at the very beginning, and empirically rejects
	// multiple system messages — so we merge them into one.
	var systemParts []string
	if hasJSONValue(system) {
		text, err := extractText(system, "system")
		if err != nil {
			return nil, err
		}
		systemParts = append(systemParts, text)
	}
	for i, m := range in {
		if m.Role != "system" {
			continue
		}
		blocks, err := parseContentBlocks(m.Content, fmt.Sprintf("messages[%d].content", i), m.Role, nil)
		if err != nil {
			return nil, err
		}
		for j, b := range blocks {
			if b.BlockType != "text" {
				return nil, fmt.Errorf("messages[%d].content[%d] type %q is not supported in system messages (only text blocks are supported)", i, j, b.BlockType)
			}
			systemParts = append(systemParts, b.Text)
		}
	}
	if len(systemParts) > 0 {
		out = append(out, sdk.Message{Role: "system", Content: strings.Join(systemParts, "\n\n")})
	}

	// Process all non-system messages in original order.
	for i, m := range in {
		if m.Role == "system" {
			continue // Already merged above
		}
		if m.Role != "user" && m.Role != "assistant" {
			return nil, fmt.Errorf("messages[%d].role must be one of ['user', 'assistant', 'system'], got %q", i, m.Role)
		}
		blocks, err := parseContentBlocks(m.Content, fmt.Sprintf("messages[%d].content", i), m.Role, lookupTool)
		if err != nil {
			return nil, err
		}

		var pendingParts []sdk.ContentPart
		var pendingToolCalls []sdk.ToolCall
		var reasoning strings.Builder
		pendingSeen := false

		flushPending := func() {
			if !pendingSeen {
				return
			}
			message := sdk.Message{Role: m.Role, ReasoningContent: reasoning.String(), ToolCalls: pendingToolCalls}
			setMessageContent(&message, pendingParts)
			out = append(out, message)
			pendingParts = nil
			pendingToolCalls = nil
			reasoning.Reset()
			pendingSeen = false
		}

		for j, b := range blocks {
			switch b.BlockType {
			case "text", "document":
				// A document block carries text extracted from its source (see
				// extractDocumentText); it feeds the conversation like a text
				// block. The citations config on it is a no-op at this layer.
				pendingParts = append(pendingParts, sdk.ContentPart{Type: "text", Text: b.Text})
				pendingSeen = true
			case "thinking":
				reasoning.WriteString(b.Text)
				pendingSeen = true
			case "image":
				pendingParts = append(pendingParts, sdk.ContentPart{Type: "image_url", ImageURL: &sdk.ImageURL{URL: b.ImageURL}})
				pendingSeen = true
			case "tool_use":
				if m.Role != "assistant" {
					return nil, fmt.Errorf("messages[%d].content[%d] tool_use is only valid in assistant messages", i, j)
				}
				pendingToolCalls = append(pendingToolCalls, sdk.ToolCall{
					ID:   b.ToolID,
					Type: "function",
					Function: sdk.FunctionCall{
						Name:      b.ToolName,
						Arguments: string(b.ToolInput),
					},
				})
				pendingSeen = true
			case "tool_result":
				flushPending()
				message := sdk.Message{Role: "tool", ToolCallID: b.ToolUseID}
				setMessageContent(&message, b.ResultParts)
				out = append(out, message)
			}
		}
		flushPending()
		if len(blocks) == 0 {
			// Preserve an explicitly empty Anthropic message, but do not add
			// empty user messages around messages containing only tool_result.
			out = append(out, sdk.Message{Role: m.Role, Content: ""})
		}
	}
	return out, nil
}
