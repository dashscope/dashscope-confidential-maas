package responseapi

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

const (
	customToolInputField = "input"
	toolSearchProxyName  = "tool_search"
	chatToolNameMaxLen   = 64
)

type toolKind string

const (
	toolKindFunction   toolKind = "function"
	toolKindNamespace  toolKind = "namespace"
	toolKindCustom     toolKind = "custom"
	toolKindToolSearch toolKind = "tool_search"
)

type toolSpec struct {
	kind      toolKind
	name      string
	namespace string
}

type ToolContext struct {
	chatTools      []sdk.Tool
	reservedNames  map[string]bool
	specToChatName map[toolSpec]string
	chatNameToSpec map[string]toolSpec
}

func NewToolContextFromRequest(req *ResponsesRequest) *ToolContext {
	tc := &ToolContext{
		reservedNames:  make(map[string]bool),
		specToChatName: make(map[toolSpec]string),
		chatNameToSpec: make(map[string]toolSpec),
	}
	if req == nil {
		return tc
	}
	tools := append([]ResponsesTool(nil), req.Tools...)
	for _, item := range req.Input.Items {
		if item.Type == "tool_search_output" && item.Execution == "client" {
			tools = append(tools, item.Tools...)
		}
	}
	// Reserve client-visible flat names before allocating namespace aliases.
	for _, tool := range tools {
		if tool.Type == "function" || tool.Type == "custom" {
			tc.reservedNames[responseToolName(&tool)] = true
		}
	}
	for _, item := range req.Input.Items {
		if (item.Type == "function_call" || item.Type == "custom_tool_call") && item.Namespace == "" {
			tc.reservedNames[item.Name] = true
		}
	}
	for i := range tools {
		tc.addResponseTool(&tools[i])
	}
	// History may contain calls to tools no longer enabled for this turn.
	// Allocate their aliases without re-enabling their declarations.
	for _, item := range req.Input.Items {
		if item.Type == "tool_search_call" {
			tc.allocateName(toolSearchProxyName, toolSpec{kind: toolKindToolSearch, name: toolSearchProxyName})
		}
		if item.Type == "function_call" {
			if item.Namespace != "" {
				tc.allocateName(flattenNamespaceToolName(item.Namespace, item.Name), toolSpec{kind: toolKindNamespace, name: item.Name, namespace: item.Namespace})
			} else {
				tc.allocateName(item.Name, toolSpec{kind: toolKindFunction, name: item.Name})
			}
		}
		if item.Type == "custom_tool_call" {
			tc.allocateName(item.Name, toolSpec{kind: toolKindCustom, name: item.Name})
		}
	}
	return tc
}

func (tc *ToolContext) Tools() []sdk.Tool {
	return tc.chatTools
}

func (tc *ToolContext) Lookup(chatName string) (toolSpec, bool) {
	spec, ok := tc.chatNameToSpec[chatName]
	return spec, ok
}

func (tc *ToolContext) ChatNameForResponseFunction(name, namespace string) string {
	if namespace != "" {
		if chatName, ok := tc.specToChatName[toolSpec{kind: toolKindNamespace, name: name, namespace: namespace}]; ok {
			return chatName
		}
		return flattenNamespaceToolName(namespace, name)
	}
	if chatName, ok := tc.specToChatName[toolSpec{kind: toolKindFunction, name: name}]; ok {
		return chatName
	}
	return name
}

func (tc *ToolContext) addResponseTool(tool *ResponsesTool) {
	switch tool.Type {
	case "function":
		tc.addFunctionTool(tool, "")
	case "custom":
		tc.addCustomTool(tool)
	case "tool_search":
		tc.addToolSearchTool(tool)
	case "namespace":
		tc.addNamespaceTool(tool)
	}
}

func (tc *ToolContext) addFunctionTool(tool *ResponsesTool, namespace string) {
	originalName := responseToolName(tool)
	if originalName == "" {
		return
	}
	chatName := originalName
	kind := toolKindFunction
	if namespace != "" {
		chatName = flattenNamespaceToolName(namespace, originalName)
		kind = toolKindNamespace
	}
	chatTool := responseFunctionToolToSDKTool(tool, chatName)
	if chatTool == nil {
		return
	}
	tc.addChatTool(chatName, toolSpec{kind: kind, name: originalName, namespace: namespace}, *chatTool)
}

func (tc *ToolContext) addCustomTool(tool *ResponsesTool) {
	name := responseToolName(tool)
	if name == "" {
		return
	}
	desc := tool.Description
	if desc == "" {
		desc = "Custom tool."
	}
	tc.addChatTool(name, toolSpec{kind: toolKindCustom, name: name}, sdk.Tool{
		Type: "function",
		Function: sdk.FunctionSchema{
			Name:        name,
			Description: desc,
			Parameters:  customToolParameters(),
		},
	})
}

func (tc *ToolContext) searchName() string {
	if name, ok := tc.specToChatName[toolSpec{kind: toolKindToolSearch, name: toolSearchProxyName}]; ok {
		return name
	}
	return toolSearchProxyName
}

func (tc *ToolContext) addToolSearchTool(tool *ResponsesTool) {
	if tool.Execution != "client" {
		return
	}
	tc.addChatTool(toolSearchProxyName, toolSpec{kind: toolKindToolSearch, name: toolSearchProxyName}, sdk.Tool{
		Type: "function", Function: sdk.FunctionSchema{Name: toolSearchProxyName, Description: tool.Description, Parameters: tool.Parameters},
	})
}

func (tc *ToolContext) addNamespaceTool(tool *ResponsesTool) {
	namespace := tool.Name
	if namespace == "" {
		return
	}
	children := tool.Tools
	if children == nil {
		children = tool.Children
	}
	for i := range children {
		if children[i].Type == "function" {
			tc.addFunctionTool(&children[i], namespace)
		}
	}
}

func (tc *ToolContext) allocateName(candidate string, spec toolSpec) string {
	if name, ok := tc.specToChatName[spec]; ok {
		return name
	}
	name := candidate
	if (spec.kind == toolKindNamespace || spec.kind == toolKindToolSearch) && len(name) > chatToolNameMaxLen {
		name = name[:chatToolNameMaxLen]
	}
	for suffix := 2; ; suffix++ {
		_, used := tc.chatNameToSpec[name]
		reserved := (spec.kind == toolKindNamespace || spec.kind == toolKindToolSearch) && tc.reservedNames[name]
		if !used && !reserved {
			break
		}
		tail := "_" + strconv.Itoa(suffix)
		prefix := candidate
		if len(prefix) > chatToolNameMaxLen-len(tail) {
			prefix = prefix[:chatToolNameMaxLen-len(tail)]
		}
		name = prefix + tail
	}
	tc.specToChatName[spec] = name
	tc.chatNameToSpec[name] = spec
	return name
}

func (tc *ToolContext) addChatTool(chatName string, spec toolSpec, chatTool sdk.Tool) {
	if chatName == "" {
		return
	}
	if _, ok := tc.specToChatName[spec]; ok {
		return
	}
	chatTool.Function.Name = tc.allocateName(chatName, spec)
	tc.chatTools = append(tc.chatTools, chatTool)
}

func responseToolName(tool *ResponsesTool) string {
	if tool.Function != nil {
		if n := tool.Function.Name; n != "" {
			return n
		}
	}
	if n := tool.Name; n != "" {
		return n
	}
	return ""
}

func responseFunctionToolToSDKTool(tool *ResponsesTool, chatName string) *sdk.Tool {
	if tool.Type != "function" {
		return nil
	}
	desc := ""
	if tool.Function != nil {
		desc = tool.Function.Description
	}
	if desc == "" {
		desc = tool.Description
	}
	var params map[string]interface{}
	if tool.Function != nil && len(tool.Function.Parameters) > 0 {
		params = tool.Function.Parameters
	} else {
		params = tool.Parameters
	}
	return &sdk.Tool{
		Type: "function",
		Function: sdk.FunctionSchema{
			Name:        chatName,
			Description: desc,
			Parameters:  params,
		},
	}
}

func flattenNamespaceToolName(namespace, name string) string {
	full := namespace + "__" + name
	if len(full) <= chatToolNameMaxLen {
		return full
	}
	return full[:chatToolNameMaxLen]
}

func toResponseToolCall(callID, chatName, argumentsJSON string, tc *ToolContext, status string) ResponsesOutputItem {
	if status == "" {
		status = "completed"
	}
	spec, ok := tc.Lookup(chatName)
	if ok && spec.kind == toolKindToolSearch {
		var arguments map[string]interface{}
		if argumentsJSON != "" {
			decoder := json.NewDecoder(strings.NewReader(argumentsJSON))
			decoder.UseNumber()
			_ = decoder.Decode(&arguments)
		}
		return ResponsesOutputItem{Type: "tool_search_call", ID: callID, CallID: callID, Execution: "client", Arguments: arguments, Status: status}
	}
	if ok && spec.kind == toolKindCustom {
		input := customToolInputFromChatArguments(argumentsJSON)
		return ResponsesOutputItem{
			Type:   "custom_tool_call",
			ID:     customToolItemID(callID),
			CallID: callID,
			Name:   spec.name,
			Input:  &input,
			Status: status,
		}
	}
	if ok && spec.kind == toolKindNamespace {
		return ResponsesOutputItem{
			Type:      "function_call",
			ID:        callID,
			CallID:    callID,
			Name:      spec.name,
			Namespace: spec.namespace,
			Arguments: argumentsJSON,
			Status:    status,
		}
	}
	name := chatName
	if ok {
		name = spec.name
	}
	return ResponsesOutputItem{
		Type:      "function_call",
		ID:        callID,
		CallID:    callID,
		Name:      name,
		Arguments: argumentsJSON,
		Status:    status,
	}
}

func customToolInputFromChatArguments(argumentsJSON string) string {
	if strings.TrimSpace(argumentsJSON) == "" {
		return ""
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(argumentsJSON), &parsed); err == nil {
		if input, ok := parsed[customToolInputField]; ok {
			if s, ok := input.(string); ok {
				return s
			}
			b, _ := json.Marshal(input)
			return string(b)
		}
	}
	return argumentsJSON
}

func customToolItemID(callID string) string {
	return "ctc_" + callID
}

// extractCustomInputPrefix decodes the available input string from partial arguments.
// The bool reports whether the input wrapper was found. Incomplete escapes and
// surrogate pairs are buffered so deltas match the final parse.
func extractCustomInputPrefix(buf string) (string, bool) {
	start, ok := customInputValueStart(buf)
	if !ok {
		return "", false
	}
	body := buf[start:]
	safe := len(body)
	complete := false
	for i := 0; i < len(body); {
		switch body[i] {
		case '"':
			safe = i
			complete = true
		case '\\':
			if i+1 >= len(body) {
				safe = i
			} else if body[i+1] == 'u' && i+6 > len(body) {
				safe = i
			} else {
				i += 2
				continue
			}
		default:
			i++
			continue
		}
		break
	}
	if !complete {
		for safe >= 6 && isHighSurrogateEscape(body[safe-6:safe]) {
			safe -= 6
		}
	}
	var decoded string
	if err := json.Unmarshal([]byte(`"`+body[:safe]+`"`), &decoded); err != nil {
		return "", false
	}
	return decoded, true
}

// customInputValueStart locates the opening input string in a custom-tool wrapper.
func customInputValueStart(buf string) (int, bool) {
	i := skipJSONSpace(buf, 0)
	if i >= len(buf) || buf[i] != '{' {
		return 0, false
	}
	i = skipJSONSpace(buf, i+1)
	if i >= len(buf) || buf[i] != '"' {
		return 0, false
	}
	end, ok := scanJSONString(buf, i)
	if !ok || buf[i+1:end-1] != customToolInputField {
		return 0, false
	}
	i = skipJSONSpace(buf, end)
	if i >= len(buf) || buf[i] != ':' {
		return 0, false
	}
	i = skipJSONSpace(buf, i+1)
	if i >= len(buf) || buf[i] != '"' {
		return 0, false
	}
	return i + 1, true
}

// scanJSONString returns the position after the closing quote, or false if truncated.
func scanJSONString(buf string, open int) (int, bool) {
	for i := open + 1; i < len(buf); {
		switch buf[i] {
		case '\\':
			i += 2
		case '"':
			return i + 1, true
		default:
			i++
		}
	}
	return 0, false
}

func skipJSONSpace(buf string, i int) int {
	for i < len(buf) {
		switch buf[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func isHighSurrogateEscape(esc string) bool {
	if len(esc) != 6 || esc[0] != '\\' || esc[1] != 'u' {
		return false
	}
	v, err := strconv.ParseUint(esc[2:], 16, 32)
	if err != nil {
		return false
	}
	return v >= 0xD800 && v <= 0xDBFF
}

// customInputCatchUp returns input not yet streamed.
// If the prefix differs, emit no delta and leave the done event authoritative.
func customInputCatchUp(full, sent string) string {
	if strings.HasPrefix(full, sent) {
		return full[len(sent):]
	}
	if sent == "" {
		return full
	}
	return ""
}

func toSDKToolChoice(choice *ResponsesToolChoice, tc *ToolContext) json.RawMessage {
	if choice == nil {
		return nil
	}
	if choice.IsString() {
		raw, err := json.Marshal(choice.Str)
		if err != nil {
			return nil
		}
		return raw
	}
	if choice.Obj == nil {
		return nil
	}
	switch choice.Obj.Type {
	case "allowed_tools":
		raw, _ := json.Marshal(choice.Obj.Mode)
		return raw
	case "function", "custom", "tool_search":
		name, _ := tc.ChatNameForToolChoice(choice.Obj)
		return marshalFunctionToolChoice(name)
	default:
		return nil
	}
}

func marshalFunctionToolChoice(name string) json.RawMessage {
	raw, err := json.Marshal(map[string]interface{}{
		"type":     "function",
		"function": map[string]string{"name": name},
	})
	if err != nil {
		return nil
	}
	return raw
}

func customToolParameters() map[string]interface{} {
	return map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"input": map[string]interface{}{
				"type":        "string",
				"description": "Input to pass to the custom tool.",
			},
		},
		"required": []string{"input"},
	}
}

// ChatNameForToolChoice reports whether the exact tool identity has an alias.
func (tc *ToolContext) ChatNameForToolChoice(choice *ResponsesToolChoiceObj) (string, bool) {
	spec := toolSpec{kind: toolKind(choice.Type), name: choice.Name, namespace: choice.Namespace}
	if choice.Type == "function" && choice.Namespace != "" {
		spec.kind = toolKindNamespace
	}
	if choice.Type == "tool_search" {
		spec.name = toolSearchProxyName
	}
	if name, ok := tc.specToChatName[spec]; ok {
		return name, true
	}
	if spec.kind == toolKindNamespace {
		return flattenNamespaceToolName(spec.namespace, spec.name), false
	}
	return spec.name, false
}

func (tc *ToolContext) customName(name string) string {
	if alias, ok := tc.specToChatName[toolSpec{kind: toolKindCustom, name: name}]; ok {
		return alias
	}
	return name
}
