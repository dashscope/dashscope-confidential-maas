package responseapi

import (
	"bytes"
	"encoding/json"
	"fmt"
)

type ResponsesText struct {
	Format json.RawMessage `json:"format,omitempty"`
}

type ResponsesRequest struct {
	Text               *ResponsesText      `json:"text,omitempty"`
	Include            []string            `json:"include,omitempty"`
	ParallelToolCalls  *bool               `json:"parallel_tool_calls,omitempty"`
	Model              string              `json:"model"`
	Input              ResponsesInput      `json:"input"`
	Instructions       string              `json:"instructions,omitempty"`
	Tools              []ResponsesTool     `json:"tools,omitempty"`
	ToolChoice         ResponsesToolChoice `json:"tool_choice,omitempty"`
	Stream             *bool               `json:"stream,omitempty"`
	Temperature        *float64            `json:"temperature,omitempty"`
	TopP               *float64            `json:"top_p,omitempty"`
	MaxOutputTokens    *int                `json:"max_output_tokens,omitempty"`
	Logprobs           *bool               `json:"logprobs,omitempty"`
	TopLogprobs        *int                `json:"top_logprobs,omitempty"`
	PreviousResponseID string              `json:"previous_response_id,omitempty"`
	// PromptCacheKey is OpenAI's cache-routing hint. Coding agents (e.g.
	// codex) set it to a stable conversation identifier; the proxy uses it
	// for session affinity when no session header is present. It is never
	// forwarded to the backend.
	PromptCacheKey string `json:"prompt_cache_key,omitempty"`
	Background     *bool  `json:"background,omitempty"`
	// Only false or an omitted store value is supported.
	Store *bool `json:"store,omitempty"`
	// Stored conversations are unsupported.
	Conversation   json.RawMessage     `json:"conversation,omitempty"`
	Reasoning      *ResponsesReasoning `json:"reasoning,omitempty"`
	EnableThinking *bool               `json:"enable_thinking,omitempty"`
	ThinkingBudget *int                `json:"thinking_budget,omitempty"`
}

// ResponsesReasoning carries reasoning options; effort is passed to Chat unchanged.
type ResponsesReasoning struct {
	Effort  string `json:"effort,omitempty"`
	Summary string `json:"summary,omitempty"`
}

// ResponsesInput is a discriminated union: string | ResponsesInputItem[].
type ResponsesInput struct {
	StringVal *string
	Items     []ResponsesInputItem
	Raw       json.RawMessage
}

func (r *ResponsesInput) UnmarshalJSON(data []byte) error {
	*r = ResponsesInput{Raw: data}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var items []ResponsesInputItem
		if err := json.Unmarshal(data, &items); err != nil {
			// Preserve field errors without including the request payload.
			return err
		}
		r.Items = items
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		r.StringVal = &s
		return nil
	}
	return fmt.Errorf("invalid responses input: expected string or array of items")
}

func (r ResponsesInput) MarshalJSON() ([]byte, error) {
	if r.StringVal != nil {
		return json.Marshal(*r.StringVal)
	}
	if r.Items != nil {
		return json.Marshal(r.Items)
	}
	if len(r.Raw) > 0 {
		return r.Raw, nil
	}
	return []byte(`""`), nil
}

func (r ResponsesInput) IsString() bool {
	return r.StringVal != nil
}

func (r ResponsesInput) HasItems() bool {
	return r.Items != nil
}

// ResponsesToolOutput accepts a string or an array of content parts.
type ResponsesToolOutput struct {
	StringVal *string
	Parts     []ResponsesContentPart
	Raw       json.RawMessage
}

func (o *ResponsesToolOutput) UnmarshalJSON(data []byte) error {
	*o = ResponsesToolOutput{Raw: data}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var parts []ResponsesContentPart
		if err := json.Unmarshal(data, &parts); err != nil {
			return err
		}
		o.Parts = parts
		return nil
	}
	if string(trimmed) == "null" {
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		o.StringVal = &s
		return nil
	}
	return fmt.Errorf("invalid tool output: expected string or array of content parts")
}

func (o ResponsesToolOutput) MarshalJSON() ([]byte, error) {
	if o.StringVal != nil {
		return json.Marshal(*o.StringVal)
	}
	if o.Parts != nil {
		return json.Marshal(o.Parts)
	}
	if len(o.Raw) > 0 {
		return o.Raw, nil
	}
	return []byte(`""`), nil
}

// Text returns the string form of the output: the plain string, or the text
// parts concatenated when the output is a content-part array.
func (o ResponsesToolOutput) Text() string {
	if o.StringVal != nil {
		return *o.StringVal
	}
	return joinTextContent(o.Parts)
}

type ResponsesInputItem struct {
	Type string `json:"type"`

	Role    string               `json:"role,omitempty"`
	Content ResponsesContentList `json:"content,omitempty"`

	ID        string      `json:"id,omitempty"`
	Name      string      `json:"name,omitempty"`
	CallID    string      `json:"call_id,omitempty"`
	Arguments interface{} `json:"arguments,omitempty"`
	Namespace string      `json:"namespace,omitempty"`
	Input     string      `json:"input,omitempty"`

	Summary   []ResponsesContentPart `json:"summary,omitempty"`
	Execution string                 `json:"execution,omitempty"`
	Tools     []ResponsesTool        `json:"tools,omitempty"`
	Output    ResponsesToolOutput    `json:"output,omitempty"`
}

// Arguments is a string for function_call and an object for client tool_search.
// Validate the discriminant before conversion, without echoing request content.
func (item *ResponsesInputItem) UnmarshalJSON(data []byte) error {
	type wire ResponsesInputItem
	var decoded wire
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	if decoded.Type == "tool_search_call" {
		if _, ok := decoded.Arguments.(map[string]interface{}); !ok {
			return fmt.Errorf("tool_search_call.arguments must be an object")
		}
	} else if decoded.Arguments != nil {
		if _, ok := decoded.Arguments.(string); !ok {
			return fmt.Errorf("function_call.arguments must be a string")
		}
	}
	*item = ResponsesInputItem(decoded)
	return nil
}

type ResponsesContentPart struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	ImageURL string `json:"image_url,omitempty"`
}

// ResponsesContentList accepts a string or typed content parts.
// A string is normalized to one input_text part.
type ResponsesContentList []ResponsesContentPart

func (c *ResponsesContentList) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*c = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*c = ResponsesContentList{{Type: "input_text", Text: s}}
		return nil
	}
	var parts []ResponsesContentPart
	if err := json.Unmarshal(data, &parts); err != nil {
		return err
	}
	*c = parts
	return nil
}

type ResponsesTool struct {
	Execution   string                 `json:"execution,omitempty"`
	Type        string                 `json:"type"`
	Name        string                 `json:"name,omitempty"`
	Description string                 `json:"description,omitempty"`
	Parameters  map[string]interface{} `json:"parameters,omitempty"`
	Strict      *bool                  `json:"strict,omitempty"`
	Function    *ResponsesToolFunction `json:"function,omitempty"`
	Tools       []ResponsesTool        `json:"tools,omitempty"`
	Children    []ResponsesTool        `json:"children,omitempty"`
}

type ResponsesToolFunction struct {
	Name        string                 `json:"name,omitempty"`
	Description string                 `json:"description,omitempty"`
	Parameters  map[string]interface{} `json:"parameters,omitempty"`
	Strict      *bool                  `json:"strict,omitempty"`
}

type ResponsesToolChoice struct {
	Str string
	Obj *ResponsesToolChoiceObj
}

type ResponsesToolChoiceObj struct {
	Mode      string                   `json:"mode,omitempty"`
	Tools     []ResponsesToolChoiceObj `json:"tools,omitempty"`
	Type      string                   `json:"type"`
	Name      string                   `json:"name,omitempty"`
	Namespace string                   `json:"namespace,omitempty"`
}

func (r *ResponsesToolChoice) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		r.Str = s
		r.Obj = nil
		return nil
	}
	var obj ResponsesToolChoiceObj
	if err := json.Unmarshal(data, &obj); err == nil {
		r.Obj = &obj
		return nil
	}
	return fmt.Errorf("invalid tool_choice: expected string or object")
}

func (r ResponsesToolChoice) MarshalJSON() ([]byte, error) {
	if r.Obj != nil {
		return json.Marshal(r.Obj)
	}
	if r.Str != "" {
		return json.Marshal(r.Str)
	}
	return []byte(`"auto"`), nil
}

func (r ResponsesToolChoice) IsString() bool {
	return r.Str != "" && r.Obj == nil
}

type ResponsesResponse struct {
	ID                string                      `json:"id"`
	Object            string                      `json:"object"`
	CreatedAt         int64                       `json:"created_at"`
	Model             string                      `json:"model"`
	Status            string                      `json:"status"`
	Output            []ResponsesOutputItem       `json:"output"`
	Usage             *ResponsesUsage             `json:"usage,omitempty"`
	OutputText        string                      `json:"output_text,omitempty"`
	Reasoning         *ResponsesReasoning         `json:"reasoning,omitempty"`
	MaxOutputTokens   *int                        `json:"max_output_tokens"`
	IncompleteDetails *ResponsesIncompleteDetails `json:"incomplete_details"`
	Error             *ResponsesError             `json:"error,omitempty"`
	ServiceTier       string                      `json:"x_service_tier,omitempty"`
}

// ResponsesIncompleteDetails records token-limit truncation.
type ResponsesIncompleteDetails struct {
	Reason string `json:"reason"`
}

type ResponsesUsage struct {
	InputTokens         int                      `json:"input_tokens"`
	OutputTokens        int                      `json:"output_tokens"`
	TotalTokens         int                      `json:"total_tokens"`
	InputTokensDetails  map[string]interface{}   `json:"input_tokens_details,omitempty"`
	OutputTokensDetails map[string]interface{}   `json:"output_tokens_details,omitempty"`
	XDetails            []map[string]interface{} `json:"x_details,omitempty"`
}

type ResponsesError struct {
	Type    string `json:"type"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

type ResponsesOutputItem struct {
	Type string `json:"type"`

	ID      string                   `json:"id,omitempty"`
	Status  string                   `json:"status,omitempty"`
	Role    string                   `json:"role,omitempty"`
	Content []ResponsesOutputContent `json:"content,omitempty"`

	CallID    string                 `json:"call_id,omitempty"`
	Name      string                 `json:"name,omitempty"`
	Arguments interface{}            `json:"arguments,omitempty"`
	Execution string                 `json:"execution,omitempty"`
	Namespace string                 `json:"namespace,omitempty"`
	Input     *string                `json:"input,omitempty"`
	Summary   []ResponsesContentPart `json:"summary,omitempty"`
}

// MarshalJSON preserves the required content array on message items.
func (item ResponsesOutputItem) MarshalJSON() ([]byte, error) {
	type outputItem ResponsesOutputItem
	if item.Type != "message" {
		return json.Marshal(outputItem(item))
	}
	content := item.Content
	if content == nil {
		content = []ResponsesOutputContent{}
	}
	return json.Marshal(struct {
		outputItem
		Content []ResponsesOutputContent `json:"content"`
	}{outputItem: outputItem(item), Content: content})
}

type ResponsesOutputContent struct {
	Logprobs    []interface{} `json:"logprobs,omitempty"`
	Type        string        `json:"type"`
	Text        string        `json:"text"`
	Annotations []interface{} `json:"annotations"`
}

type ResponsesSSEEvent struct {
	SequenceNumber int                     `json:"sequence_number"`
	Logprobs       []interface{}           `json:"logprobs,omitempty"`
	Type           string                  `json:"type"`
	Response       *ResponsesResponse      `json:"response,omitempty"`
	OutputIndex    *int                    `json:"output_index,omitempty"`
	ContentIndex   *int                    `json:"content_index,omitempty"`
	SummaryIndex   *int                    `json:"summary_index,omitempty"`
	Item           ResponsesOutputItem     `json:"item,omitempty"`
	Part           *ResponsesOutputContent `json:"part,omitempty"`
	Delta          string                  `json:"delta,omitempty"`
	ItemID         string                  `json:"item_id,omitempty"`
	Arguments      *string                 `json:"arguments,omitempty"`
	Input          *string                 `json:"input,omitempty"`
	Text           string                  `json:"text,omitempty"`
}
