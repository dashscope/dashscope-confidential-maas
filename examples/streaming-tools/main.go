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

// This example demonstrates a complete streaming tool-calling loop:
// accumulate streamed tool-call fragments, run a local mock tool, then send the
// tool result back to the model for the final answer.
//
// Run from the repository root:
//
//	export CMAAS_ENDPOINT="https://{WorkspaceId}.cn-beijing.maas.aliyuncs.com/api/v1/services"
//	export CMAAS_MODEL="<code>"
//	export DASHSCOPE_API_KEY="your-api-key"
//	go run ./examples/streaming-tools
package main

import (
	"context"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"log"
	"os"
	"strings"
	"time"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

type toolCall struct {
	id        string
	typ       string
	name      string
	arguments string
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (runErr error) {
	ctx := context.Background()
	client, err := sdk.NewClient(&sdk.Options{
		Endpoint: os.Getenv("CMAAS_ENDPOINT"),
		APIKey:   os.Getenv("DASHSCOPE_API_KEY"),
		Model:    os.Getenv("CMAAS_MODEL"),
	})
	if err != nil {
		return err
	}
	defer func() {
		if err := client.Close(); err != nil && runErr == nil {
			runErr = fmt.Errorf("close client: %w", err)
		}
	}()

	tools := []sdk.Tool{
		{
			Type: "function",
			Function: sdk.FunctionSchema{
				Name:        "get_current_time",
				Description: "Get the current time.",
				Parameters:  map[string]interface{}{},
			},
		},
		{
			Type: "function",
			Function: sdk.FunctionSchema{
				Name:        "get_current_weather",
				Description: "Get the current weather for a city.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"location": map[string]interface{}{
							"type":        "string",
							"description": "City or district, such as Hangzhou.",
						},
					},
					"required": []string{"location"},
				},
			},
		},
	}
	messages := []sdk.Message{{Role: "user", Content: "How is the weather in Hangzhou right now?"}}

	completion, err := client.Chat(ctx, &sdk.ChatCompletionRequest{
		Messages: messages,
		Stream:   true,
		Tools:    tools,
	})
	if err != nil {
		return err
	}

	calls := map[int]*toolCall{}
	callOrder := []int{}
	var assistantText strings.Builder
	for chunk := range completion.Chunks {
		assistantText.WriteString(chunk.Content)
		for _, delta := range chunk.ToolCalls {
			call := calls[delta.Index]
			if call == nil {
				call = &toolCall{}
				calls[delta.Index] = call
				callOrder = append(callOrder, delta.Index)
			}
			if delta.ID != "" {
				call.id = delta.ID
			}
			if delta.Type != "" {
				call.typ = delta.Type
			}
			if delta.Name != "" {
				call.name = delta.Name
			}
			call.arguments += delta.Arguments
		}
	}
	if completion.Error != nil {
		return completion.Error
	}
	if len(callOrder) == 0 {
		fmt.Println(strings.TrimSpace(assistantText.String()))
		return nil
	}

	fmt.Println("assistant requested tool calls:")
	assistantToolCalls := make([]sdk.ToolCall, 0, len(callOrder))
	for _, index := range callOrder {
		call := calls[index]
		fmt.Printf("tool[%d]: id=%s name=%s arguments=%s\n", index, call.id, call.name, call.arguments)
		assistantToolCalls = append(assistantToolCalls, toSDKToolCall(index, call))
	}

	messages = append(messages, sdk.Message{
		Role:      "assistant",
		Content:   assistantText.String(),
		ToolCalls: assistantToolCalls,
	})

	fmt.Println("\nlocal mock tool results:")
	for _, index := range callOrder {
		call := calls[index]
		result, err := runTool(call)
		if err != nil {
			return err
		}
		fmt.Printf("tool[%d]: %s\n", index, result)
		messages = append(messages, sdk.Message{
			Role:       "tool",
			ToolCallID: call.id,
			Content:    result,
		})
	}

	finalCompletion, err := client.Chat(ctx, &sdk.ChatCompletionRequest{
		Messages: messages,
		Stream:   true,
	})
	if err != nil {
		return err
	}

	fmt.Println("\nassistant final answer:")
	for chunk := range finalCompletion.Chunks {
		fmt.Print(chunk.Content)
	}
	if finalCompletion.Error != nil {
		return finalCompletion.Error
	}
	fmt.Println()
	return nil
}

func toSDKToolCall(index int, call *toolCall) sdk.ToolCall {
	typ := call.typ
	if typ == "" {
		typ = "function"
	}
	return sdk.ToolCall{
		Index: &index,
		ID:    call.id,
		Type:  typ,
		Function: sdk.FunctionCall{
			Name:      call.name,
			Arguments: call.arguments,
		},
	}
}

func runTool(call *toolCall) (string, error) {
	// Tool execution is application-owned. These mock implementations keep the
	// example self-contained; replace them with real business logic as needed.
	switch call.name {
	case "get_current_time":
		return marshalToolResult(map[string]string{
			"current_time": time.Now().Format(time.RFC3339),
		})
	case "get_current_weather":
		var args struct {
			Location string `json:"location"`
			City     string `json:"city"`
		}
		if err := json.Unmarshal([]byte(call.arguments), &args); err != nil {
			return "", fmt.Errorf("parse %s arguments: %w", call.name, err)
		}
		if args.Location == "" {
			args.Location = args.City
		}
		if args.Location == "" {
			args.Location = "Hangzhou"
		}
		return marshalToolResult(map[string]string{
			"location":    args.Location,
			"condition":   "cloudy",
			"temperature": "24C",
			"humidity":    "68%",
		})
	default:
		return "", fmt.Errorf("unsupported tool %q", call.name)
	}
}

func marshalToolResult(v interface{}) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
