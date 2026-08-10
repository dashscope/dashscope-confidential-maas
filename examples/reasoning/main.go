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

// This example demonstrates enabling model thinking and consuming reasoning
// and answer text from the SDK's unified streaming channel.
//
// Run from the repository root:
//
//	export CMAAS_ENDPOINT="https://{WorkspaceId}.cn-beijing.maas.aliyuncs.com/api/v1/services"
//	export CMAAS_MODEL="<code>"
//	export DASHSCOPE_API_KEY="your-api-key"
//	go run ./examples/reasoning
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (runErr error) {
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

	completion, err := client.Chat(context.Background(), &sdk.ChatCompletionRequest{
		Messages: []sdk.Message{{Role: "user", Content: "Explain why the sky appears blue."}},
		Stream:   true,
		ChatTemplateKwargs: map[string]interface{}{
			"enable_thinking": true,
		},
	})
	if err != nil {
		return err
	}

	section := ""
	for chunk := range completion.Chunks {
		reasoning := chunk.ReasoningContent
		if reasoning == "" {
			reasoning = chunk.Reasoning
		}
		if reasoning != "" {
			if section != "reasoning" {
				if section != "" {
					fmt.Println()
				}
				fmt.Println("Reasoning:")
				section = "reasoning"
			}
			fmt.Print(reasoning)
		}
		if chunk.Content != "" {
			if section != "answer" {
				if section != "" {
					fmt.Println()
				}
				fmt.Println("Answer:")
				section = "answer"
			}
			fmt.Print(chunk.Content)
		}
	}
	if section != "" {
		fmt.Println()
	}
	if completion.Error != nil {
		return completion.Error
	}
	return nil
}
