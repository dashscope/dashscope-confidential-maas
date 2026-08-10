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

// This example demonstrates consuming streamed text from the SDK's unified
// streaming channel.
//
// Run from the repository root:
//
//	export CMAAS_ENDPOINT="https://{WorkspaceId}.cn-beijing.maas.aliyuncs.com/api/v1/services"
//	export CMAAS_MODEL="<code>"
//	export DASHSCOPE_API_KEY="your-api-key"
//	go run ./examples/streaming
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
		Messages: []sdk.Message{{Role: "user", Content: "Write a short story."}},
		Stream:   true,
	})
	if err != nil {
		return err
	}

	for chunk := range completion.Chunks {
		fmt.Print(chunk.Content)
	}
	fmt.Println()
	if completion.Error != nil {
		return completion.Error
	}
	return nil
}
