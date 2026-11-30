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

package proxy

import (
	"net/http"

	"github.com/dashscope/dashscope-confidential-maas/internal/proxy/anthropic"
	"github.com/dashscope/dashscope-confidential-maas/internal/proxy/openai"
	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

// Mode selects the routes exposed by a proxy command.
type Mode uint8

const (
	OpenAI Mode = iota
	Anthropic
	Combined
)

func (m Mode) command() string {
	switch m {
	case OpenAI:
		return "openai-proxy"
	case Anthropic:
		return "anthropic-proxy"
	case Combined:
		return "cmaas-api-proxy"
	default:
		return "unknown-proxy"
	}
}

func newRouter(mode Mode, manager *sdk.SessionManager, c config) http.Handler {
	var slots chan struct{}
	if c.maxConcurrency > 0 {
		slots = make(chan struct{}, c.maxConcurrency)
	}
	openAIHandler := openai.NewHandler(manager, openai.Options{
		Models: c.models, ServedModelName: c.servedModelName, InferenceSlots: slots, Debug: c.debug,
	})
	anthropicHandler := anthropic.NewHandler(manager, anthropic.Options{
		Models: c.models, ServedModelName: c.servedModelName, InferenceSlots: slots, Debug: c.debug,
		APIKeyPassthrough: c.manager.APIKeyPassthrough,
	})
	var handler http.Handler
	switch mode {
	case OpenAI:
		handler = openAIHandler
	case Anthropic:
		handler = anthropicHandler
	case Combined:
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/chat/completions", "/chat/completions", "/v1/responses", "/responses":
				openAIHandler.ServeHTTP(w, r)
			case "/v1/messages", "/messages":
				anthropicHandler.ServeHTTP(w, r)
			default:
				http.NotFound(w, r)
			}
		})
	default:
		handler = http.NotFoundHandler()
	}
	if c.debug {
		handler = logResponses(handler)
	}
	return handler
}
