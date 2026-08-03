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

package main

import (
	"context"
	"fmt"
	"hash/fnv"
	"strings"
	"sync/atomic"

	"github.com/dashscope/dashscope-confidential-maas/sdk"
)

type pool struct {
	clients   []*sdk.Client
	available chan *sdk.Client
	http      bool
	next      atomic.Uint64
}

func newPool(n int, opts *sdk.Options) (*pool, error) {
	if n <= 0 {
		return nil, fmt.Errorf("workers must be positive")
	}
	p := &pool{
		clients: make([]*sdk.Client, 0, n),
		http:    strings.HasPrefix(opts.Endpoint, "http://") || strings.HasPrefix(opts.Endpoint, "https://"),
	}
	if !p.http {
		p.available = make(chan *sdk.Client, n)
	}
	for i := 0; i < n; i++ {
		c, err := sdk.NewClient(opts)
		if err != nil {
			p.close()
			return nil, fmt.Errorf("failed to create client %d: %w", i, err)
		}
		p.clients = append(p.clients, c)
		if p.available != nil {
			p.available <- c
		}
	}
	return p, nil
}

func (p *pool) acquire(ctx context.Context, affinityKey string) (*sdk.Client, error) {
	if p.http {
		if affinityKey != "" {
			hash := fnv.New64a()
			_, _ = hash.Write([]byte(affinityKey))
			return p.clients[hash.Sum64()%uint64(len(p.clients))], nil
		}
		index := p.next.Add(1) - 1
		return p.clients[index%uint64(len(p.clients))], nil
	}
	select {
	case c := <-p.available:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *pool) release(c *sdk.Client) {
	if c != nil && p.available != nil {
		p.available <- c
	}
}

func (p *pool) close() {
	for _, c := range p.clients {
		_ = c.Close()
	}
}
