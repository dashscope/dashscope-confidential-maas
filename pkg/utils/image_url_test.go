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

package utils

import (
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"testing"
)

// TestDecodeImageDataURLAcceptsImageMediaTypes keeps transport validation independent of model formats.
func TestDecodeImageDataURLAcceptsImageMediaTypes(t *testing.T) {
	for _, media := range []string{"image/png", "image/heic", "image/avif", "image/tiff"} {
		actual, data, err := DecodeImageDataURL("data:" + media + ";base64,aGVsbG8=")
		require.NoError(t, err)
		assert.Equal(t, media, actual)
		assert.Equal(t, "hello", string(data))
	}
}

// TestDecodeImageDataURLRejectsMalformedInput checks URLs, invalid headers and invalid payloads.
func TestDecodeImageDataURLRejectsMalformedInput(t *testing.T) {
	for _, raw := range []string{
		"https://example.com/a.png", "file:///image.png", "data:image/png;base64",
		"data:image/png,hello", "data:text/plain;base64,aA==", "data:image/*;base64,aA==",
		"data:image/;base64,aA==", "data:image/png;base64junk,aA==", "data:image/png;base64,",
		"data:image/png;base64,\r\n", "data:image/png;base64,%%%", "data:image/png;base64,aB==",
		"data:image/png;base64,aA==trailing",
	} {
		_, _, err := DecodeImageDataURL(raw)
		assert.Error(t, err, "input: %q", raw)
	}
}
