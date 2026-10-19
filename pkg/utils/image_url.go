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
	"encoding/base64"
	"fmt"
	"mime"
	"strings"
)

// ParseImageDataURL checks the image Data URL header and returns its media type and encoded payload.
// It does not decide which image formats a model supports.
func ParseImageDataURL(raw string) (string, string, error) {
	header, encoded, ok := strings.Cut(raw, ",")
	if !ok || !strings.HasPrefix(header, "data:") {
		return "", "", fmt.Errorf("image input must be a base64 data URL; remote URLs are not supported")
	}
	media, ok := strings.CutSuffix(strings.TrimPrefix(header, "data:"), ";base64")
	if !ok {
		return "", "", fmt.Errorf("image data URL must use base64 encoding")
	}
	mediaType, _, err := mime.ParseMediaType(media)
	if err != nil || !strings.HasPrefix(mediaType, "image/") || strings.Contains(mediaType, "*") {
		return "", "", fmt.Errorf("image data URL must declare a valid image media type")
	}
	if encoded == "" {
		return "", "", fmt.Errorf("image data URL must contain non-empty data")
	}
	return mediaType, encoded, nil
}

// DecodeImageDataURL validates the entire Base64 payload without imposing model-specific size or format limits.
func DecodeImageDataURL(raw string) (string, []byte, error) {
	mediaType, encoded, err := ParseImageDataURL(raw)
	if err != nil {
		return "", nil, err
	}
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return "", nil, fmt.Errorf("invalid image base64 data")
	}
	if len(data) == 0 {
		return "", nil, fmt.Errorf("image data URL must contain non-empty data")
	}
	return mediaType, data, nil
}
