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
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// ParseExtraHeaders parses comma-separated name=value pairs. Header values may
// contain unescaped spaces and equal signs; commas and percent signs must use
// RFC 3986 percent-encoding when they are part of a value.
func ParseExtraHeaders(raw string) (http.Header, error) {
	headers := make(http.Header)
	if strings.TrimSpace(raw) == "" {
		return headers, nil
	}

	for index, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		name, encodedValue, found := strings.Cut(pair, "=")
		name = strings.TrimSpace(name)
		if !found || name == "" {
			return nil, fmt.Errorf("extra header %d must use name=value format", index+1)
		}
		value, err := url.PathUnescape(strings.TrimSpace(encodedValue))
		if err != nil {
			return nil, fmt.Errorf("extra header %d %q has invalid percent-encoding", index+1, name)
		}
		if err := ValidateExtraHeaders(http.Header{name: []string{value}}); err != nil {
			return nil, fmt.Errorf("extra header %d: %w", index+1, err)
		}
		headers.Add(name, value)
	}
	return headers, nil
}

// ValidateExtraHeaders validates HTTP header names and values without exposing
// header values in returned errors.
func ValidateExtraHeaders(headers http.Header) error {
	for name, values := range headers {
		if !validHTTPHeaderName(name) {
			return fmt.Errorf("invalid HTTP header name %q", name)
		}
		for _, value := range values {
			if !validHTTPHeaderValue(value) {
				return fmt.Errorf("HTTP header %q has an invalid value", name)
			}
		}
	}
	return nil
}

func validHTTPHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, char := range name {
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", char) &&
			(char < '0' || char > '9') &&
			(char < 'A' || char > 'Z') &&
			(char < 'a' || char > 'z') {
			return false
		}
	}
	return true
}

func validHTTPHeaderValue(value string) bool {
	for _, char := range value {
		if char == '\r' || char == '\n' || char == 0x7f || (char < 0x20 && char != '\t') {
			return false
		}
	}
	return true
}
