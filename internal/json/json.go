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

// Package json is a performance wrapper around github.com/segmentio/encoding.
//
// On the happy path it uses segmentio/encoding, which is faster than
// encoding/json (SIMD-accelerated primitives via segmentio/asm on amd64,
// algorithmic optimizations elsewhere) while remaining a faithful
// standard-library replacement: it re-exports encoding/json's error types
// (notably *UnmarshalTypeError with .Field, which the proxy's
// jsonUnmarshalMessage relies on to rewrite type-mismatch errors) and
// produces the same error messages. When an Unmarshal/Marshal call fails it
// still falls back to encoding/json as a safety net so callers always see
// standard-library error semantics; the fallback only runs on malformed
// input, which is rare, so the hot path stays a single segmentio pass.
//
// Raw and error types (RawMessage, Number, UnmarshalTypeError) are aliased to
// encoding/json so they remain compatible across the wrapper boundary and
// with the pkg module (which uses encoding/json directly).
package json

import (
	"bytes"
	"io"

	stdjson "encoding/json"

	segjson "github.com/segmentio/encoding/json"
)

// Aliased standard-library types: callers see encoding/json's types so
// errors.As(*UnmarshalTypeError) matches segmentio's (re-exported) errors, and
// values interoperate with the pkg module (which uses encoding/json directly).
type (
	RawMessage         = stdjson.RawMessage
	Number             = stdjson.Number
	UnmarshalTypeError = stdjson.UnmarshalTypeError
	SyntaxError        = stdjson.SyntaxError
)

// Encoder and Decoder are the segmentio implementations; their Encode/Decode
// methods are API-compatible with encoding/json.
type (
	Encoder = segjson.Encoder
	Decoder = segjson.Decoder
)

// Unmarshal decodes data into v using segmentio/encoding. On error it retries
// with encoding/json as a safety net.
func Unmarshal(data []byte, v any) error {
	if err := segjson.Unmarshal(data, v); err == nil {
		return nil
	}
	return stdjson.Unmarshal(data, v)
}

// Marshal encodes v using segmentio/encoding. On error it retries with
// encoding/json.
func Marshal(v any) ([]byte, error) {
	if b, err := segjson.Marshal(v); err == nil {
		return b, nil
	}
	return stdjson.Marshal(v)
}

// MarshalIndent is the indented variant; falls back to encoding/json on error.
func MarshalIndent(v any, prefix, indent string) ([]byte, error) {
	if b, err := segjson.MarshalIndent(v, prefix, indent); err == nil {
		return b, nil
	}
	return stdjson.MarshalIndent(v, prefix, indent)
}

// NewEncoder returns a segmentio encoder writing to w.
func NewEncoder(w io.Writer) *segjson.Encoder {
	return segjson.NewEncoder(w)
}

// NewDecoder returns a segmentio decoder reading from r.
func NewDecoder(r io.Reader) *segjson.Decoder {
	return segjson.NewDecoder(r)
}

// Valid reports whether data is a valid JSON encoding.
func Valid(data []byte) bool {
	return segjson.Valid(data)
}

// Indent reformats a JSON value into dst.
func Indent(dst *bytes.Buffer, src []byte, prefix, indent string) error {
	return segjson.Indent(dst, src, prefix, indent)
}
