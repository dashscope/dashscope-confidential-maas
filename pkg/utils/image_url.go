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
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"mime"
	"strings"
)

// CmaasDataURLPrefix wraps encrypted media objects for gateway offload.
const CmaasDataURLPrefix = "data:application/octet-stream;base64,"

// The authenticated header fixes the algorithm and plaintext layout for version 1.
const encryptedMediaHeader = "CMAASENC\x01"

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

// EncryptImage encrypts a canonical MIME type and the original image file bytes.
// Image decoding and model-specific format checks remain the server's responsibility.
func EncryptImage(mediaType string, data, sessionKey []byte) ([]byte, error) {
	if !validImageMediaType(mediaType) || len(mediaType) > 65535 || len(data) == 0 {
		return nil, fmt.Errorf("invalid image media type or empty image data")
	}
	if len(sessionKey) != 32 {
		return nil, fmt.Errorf("invalid session key length")
	}
	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext := make([]byte, 2+len(mediaType)+len(data))
	binary.BigEndian.PutUint16(plaintext, uint16(len(mediaType)))
	copy(plaintext[2:], mediaType)
	copy(plaintext[2+len(mediaType):], data)
	defer clear(plaintext)
	object := make([]byte, len(encryptedMediaHeader)+gcm.NonceSize(), len(encryptedMediaHeader)+gcm.NonceSize()+len(plaintext)+gcm.Overhead())
	copy(object, encryptedMediaHeader)
	nonce := object[len(encryptedMediaHeader):]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate image nonce: %w", err)
	}
	return gcm.Seal(object, nonce, plaintext, []byte(encryptedMediaHeader)), nil
}

// DecryptImage authenticates a versioned object before parsing MIME or image bytes.
// Legacy ciphertext must use DecryptWithAESGCM; errors never select a fallback format.
func DecryptImage(object, sessionKey []byte) (string, []byte, error) {
	if len(object) < len(encryptedMediaHeader) || !bytes.Equal(object[:8], []byte("CMAASENC")) {
		return "", nil, fmt.Errorf("invalid encrypted image header")
	}
	if object[8] != 1 {
		return "", nil, fmt.Errorf("unsupported encrypted image version")
	}
	if len(sessionKey) != 32 {
		return "", nil, fmt.Errorf("invalid session key length")
	}
	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		return "", nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", nil, err
	}
	offset := len(encryptedMediaHeader) + gcm.NonceSize()
	if len(object) < offset+gcm.Overhead()+4 {
		return "", nil, fmt.Errorf("truncated encrypted image")
	}
	plaintext, err := gcm.Open(nil, object[len(encryptedMediaHeader):offset], object[offset:], object[:len(encryptedMediaHeader)])
	if err != nil {
		return "", nil, fmt.Errorf("encrypted image authentication failed")
	}
	mimeLen := int(binary.BigEndian.Uint16(plaintext))
	if mimeLen == 0 || mimeLen >= len(plaintext)-2 {
		clear(plaintext)
		return "", nil, fmt.Errorf("invalid encrypted image MIME length")
	}
	mediaType := string(plaintext[2 : 2+mimeLen])
	if !validImageMediaType(mediaType) {
		clear(plaintext)
		return "", nil, fmt.Errorf("invalid encrypted image media type")
	}
	return mediaType, plaintext[2+mimeLen:], nil
}

func validImageMediaType(mediaType string) bool {
	parsed, params, err := mime.ParseMediaType(mediaType)
	return err == nil && parsed == mediaType && len(params) == 0 && strings.HasPrefix(mediaType, "image/") && !strings.Contains(mediaType, "*")
}
