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
	"encoding/hex"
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

// TestEncryptedImageRoundTrip preserves raw bytes, authenticates MIME and uses fresh nonces.
func TestEncryptedImageRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for _, media := range []string{"image/png", "image/jpeg", "image/webp", "image/gif", "image/bmp", "image/tiff", "image/heic"} {
		raw := []byte{0, 1, 2, 3, 255}
		object, err := EncryptImage(media, raw, key)
		require.NoError(t, err)
		assert.Len(t, object, len(raw)+len(media)+39)
		actual, data, err := DecryptImage(object, key)
		require.NoError(t, err)
		assert.Equal(t, media, actual)
		assert.Equal(t, raw, data)
		second, err := EncryptImage(media, raw, key)
		require.NoError(t, err)
		assert.NotEqual(t, object[9:21], second[9:21])
		assert.Equal(t, []byte{0, 1, 2, 3, 255}, raw)
	}
}

// TestDecryptImagePythonVector fixes the wire layout against Python cryptography AESGCM.
func TestDecryptImagePythonVector(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	object, err := hex.DecodeString("434d414153454e4301000102030405060708090a0b470bbf76a482a734fd2ff002e1a73f6089cc8df766abb3db7ccc90d17f29092c13c8e1")
	require.NoError(t, err)
	media, data, err := DecryptImage(object, key)
	require.NoError(t, err)
	assert.Equal(t, "image/png", media)
	assert.Equal(t, []byte("\x89PNG\r\n\x1a\n"), data)
	for i := range object {
		corrupted := bytes.Clone(object)
		corrupted[i] ^= 1
		_, _, err := DecryptImage(corrupted, key)
		assert.Error(t, err, "modified byte %d", i)
	}
	for n := range object {
		_, _, err := DecryptImage(object[:n], key)
		assert.Error(t, err, "truncated at %d", n)
	}
	_, _, err = DecryptImage(object, bytes.Repeat([]byte{3}, 32))
	assert.Error(t, err)
	_, _, err = DecryptImage(object, key[:16])
	assert.Error(t, err)
}

// TestEncryptedImageRejectsInvalidPayload checks authenticated malformed fields without guessing a format.
func TestEncryptedImageRejectsInvalidPayload(t *testing.T) {
	key := make([]byte, 32)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	for _, plaintext := range [][]byte{
		{}, {0}, {0, 0, 1, 2}, {255, 255, 1, 2}, []byte("\x00\x09image/png"),
		[]byte("\x00\x09IMAGE/PNGx"), []byte("\x00\x0atext/plainx"), []byte("\x00\x07image/*x"),
	} {
		object := append([]byte(encryptedMediaHeader), make([]byte, 12)...)
		object = gcm.Seal(object, object[9:21], plaintext, object[:9])
		_, _, err := DecryptImage(object, key)
		assert.Error(t, err)
	}
	for _, media := range []string{"", "image/*", "IMAGE/PNG", "text/plain", "image/png;foo=bar"} {
		_, err := EncryptImage(media, []byte{1}, key)
		assert.Error(t, err)
	}
	_, err = EncryptImage("image/png", nil, key)
	assert.Error(t, err)
	_, err = EncryptImage("image/png", []byte{1}, key[:16])
	assert.Error(t, err)
	legacy, err := EncryptWithAESGCM([]byte("data:image/png;base64,eA=="), key)
	require.NoError(t, err)
	_, _, err = DecryptImage(legacy, key)
	assert.Error(t, err)
}
