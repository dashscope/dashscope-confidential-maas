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
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/dashscope/dashscope-confidential-maas/internal/json"
	"io"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"

	"github.com/dashscope/dashscope-confidential-maas/pkg/transparency"
)

const (
	ociImageIndexMediaType       = "application/vnd.oci.image.index.v1+json"
	dockerManifestListMediaType  = "application/vnd.docker.distribution.manifest.list.v2+json"
	ociImageManifestMediaType    = "application/vnd.oci.image.manifest.v1+json"
	dockerImageManifestMediaType = "application/vnd.docker.distribution.manifest.v2+json"
)

type ociIndex struct {
	Manifests []ociDescriptor `json:"manifests"`
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type ociManifest struct {
	Config ociDescriptor   `json:"config"`
	Layers []ociDescriptor `json:"layers"`
}

type ociVerificationCounts struct {
	Indexes   int
	Manifests int
	Configs   int
	Layers    int
}

type ociBlobStore interface {
	ReadFile(name string) ([]byte, string, error)
	ReadDescriptor(desc ociDescriptor) ([]byte, string, error)
	VerifyDescriptor(desc ociDescriptor, label string) error
}

type ociLayoutStore struct {
	root string
}

type archiveEntry struct {
	offset int64
	size   int64
}

type ociArchiveStore struct {
	path    string
	file    *os.File
	entries map[string]archiveEntry
}

type countingReader struct {
	r io.Reader
	n int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += int64(n)
	return n, err
}

func verifyCMAASRuntimeOCIArtifact(name, path string, measurement transparency.Measurement) (artifactVerification, error) {
	expected, err := measurementDigest(measurement, "sha256")
	if err != nil {
		return artifactVerification{}, err
	}
	result, err := verifyOCIImageManifestDigest(path, expected)
	if err != nil {
		return artifactVerification{}, err
	}
	result.Name = name
	result.Path = path
	return result, nil
}

func verifyOCIImageManifestDigest(path string, expected string) (artifactVerification, error) {
	info, err := os.Stat(path)
	if err != nil {
		return artifactVerification{}, fmt.Errorf("open OCI image artifact: %w", err)
	}
	if info.IsDir() {
		store := &ociLayoutStore{root: path}
		indexBytes, _, err := store.ReadFile("index.json")
		if err != nil {
			return artifactVerification{}, fmt.Errorf("read OCI index.json: %w", err)
		}
		return verifyOCIStoredImage("oci-layout", path, indexBytes, expected, store)
	}

	store, err := newOCIArchiveStore(path)
	if err != nil {
		return artifactVerification{}, err
	}
	defer store.file.Close()
	indexBytes, _, err := store.ReadFile("index.json")
	if err != nil {
		return artifactVerification{}, fmt.Errorf("read OCI index.json from archive: %w", err)
	}
	return verifyOCIStoredImage("oci-archive", path, indexBytes, expected, store)
}

func verifyOCIStoredImage(format, artifactPath string, indexBytes []byte, expected string, store ociBlobStore) (artifactVerification, error) {
	algorithm, _, err := splitDigest(expected)
	if err != nil {
		return artifactVerification{}, err
	}
	if algorithm != "sha256" {
		return artifactVerification{}, fmt.Errorf("unsupported OCI measurement digest algorithm %q", algorithm)
	}
	var index ociIndex
	if err := json.Unmarshal(indexBytes, &index); err != nil {
		return artifactVerification{}, fmt.Errorf("parse OCI index.json: %w", err)
	}
	if len(index.Manifests) == 0 {
		return artifactVerification{}, fmt.Errorf("OCI index.json contains no image manifests")
	}

	counts := &ociVerificationCounts{}
	visited := map[string]ociDescriptor{}
	indexDigest := sha256Digest(indexBytes)
	rootObject := "image index (index.json)"
	actual := indexDigest
	if indexDigest == expected {
		counts.Indexes++
		for i, desc := range index.Manifests {
			if err := verifyOCIImageDescriptor(store, desc, fmt.Sprintf("OCI index manifest %d", i), visited, counts); err != nil {
				return artifactVerification{}, err
			}
		}
	} else {
		matches := make([]ociDescriptor, 0, 1)
		for _, desc := range index.Manifests {
			if desc.Digest == expected {
				matches = append(matches, desc)
			}
		}
		if len(matches) == 0 {
			return artifactVerification{}, fmt.Errorf("digest mismatch: release manifest=%s OCI index.json=%s and no root descriptor matches", expected, indexDigest)
		}
		if len(matches) > 1 {
			return artifactVerification{}, fmt.Errorf("OCI index.json contains duplicate root descriptor for %s", expected)
		}
		if err := verifyOCIImageDescriptor(store, matches[0], "OCI root descriptor", visited, counts); err != nil {
			return artifactVerification{}, err
		}
		// ReadDescriptor has recomputed and verified this digest against the blob contents.
		actual = matches[0].Digest
		rootObject = "image index (referenced by index.json)"
		if matches[0].MediaType == ociImageManifestMediaType || matches[0].MediaType == dockerImageManifestMediaType {
			rootObject = "image manifest (referenced by index.json)"
		}
	}

	return artifactVerification{
		Path:     artifactPath,
		Verifier: "oci_image",
		Details: []verificationDetail{
			{Label: "reference measurement (OCI digest)", Value: expected},
			{Label: "recomputed measurement", Value: actual},
			{Label: "measurement check", Value: "release manifest == recomputed OCI digest"},
			{Label: "format", Value: format},
			{Label: "root object", Value: rootObject},
			{Label: "verified content", Value: fmt.Sprintf("indexes: %d, manifests: %d, configs: %d, layers: %d", counts.Indexes, counts.Manifests, counts.Configs, counts.Layers)},
			{Label: "blob checks", Value: "descriptor sizes and SHA-256 digests verified"},
		},
	}, nil
}

func verifyOCIImageDescriptor(store ociBlobStore, desc ociDescriptor, label string, visited map[string]ociDescriptor, counts *ociVerificationCounts) error {
	if previous, exists := visited[desc.Digest]; exists {
		if previous.Size != desc.Size || previous.MediaType != desc.MediaType {
			return fmt.Errorf("%s conflicts with another descriptor for %s", label, desc.Digest)
		}
		return nil
	}
	blob, _, err := store.ReadDescriptor(desc)
	if err != nil {
		return fmt.Errorf("read %s: %w", label, err)
	}
	visited[desc.Digest] = desc

	switch desc.MediaType {
	case ociImageIndexMediaType, dockerManifestListMediaType:
		var index ociIndex
		if err := json.Unmarshal(blob, &index); err != nil {
			return fmt.Errorf("parse %s image index: %w", label, err)
		}
		if len(index.Manifests) == 0 {
			return fmt.Errorf("%s image index contains no manifests", label)
		}
		counts.Indexes++
		for i, child := range index.Manifests {
			if err := verifyOCIImageDescriptor(store, child, fmt.Sprintf("%s manifest %d", label, i), visited, counts); err != nil {
				return err
			}
		}
		return nil

	case ociImageManifestMediaType, dockerImageManifestMediaType:
		var manifest ociManifest
		if err := json.Unmarshal(blob, &manifest); err != nil {
			return fmt.Errorf("parse %s image manifest: %w", label, err)
		}
		counts.Manifests++
		if err := store.VerifyDescriptor(manifest.Config, label+" config"); err != nil {
			return err
		}
		counts.Configs++
		for i, layer := range manifest.Layers {
			if err := store.VerifyDescriptor(layer, fmt.Sprintf("%s layer %d", label, i)); err != nil {
				return err
			}
			counts.Layers++
		}
		return nil

	default:
		return fmt.Errorf("%s has unsupported mediaType %q", label, desc.MediaType)
	}
}

func (s *ociLayoutStore) ReadFile(name string) ([]byte, string, error) {
	path := filepath.Join(s.root, filepath.FromSlash(name))
	data, err := os.ReadFile(path)
	return data, path, err
}

func (s *ociLayoutStore) ReadDescriptor(desc ociDescriptor) ([]byte, string, error) {
	name, err := ociBlobName(desc.Digest)
	if err != nil {
		return nil, "", err
	}
	if desc.Size < 0 {
		return nil, "", fmt.Errorf("metadata blob has negative size %d", desc.Size)
	}
	data, location, err := s.ReadFile(name)
	if err != nil {
		return nil, "", err
	}
	if err := verifyDescriptorBytes(desc, data); err != nil {
		return nil, "", err
	}
	return data, location, nil
}

func (s *ociLayoutStore) VerifyDescriptor(desc ociDescriptor, label string) error {
	name, err := ociBlobName(desc.Digest)
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(s.root, filepath.FromSlash(name)))
	if err != nil {
		return fmt.Errorf("read %s blob: %w", label, err)
	}
	defer f.Close()
	return verifyDescriptorReader(desc, f, label)
}

func newOCIArchiveStore(path string) (*ociArchiveStore, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open OCI archive: %w", err)
	}
	store := &ociArchiveStore{path: path, file: f, entries: map[string]archiveEntry{}}
	counter := &countingReader{r: f}
	tr := tar.NewReader(counter)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("read OCI archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		name, err := cleanOCIArchiveName(hdr.Name)
		if err != nil {
			f.Close()
			return nil, err
		}
		if _, exists := store.entries[name]; exists {
			f.Close()
			return nil, fmt.Errorf("OCI archive contains duplicate entry %s", name)
		}
		store.entries[name] = archiveEntry{offset: counter.n, size: hdr.Size}
	}
	return store, nil
}

func (s *ociArchiveStore) ReadFile(name string) ([]byte, string, error) {
	entry, ok := s.entries[name]
	if !ok {
		return nil, "", fmt.Errorf("archive does not contain %s", name)
	}
	if entry.size < 0 {
		return nil, "", fmt.Errorf("archive entry %s has negative size %d", name, entry.size)
	}
	data, err := io.ReadAll(io.NewSectionReader(s.file, entry.offset, entry.size))
	return data, name, err
}

func (s *ociArchiveStore) ReadDescriptor(desc ociDescriptor) ([]byte, string, error) {
	name, err := ociBlobName(desc.Digest)
	if err != nil {
		return nil, "", err
	}
	if desc.Size < 0 {
		return nil, "", fmt.Errorf("metadata blob has negative size %d", desc.Size)
	}
	data, location, err := s.ReadFile(name)
	if err != nil {
		return nil, "", err
	}
	if err := verifyDescriptorBytes(desc, data); err != nil {
		return nil, "", err
	}
	return data, location, nil
}

func (s *ociArchiveStore) VerifyDescriptor(desc ociDescriptor, label string) error {
	name, err := ociBlobName(desc.Digest)
	if err != nil {
		return err
	}
	entry, ok := s.entries[name]
	if !ok {
		return fmt.Errorf("archive does not contain %s", name)
	}
	return verifyDescriptorReader(desc, io.NewSectionReader(s.file, entry.offset, entry.size), label)
}

func verifyDescriptorBytes(desc ociDescriptor, data []byte) error {
	if desc.Size != int64(len(data)) {
		return fmt.Errorf("blob size mismatch: got=%d descriptor=%d", len(data), desc.Size)
	}
	got := sha256Digest(data)
	if got != desc.Digest {
		return fmt.Errorf("blob digest mismatch: got=%s descriptor=%s", got, desc.Digest)
	}
	return nil
}

func verifyDescriptorReader(desc ociDescriptor, r io.Reader, label string) error {
	if desc.Size < 0 {
		return fmt.Errorf("%s descriptor has negative size", label)
	}
	algorithm, _, err := splitDigest(desc.Digest)
	if err != nil {
		return err
	}
	if algorithm != "sha256" {
		return fmt.Errorf("unsupported %s digest algorithm %q", label, algorithm)
	}
	h := sha256.New()
	size, err := io.Copy(h, r)
	if err != nil {
		return fmt.Errorf("read %s blob: %w", label, err)
	}
	if size != desc.Size {
		return fmt.Errorf("%s blob size mismatch: got=%d descriptor=%d", label, size, desc.Size)
	}
	got := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if got != desc.Digest {
		return fmt.Errorf("%s blob digest mismatch: got=%s descriptor=%s", label, got, desc.Digest)
	}
	return nil
}

func ociBlobName(digest string) (string, error) {
	algorithm, value, err := splitDigest(digest)
	if err != nil {
		return "", err
	}
	if algorithm != "sha256" || len(value) != 64 {
		return "", fmt.Errorf("unsupported OCI digest %q", digest)
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", fmt.Errorf("invalid OCI digest %q: %w", digest, err)
	}
	return "blobs/" + algorithm + "/" + value, nil
}

func cleanOCIArchiveName(name string) (string, error) {
	cleaned := pathpkg.Clean(strings.TrimPrefix(name, "./"))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || pathpkg.IsAbs(cleaned) {
		return "", fmt.Errorf("invalid OCI archive entry name %q", name)
	}
	return cleaned, nil
}

func splitDigest(digest string) (string, string, error) {
	algorithm, value, ok := strings.Cut(strings.ToLower(strings.TrimSpace(digest)), ":")
	if !ok || algorithm == "" || value == "" {
		return "", "", fmt.Errorf("invalid digest %q", digest)
	}
	return algorithm, value, nil
}

func sha256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
