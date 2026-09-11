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

type ociIndex struct {
	Manifests []ociDescriptor `json:"manifests"`
}

type ociDescriptor struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

type ociManifest struct {
	Config ociDescriptor   `json:"config"`
	Layers []ociDescriptor `json:"layers"`
}

type ociReferenceVerification struct {
	ConfigDigest string
	LayerCount   int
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
		return verifyOCIImageManifestDigestFromLayout(path, expected)
	}
	return verifyOCIImageManifestDigestFromArchive(path, expected)
}

func verifyOCIImageManifestDigestFromLayout(path string, expected string) (artifactVerification, error) {
	indexBytes, err := os.ReadFile(filepath.Join(path, "index.json"))
	if err != nil {
		return artifactVerification{}, fmt.Errorf("read OCI index.json: %w", err)
	}
	desc, err := singleOCIManifestDescriptor(indexBytes)
	if err != nil {
		return artifactVerification{}, err
	}
	algorithm, hexValue, err := splitDigest(desc.Digest)
	if err != nil {
		return artifactVerification{}, err
	}
	if algorithm != "sha256" {
		return artifactVerification{}, fmt.Errorf("unsupported OCI manifest digest algorithm %q", algorithm)
	}
	blobPath := filepath.Join(path, "blobs", algorithm, hexValue)
	blob, err := os.ReadFile(blobPath)
	if err != nil {
		return artifactVerification{}, fmt.Errorf("read OCI manifest blob: %w", err)
	}
	return verifyOCIManifestBlobDigest("oci-layout", path, desc.Digest, blobPath, blob, expected, func(digest string) ([]byte, string, error) {
		return readOCIImageBlobFromLayout(path, digest)
	})
}

func verifyOCIImageManifestDigestFromArchive(path string, expected string) (artifactVerification, error) {
	indexBytes, err := readOCIArchiveFile(path, "index.json")
	if err != nil {
		return artifactVerification{}, fmt.Errorf("read OCI index.json from archive: %w", err)
	}
	desc, err := singleOCIManifestDescriptor(indexBytes)
	if err != nil {
		return artifactVerification{}, err
	}
	algorithm, hexValue, err := splitDigest(desc.Digest)
	if err != nil {
		return artifactVerification{}, err
	}
	if algorithm != "sha256" {
		return artifactVerification{}, fmt.Errorf("unsupported OCI manifest digest algorithm %q", algorithm)
	}
	blobName := "blobs/" + algorithm + "/" + hexValue
	blob, err := readOCIArchiveFile(path, blobName)
	if err != nil {
		return artifactVerification{}, fmt.Errorf("read OCI manifest blob from archive: %w", err)
	}
	return verifyOCIManifestBlobDigest("oci-archive", path, desc.Digest, blobName, blob, expected, func(digest string) ([]byte, string, error) {
		return readOCIImageBlobFromArchive(path, digest)
	})
}

func verifyOCIManifestBlobDigest(format string, path string, descriptorDigest string, blobPath string, blob []byte, expected string, readBlob func(string) ([]byte, string, error)) (artifactVerification, error) {
	got := sha256Digest(blob)
	if got != descriptorDigest {
		return artifactVerification{}, fmt.Errorf("OCI manifest blob digest mismatch: got=%s descriptor=%s", got, descriptorDigest)
	}
	if !strings.EqualFold(got, expected) {
		return artifactVerification{}, fmt.Errorf("digest mismatch: got=%s expected=%s", got, expected)
	}
	refs, err := verifyOCIManifestReferences(blob, readBlob)
	if err != nil {
		return artifactVerification{}, err
	}
	return artifactVerification{
		Path:     path,
		Verifier: "oci_image_archive_integrity",
		Details: []verificationDetail{
			{Label: "format", Value: format},
			{Label: "image manifest digest check", Value: "release manifest == OCI index descriptor == computed manifest blob digest"},
			{Label: "release manifest digest", Value: expected},
			{Label: "OCI index descriptor digest", Value: descriptorDigest},
			{Label: "OCI manifest blob", Value: blobPath},
			{Label: "computed image manifest digest", Value: got},
			{Label: "OCI config blob check", Value: fmt.Sprintf("size and sha256 match descriptor (%s)", refs.ConfigDigest)},
			{Label: "OCI layer blob check", Value: fmt.Sprintf("%d blobs; size and sha256 match descriptors", refs.LayerCount)},
		},
	}, nil
}

func verifyOCIManifestReferences(manifestBlob []byte, readBlob func(string) ([]byte, string, error)) (ociReferenceVerification, error) {
	var manifest ociManifest
	if err := json.Unmarshal(manifestBlob, &manifest); err != nil {
		return ociReferenceVerification{}, fmt.Errorf("parse OCI image manifest: %w", err)
	}

	if err := verifyOCIReferencedBlob("OCI config", manifest.Config, readBlob); err != nil {
		return ociReferenceVerification{}, err
	}
	for i, layer := range manifest.Layers {
		if err := verifyOCIReferencedBlob(fmt.Sprintf("OCI layer %d", i), layer, readBlob); err != nil {
			return ociReferenceVerification{}, err
		}
	}
	return ociReferenceVerification{
		ConfigDigest: manifest.Config.Digest,
		LayerCount:   len(manifest.Layers),
	}, nil
}

func verifyOCIReferencedBlob(label string, desc ociDescriptor, readBlob func(string) ([]byte, string, error)) error {
	if desc.Digest == "" {
		return fmt.Errorf("%s descriptor has empty digest", label)
	}
	algorithm, _, err := splitDigest(desc.Digest)
	if err != nil {
		return err
	}
	if algorithm != "sha256" {
		return fmt.Errorf("unsupported %s digest algorithm %q", label, algorithm)
	}
	blob, _, err := readBlob(desc.Digest)
	if err != nil {
		return fmt.Errorf("read %s blob: %w", label, err)
	}
	if desc.Size != int64(len(blob)) {
		return fmt.Errorf("%s blob size mismatch: got=%d descriptor=%d", label, len(blob), desc.Size)
	}
	got := sha256Digest(blob)
	if got != desc.Digest {
		return fmt.Errorf("%s blob digest mismatch: got=%s descriptor=%s", label, got, desc.Digest)
	}
	return nil
}

func readOCIImageBlobFromLayout(path string, digest string) ([]byte, string, error) {
	algorithm, hexValue, err := splitDigest(digest)
	if err != nil {
		return nil, "", err
	}
	blobPath := filepath.Join(path, "blobs", algorithm, hexValue)
	blob, err := os.ReadFile(blobPath)
	if err != nil {
		return nil, "", err
	}
	return blob, blobPath, nil
}

func readOCIImageBlobFromArchive(path string, digest string) ([]byte, string, error) {
	algorithm, hexValue, err := splitDigest(digest)
	if err != nil {
		return nil, "", err
	}
	blobName := "blobs/" + algorithm + "/" + hexValue
	blob, err := readOCIArchiveFile(path, blobName)
	if err != nil {
		return nil, "", err
	}
	return blob, blobName, nil
}

func readOCIArchiveFile(path string, target string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open OCI archive: %w", err)
	}
	defer f.Close()

	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("archive does not contain %s", target)
		}
		if err != nil {
			return nil, fmt.Errorf("read OCI archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		// Entry names in tar files always use "/" separators;
		// use the path package to ensure Windows compatibility.
		name := strings.TrimPrefix(pathpkg.Clean(hdr.Name), "/")
		if name != target {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", target, err)
		}
		return data, nil
	}
}

func singleOCIManifestDescriptor(indexBytes []byte) (ociDescriptor, error) {
	var index ociIndex
	if err := json.Unmarshal(indexBytes, &index); err != nil {
		return ociDescriptor{}, fmt.Errorf("parse OCI index.json: %w", err)
	}
	if len(index.Manifests) == 0 {
		return ociDescriptor{}, fmt.Errorf("OCI index.json contains no image manifests")
	}
	if len(index.Manifests) > 1 {
		return ociDescriptor{}, fmt.Errorf("OCI index.json contains multiple image manifests; provide a single-image OCI layout or archive")
	}
	if index.Manifests[0].Digest == "" {
		return ociDescriptor{}, fmt.Errorf("OCI image manifest descriptor has empty digest")
	}
	return index.Manifests[0], nil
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
