package lint

import (
	"os"
	"path/filepath"
	"testing"

	"oci-scan/internal/image"
)

func TestCheckCompliance_RootUser(t *testing.T) {
	img := &image.Image{User: "root"}
	fs := CheckCompliance(img)
	if !hasRule(fs, "running-as-root") {
		t.Errorf("expected running-as-root finding, got %v", fs)
	}
	if sevOf(fs, "running-as-root") != High {
		t.Errorf("running-as-root should be High")
	}
}

func TestCheckCompliance_NonRootOK(t *testing.T) {
	img := &image.Image{User: "1000"}
	if hasRule(CheckCompliance(img), "running-as-root") {
		t.Errorf("non-root user should not trigger running-as-root")
	}
}

func TestCheckCompliance_SuidAndWorldWritable(t *testing.T) {
	img := &image.Image{
		User: "nobody",
		Files: []image.File{
			{Path: "usr/bin/sudo", Mode: 04755, IsDir: false},
			{Path: "tmp/scratch", Mode: 01002, IsDir: false}, // world-writable
		},
	}
	fs := CheckCompliance(img)
	if !hasRule(fs, "suid-binary") {
		t.Errorf("expected suid-binary finding")
	}
	if !hasRule(fs, "world-writable") {
		t.Errorf("expected world-writable finding")
	}
	if sevOf(fs, "suid-binary") != Medium {
		t.Errorf("suid-binary should be Medium")
	}
}

func TestCheckDockerfile_Unpinned(t *testing.T) {
	df := `FROM alpine
RUN apk add curl
`
	p := writeDF(t, df)
	fs, err := CheckDockerfile(p)
	if err != nil {
		t.Fatalf("CheckDockerfile error: %v", err)
	}
	if !hasRule(fs, "unpinned-base-image") {
		t.Errorf("expected unpinned-base-image, got %v", fs)
	}
	if !hasRule(fs, "no-user-directive") {
		t.Errorf("expected no-user-directive, got %v", fs)
	}
}

func TestCheckDockerfile_PinnedAndUser(t *testing.T) {
	df := `FROM golang:1.21-alpine AS build
FROM alpine:3.18
USER app
`
	p := writeDF(t, df)
	fs, err := CheckDockerfile(p)
	if err != nil {
		t.Fatalf("CheckDockerfile error: %v", err)
	}
	// Pinned + USER present => no unpinned / no no-user findings.
	if hasRule(fs, "unpinned-base-image") {
		t.Errorf("pinned images should not trigger unpinned-base-image")
	}
	if hasRule(fs, "no-user-directive") {
		t.Errorf("USER directive present should not trigger no-user-directive")
	}
	// Multi-stage build is reported as informational (good).
	if !hasRule(fs, "multi-stage") {
		t.Errorf("expected multi-stage finding")
	}
}

func TestCheckDockerfile_BadPath(t *testing.T) {
	_, err := CheckDockerfile("/no/such/Dockerfile")
	if err == nil {
		t.Fatal("expected error for missing Dockerfile")
	}
}

func writeDF(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "Dockerfile")
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatalf("write Dockerfile: %v", err)
	}
	return p
}

func hasRule(fs []Finding, rule string) bool {
	for _, f := range fs {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func sevOf(fs []Finding, rule string) Severity {
	for _, f := range fs {
		if f.Rule == rule {
			return f.Severity
		}
	}
	return -1
}
