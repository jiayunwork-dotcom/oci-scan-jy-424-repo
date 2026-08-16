package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// makeImageTar builds a small but valid `docker save` style archive in memory.
// When withManifest is false it omits manifest.json to exercise the error path.
func makeImageTar(t *testing.T, withManifest bool) []byte {
	t.Helper()
	var layer bytes.Buffer
	lw := tar.NewWriter(&layer)
	writeFile := func(name string, mode int64, body string) {
		_ = lw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = lw.Write([]byte(body))
	}
	// dpkg status database (two vulnerable-ish packages)
	writeFile("var/lib/dpkg/status", 0644, dpkgStatus())
	// apk installed database
	writeFile("lib/apk/db/installed", 0644, apkInstalled())
	// a SUID binary
	writeFile("usr/bin/sudo", 04755, "#!/bin/sh\n")
	// language dependency manifests
	writeFile("app/requirements.txt", 0644, "flask==1.0\npyyaml==3.12\n")
	writeFile("go.mod", 0644, "module example\ngo 1.21\n")
	_ = lw.Close()

	var img bytes.Buffer
	iw := tar.NewWriter(&img)
	writeImgFile := func(name string, body []byte) {
		_ = iw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = iw.Write(body)
	}
	if withManifest {
		writeImgFile("manifest.json", []byte(`[{"Config":"config.json","Layers":["layer.tar"]}]`))
		writeImgFile("config.json", []byte(`{"config":{"User":"root"}}`))
	}
	writeImgFile("layer.tar", layer.Bytes())
	_ = iw.Close()
	return img.Bytes()
}

func dpkgStatus() string {
	return `Package: zlib1g
Version: 1.2.8+dfsg-5
Status: install ok installed

Package: openssl
Version: 1.0.2
Status: install ok installed

`
}

func apkInstalled() string {
	return `P:musl
V:1.1.24-r0
o:main

P:busybox
V:1.31.1-r9
o:main

`
}

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(p, data, 0644); err != nil {
		t.Fatalf("write temp: %v", err)
	}
	return p
}

func TestLoad_ExtractsFiles(t *testing.T) {
	p := writeTemp(t, makeImageTar(t, true))
	img, err := Load(p)
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if len(img.Files) == 0 {
		t.Fatal("expected files, got none")
	}
	want := map[string]bool{
		"var/lib/dpkg/status": false,
		"usr/bin/sudo":        false,
		"app/requirements.txt": false,
		"go.mod":              false,
	}
	for _, f := range img.Files {
		if _, ok := want[f.Path]; ok {
			want[f.Path] = true
		}
	}
	for path, found := range want {
		if !found {
			t.Errorf("expected file %q in image, not found", path)
		}
	}
}

func TestLoad_ParsesUser(t *testing.T) {
	p := writeTemp(t, makeImageTar(t, true))
	img, err := Load(p)
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if img.User != "root" {
		t.Errorf("User = %q, want root", img.User)
	}
}

func TestLoad_ExtractsPackageDBs(t *testing.T) {
	p := writeTemp(t, makeImageTar(t, true))
	img, err := Load(p)
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if len(img.PackageDBs) == 0 {
		t.Fatal("expected at least one package DB")
	}
	formats := map[string]bool{}
	for _, db := range img.PackageDBs {
		formats[db.Format] = true
		if db.Format == "dpkg" && !bytes.Contains(db.Raw, []byte("zlib1g")) {
			t.Errorf("dpkg db missing expected content")
		}
	}
	if !formats["dpkg"] || !formats["apk"] {
		t.Errorf("expected dpkg and apk databases, got %v", formats)
	}
}

func TestLoad_ExtractsDepFiles(t *testing.T) {
	p := writeTemp(t, makeImageTar(t, true))
	img, err := Load(p)
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	ecos := map[string]bool{}
	for _, d := range img.DepFiles {
		ecos[d.Ecosystem] = true
	}
	if !ecos["pypi"] || !ecos["gomod"] {
		t.Errorf("expected pypi and gomod dependency files, got %v", ecos)
	}
}

func TestLoad_MissingManifestErrors(t *testing.T) {
	// A valid tar but without manifest.json must surface a controlled error.
	p := writeTemp(t, makeImageTar(t, false))
	_, err := Load(p)
	if err == nil {
		t.Fatal("expected error for archive without manifest.json")
	}
}

func TestLoad_BadPathErrors(t *testing.T) {
	_, err := Load("/no/such/image.tar")
	if err == nil {
		t.Fatal("expected error for non-existent path")
	}
}

func TestLoad_GzipRoundTrip(t *testing.T) {
	// Build a gzipped image archive and confirm it still loads.
	raw := makeImageTar(t, true)
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if _, err := gw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	gw.Close()
	p := writeTemp(t, gz.Bytes())
	img, err := Load(p)
	if err != nil {
		t.Fatalf("Load gzip error: %v", err)
	}
	if len(img.Files) == 0 {
		t.Fatal("expected files after gzip round-trip")
	}
}
