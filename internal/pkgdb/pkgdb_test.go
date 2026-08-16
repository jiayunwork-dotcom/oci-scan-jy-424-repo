package pkgdb

import (
	"strings"
	"testing"
)

func TestParseDpkg(t *testing.T) {
	status := `Package: zlib1g
Version: 1.2.8+dfsg-5
Status: install ok installed

Package: openssl
Version: 1.0.2
Status: install ok installed

`
	pkgs := ParseDpkg([]byte(status))
	if len(pkgs) != 2 {
		t.Fatalf("expected 2 packages, got %d", len(pkgs))
	}
	if pkgs[0].Name != "zlib1g" || pkgs[0].Version != "1.2.8+dfsg-5" {
		t.Errorf("first package = %+v", pkgs[0])
	}
	if pkgs[1].Name != "openssl" || pkgs[1].Version != "1.0.2" {
		t.Errorf("second package = %+v", pkgs[1])
	}
}

func TestParseDpkg_Empty(t *testing.T) {
	// Empty input must yield a nil/empty slice, never panic.
	pkgs := ParseDpkg([]byte(""))
	if len(pkgs) != 0 {
		t.Errorf("expected no packages for empty input, got %d", len(pkgs))
	}
}

func TestParseApk(t *testing.T) {
	installed := `P:musl
V:1.1.24-r0
o:main

P:busybox
V:1.31.1-r9
o:main

`
	pkgs := ParseApk([]byte(installed))
	if len(pkgs) != 2 {
		t.Fatalf("expected 2 packages, got %d", len(pkgs))
	}
	if pkgs[0].Name != "musl" || pkgs[0].Version != "1.1.24-r0" {
		t.Errorf("first apk package = %+v", pkgs[0])
	}
	if pkgs[1].Name != "busybox" || pkgs[1].Version != "1.31.1-r9" {
		t.Errorf("second apk package = %+v", pkgs[1])
	}
}

func TestParseApk_StripSuffix(t *testing.T) {
	// The apk version carries a -rN build suffix; callers compare only the
	// upstream portion, so we surface it verbatim and let the matcher strip it.
	pkgs := ParseApk([]byte("P:foo\nV:2.0-r3\n\n"))
	if len(pkgs) != 1 || pkgs[0].Version != "2.0-r3" {
		t.Errorf("expected verbatim 2.0-r3, got %+v", pkgs)
	}
	if strings.Contains(pkgs[0].Version, "r3") == false {
		t.Errorf("version should retain suffix for downstream stripping")
	}
}
