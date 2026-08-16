package vuln

import "testing"

func TestMatch_FindsVulnerable(t *testing.T) {
	// zlib1g 1.2.8 is below the fixed 1.2.12.
	vs := Match("zlib1g", "1.2.8+dfsg-5")
	if len(vs) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(vs))
	}
	if vs[0].CVE != "CVE-2018-25032" {
		t.Errorf("unexpected CVE: %q", vs[0].CVE)
	}
	if vs[0].Severity != High {
		t.Errorf("severity = %v, want High", vs[0].Severity)
	}
	if vs[0].FixedIn != "1.2.12" {
		t.Errorf("fixed-in = %q", vs[0].FixedIn)
	}
}

func TestMatch_NotVulnerableWhenFixed(t *testing.T) {
	// An already-fixed version must not be reported.
	if got := Match("zlib1g", "1.2.13"); len(got) != 0 {
		t.Errorf("expected no vulnerabilities for fixed version, got %d", len(got))
	}
}

func TestMatch_UnknownPackage(t *testing.T) {
	// A package absent from the DB yields no findings (nil, no panic).
	if got := Match("nonexistent-pkg", "1.0"); got != nil {
		t.Errorf("expected nil for unknown package, got %v", got)
	}
}

func TestMatch_ApkPackages(t *testing.T) {
	// musl 1.1.24 is below the fixed 1.2.2.
	vs := Match("musl", "1.1.24-r0")
	if len(vs) != 1 || vs[0].CVE != "CVE-2020-28928" {
		t.Errorf("unexpected musl match: %+v", vs)
	}
	// busybox 1.31.1 is below 1.34.0.
	vs = Match("busybox", "1.31.1-r9")
	if len(vs) != 1 || vs[0].Severity != Critical {
		t.Errorf("unexpected busybox match: %+v", vs)
	}
}

func TestCompareVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.8", "1.2.12", -1},
		{"1.2.13", "1.2.12", 1},
		{"1.2.12", "1.2.12", 0},
		{"1.2.8+dfsg-5", "1.2.12", -1}, // suffix stripped
		{"1.1.24-r0", "1.2.2", -1},
		{"2.31", "2.32", -1},
	}
	for _, c := range cases {
		got := compareVersion(c.a, c.b)
		if got != c.want {
			t.Errorf("compareVersion(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParseSeverity(t *testing.T) {
	if s, ok := ParseSeverity("critical"); !ok || s != Critical {
		t.Errorf("ParseSeverity(critical) = %v,%v", s, ok)
	}
	if _, ok := ParseSeverity("bogus"); ok {
		t.Errorf("ParseSeverity(bogus) should fail")
	}
}
