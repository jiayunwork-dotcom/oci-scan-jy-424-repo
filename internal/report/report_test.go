package report

import (
	"encoding/json"
	"strings"
	"testing"
)

func sample() []Finding {
	return []Finding{
		{Rule: "running-as-root", Severity: "High", Target: "config.User", Message: "runs as root"},
		{Rule: "CVE-2018-25032", Severity: "High", Target: "zlib1g", Message: "zlib memory corruption"},
		{Rule: "unpinned-base-image", Severity: "Medium", Target: "Dockerfile", Message: "alpine not pinned"},
		{Rule: "suid-binary", Severity: "Medium", Target: "usr/bin/sudo", Message: "SUID bit set"},
		{Rule: "multi-stage", Severity: "Info", Target: "Dockerfile", Message: "multi-stage build"},
	}
}

func TestRenderText_GroupsBySeverity(t *testing.T) {
	out := RenderText(sample())
	if !strings.Contains(out, "Found 5 issue(s)") {
		t.Errorf("missing summary: %q", out)
	}
	hi := strings.Index(out, "[High]")
	md := strings.Index(out, "[Medium]")
	in := strings.Index(out, "[Info]")
	if hi == -1 || md == -1 || in == -1 {
		t.Fatalf("missing severity groups: %q", out)
	}
	if !(hi < md && md < in) {
		t.Errorf("groups out of order: hi=%d md=%d in=%d", hi, md, in)
	}
}

func TestRenderText_Empty(t *testing.T) {
	if !strings.Contains(RenderText(nil), "No issues found") {
		t.Errorf("empty report wrong")
	}
}

func TestRenderJSON(t *testing.T) {
	data, err := RenderJSON(sample())
	if err != nil {
		t.Fatalf("RenderJSON error: %v", err)
	}
	var decoded []map[string]interface{}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(decoded) != 5 {
		t.Fatalf("expected 5 findings, got %d", len(decoded))
	}
	if decoded[0]["severity"] != "High" {
		t.Errorf("first severity = %v, want High", decoded[0]["severity"])
	}
}

func TestRenderSARIF(t *testing.T) {
	data, err := RenderSARIF(sample())
	if err != nil {
		t.Fatalf("RenderSARIF error: %v", err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Errorf("SARIF version = %v, want 2.1.0", doc["version"])
	}
	runs, ok := doc["runs"].([]interface{})
	if !ok || len(runs) != 1 {
		t.Fatalf("expected 1 run, got %v", doc["runs"])
	}
	run := runs[0].(map[string]interface{})
	results := run["results"].([]interface{})
	if len(results) != 5 {
		t.Errorf("expected 5 SARIF results, got %d", len(results))
	}
	// High severity should map to level "error".
	first := results[0].(map[string]interface{})
	if first["level"] != "error" {
		t.Errorf("High finding level = %v, want error", first["level"])
	}
}

func TestMinSeverityFilter(t *testing.T) {
	kept := FilterByMinSeverity(sample(), MinSeverityRank("Medium"))
	if len(kept) != 4 {
		t.Fatalf("expected 4 findings at/above Medium, got %d", len(kept))
	}
	for _, f := range kept {
		if f.Severity == "Info" {
			t.Errorf("Info leaked through Medium threshold: %v", f)
		}
	}
}
