// Package report renders scan findings into human-readable and machine-readable
// formats: plain text, JSON, and SARIF (for GitHub code scanning).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Finding is the unified representation produced by the scanner.
type Finding struct {
	Rule     string
	Severity string // Critical|High|Medium|Low|Info
	Target   string // package name, file path, or "Dockerfile"
	Message  string
}

var rank = map[string]int{
	"Critical": 4,
	"High":     3,
	"Medium":   2,
	"Low":      1,
	"Info":     0,
}

// MinSeverityRank maps a severity name to its rank; unknown names map to 0.
func MinSeverityRank(name string) int {
	if r, ok := rank[name]; ok {
		return r
	}
	return 0
}

// FilterByMinSeverity keeps findings at or above the given severity rank and
// returns them sorted by descending severity.
func FilterByMinSeverity(fs []Finding, minRank int) []Finding {
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		if rank[f.Severity] > minRank {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Severity] != rank[out[j].Severity] {
			return rank[out[i].Severity] > rank[out[j].Severity]
		}
		return out[i].Rule < out[j].Rule
	})
	return out
}

// RenderText produces a grouped plain-text report.
func RenderText(fs []Finding) string {
	if len(fs) == 0 {
		return "No issues found.\n"
	}
	order := []string{"Critical", "High", "Medium", "Low", "Info"}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("Found %d issue(s):\n\n", len(fs)))
	for _, sev := range order {
		group := filterBySev(fs, sev)
		if len(group) == 0 {
			continue
		}
		b.WriteString(fmt.Sprintf("[%s] %d\n", sev, len(group)))
		for _, f := range group {
			b.WriteString(fmt.Sprintf("  - %-22s %s (%s)\n", f.Rule, f.Message, f.Target))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// RenderJSON marshals findings as indented JSON.
func RenderJSON(fs []Finding) ([]byte, error) {
	type jf struct {
		Rule     string `json:"rule"`
		Severity string `json:"severity"`
		Target   string `json:"target"`
		Message  string `json:"message"`
	}
	out := make([]jf, 0, len(fs))
	for _, f := range fs {
		out = append(out, jf{Rule: f.Rule, Severity: f.Severity, Target: f.Target, Message: f.Message})
	}
	return json.MarshalIndent(out, "", "  ")
}

// RenderSARIF emits a minimal SARIF 2.1.0 document for GitHub code scanning.
func RenderSARIF(fs []Finding) ([]byte, error) {
	type art struct {
		URI string `json:"uri"`
	}
	type phys struct {
		ArtifactLocation art `json:"artifactLocation"`
	}
	type locObj struct {
		PhysicalLocation phys `json:"physicalLocation"`
	}
	type loc struct {
		Message string `json:"message"`
		RuleID  string `json:"id"`
	}
	type result struct {
		RuleID    string   `json:"ruleId"`
		Level     string   `json:"level"`
		Message   loc      `json:"message"`
		Locations []locObj `json:"locations"`
	}

	results := make([]result, 0, len(fs))
	for _, f := range fs {
		level := "warning"
		if f.Severity == "Critical" || f.Severity == "High" {
			level = "error"
		} else if f.Severity == "Info" {
			level = "note"
		}
		results = append(results, result{
			RuleID:  f.Rule,
			Level:   level,
			Message: loc{Message: f.Message, RuleID: f.Rule},
			Locations: []locObj{{
				PhysicalLocation: phys{ArtifactLocation: art{URI: f.Target}},
			}},
		})
	}

	doc := map[string]interface{}{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]interface{}{
			{
				"tool": map[string]interface{}{
					"driver": map[string]interface{}{
						"name":    "oci-scan",
						"version": "1.0.0",
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func filterBySev(fs []Finding, sev string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Severity == sev {
			out = append(out, f)
		}
	}
	return out
}
