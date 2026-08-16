// Package vuln matches installed OS packages against a bundled vulnerability
// database. The database is intentionally small and offline (embedded JSON) so the
// scanner needs no network access; in a real deployment it would be synced from
// OSV/NVD.
package vuln

import (
	_ "embed"
	"encoding/json"
	"strconv"
	"strings"
)

//go:embed db.json
var dbJSON []byte

// Severity ranks a vulnerability's impact.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Critical:
		return "Critical"
	case High:
		return "High"
	case Medium:
		return "Medium"
	case Low:
		return "Low"
	default:
		return "Info"
	}
}

// ParseSeverity maps a textual severity to a Severity.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(s) {
	case "critical":
		return Critical, true
	case "high":
		return High, true
	case "medium":
		return Medium, true
	case "low":
		return Low, true
	case "info":
		return Info, true
	}
	return Info, false
}

// Vulnerability is a single matched CVE for an installed package.
type Vulnerability struct {
	CVE       string
	Severity  Severity
	Package   string
	Installed string
	FixedIn   string
	Message   string
}

type dbEntry struct {
	Package string `json:"package"`
	Fixed   string `json:"fixed"`
	Severity string `json:"severity"`
	CVE     string `json:"cve"`
	Title   string `json:"title"`
}

var database []dbEntry

func init() {
	if err := json.Unmarshal(dbJSON, &database); err != nil {
		// A corrupt embedded DB is a programming error; panic is acceptable at
		// init time so it surfaces immediately during development.
		panic("vuln: invalid embedded db.json: " + err.Error())
	}
}

// Match returns all known vulnerabilities affecting the given installed package,
// i.e. entries whose package name matches and whose installed version is below
// the fixed-in version.
func Match(name, version string) []Vulnerability {
	var out []Vulnerability
	for _, e := range database {
		if e.Package != name {
			continue
		}
		if compareVersion(version, e.Fixed) >= 0 {
			continue // installed >= fixed, not vulnerable
		}
		sev, _ := ParseSeverity(e.Severity)
		out = append(out, Vulnerability{
			CVE:       e.CVE,
			Severity:  sev,
			Package:   name,
			Installed: version,
			FixedIn:   e.Fixed,
			Message:   e.Title,
		})
	}
	return out
}

// compareVersion compares two dotted-numeric version strings after stripping any
// Debian-style suffix (everything from the first of +, ~, -). It returns -1, 0 or
// 1.
func compareVersion(a, b string) int {
	ap := versionParts(a)
	bp := versionParts(b)
	for i := 0; i < len(ap) || i < len(bp); i++ {
		var x, y int
		if i < len(ap) {
			x = ap[i]
		}
		if i < len(bp) {
			y = bp[i]
		}
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}

func versionParts(v string) []int {
	// Keep only the upstream portion before any +, ~ or - decoration.
	for i := 0; i < len(v); i++ {
		if v[i] == '+' || v[i] == '~' || v[i] == '-' {
			v = v[:i]
			break
		}
	}
	fields := strings.Split(v, ".")
	out := make([]int, 0, len(fields))
	for _, f := range fields {
		n, _ := strconv.Atoi(f)
		out = append(out, n)
	}
	return out
}
