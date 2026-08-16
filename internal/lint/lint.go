// Package lint implements compliance checks (CIS-benchmark style) and Dockerfile
// best-practice checks. It operates on the parsed Image model and on raw
// Dockerfile text.
package lint

import (
	"os"
	"strings"

	"oci-scan/internal/image"
)

// Severity ranks a compliance finding.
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

// Finding is a single compliance/best-practice finding.
type Finding struct {
	Rule     string
	Severity Severity
	Path     string // file path or "Dockerfile"
	Message  string
}

// CheckCompliance inspects the runtime user and file modes of an image.
func CheckCompliance(img *image.Image) []Finding {
	var out []Finding
	switch img.User {
	case "", "root", "0":
		out = append(out, Finding{
			Rule:     "running-as-root",
			Severity: High,
			Path:     "config.User",
			Message:  "Container is configured to run as root (CIS 4.1)",
		})
	}
	for _, f := range img.Files {
		if f.IsDir {
			continue
		}
		if f.Mode&04000 != 0 { // setuid
			out = append(out, Finding{
				Rule:     "suid-binary",
				Severity: Medium,
				Path:     f.Path,
				Message:  "SUID bit set on " + f.Path,
			})
		}
		if f.Mode&0002 != 0 { // world-writable
			out = append(out, Finding{
				Rule:     "world-writable",
				Severity: Low,
				Path:     f.Path,
				Message:  "World-writable file " + f.Path,
			})
		}
	}
	return out
}

// CheckDockerfile inspects a Dockerfile for best-practice violations.
func CheckDockerfile(path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Finding
	fromCount := 0
	hasUser := false
	lines := strings.Split(string(data), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "FROM "):
			fromCount++
			img := imageRef(line)
			tag := baseTag(img)
			if tag == "" || tag == "latest" {
				out = append(out, Finding{
					Rule:     "unpinned-base-image",
					Severity: Medium,
					Path:     path,
					Message:  "Base image " + img + " is not pinned to a specific version",
				})
			}
		case strings.HasPrefix(upper, "USER "):
			hasUser = true
		case strings.Contains(line, "sudo") || strings.Contains(line, "su "):
			out = append(out, Finding{
				Rule:     "use-of-sudo",
				Severity: Low,
				Path:     path,
				Message:  "Avoid sudo/su in containers; grant capabilities instead",
			})
		}
	}
	if !hasUser && fromCount > 0 {
		out = append(out, Finding{
			Rule:     "no-user-directive",
			Severity: Info,
			Path:     path,
			Message:  "No USER directive; container defaults to root",
		})
	}
	if fromCount > 1 {
		out = append(out, Finding{
			Rule:     "multi-stage",
			Severity: Info,
			Path:     path,
			Message:  "Multi-stage build detected (good practice)",
		})
	}
	return out, nil
}

// imageRef returns the image portion of a FROM line, e.g. "alpine:3.18 AS build".
func imageRef(line string) string {
	rest := strings.TrimSpace(line[len("FROM "):])
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// baseTag extracts the tag (after the last ':') of an image reference, or "".
func baseTag(ref string) string {
	idx := strings.LastIndex(ref, ":")
	if idx < 0 {
		return ""
	}
	return ref[idx+1:]
}
