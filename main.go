// Command oci-scan scans a saved container image archive for known OS-package
// vulnerabilities and configuration/compliance issues. It is offline: the
// vulnerability database is bundled. Designed for CI, it exits non-zero when
// issues are found.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"oci-scan/internal/image"
	"oci-scan/internal/lint"
	"oci-scan/internal/pkgdb"
	"oci-scan/internal/report"
	"oci-scan/internal/vuln"
)

func main() {
	var (
		imagePath = flag.String("image", "", "path to a saved image archive (docker save tar, optional .gz)")
		dockerfile = flag.String("dockerfile", "", "optional Dockerfile to lint")
		format     = flag.String("format", "text", "report format: text | json | sarif")
		minSev     = flag.String("min", "Low", "minimum severity to report: Critical|High|Medium|Low|Info")
		ignoreF    = flag.String("ignore", "", "optional .trivyignore-style file of finding IDs/rule names to skip")
	)
	flag.Parse()

	if *imagePath == "" {
		fmt.Fprintln(os.Stderr, "usage: oci-scan -image <archive.tar> [-dockerfile Dockerfile] [-format text|json|sarif] [-min Severity] [-ignore file]")
		os.Exit(2)
	}

	ignore, err := loadIgnore(*ignoreF)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	img, err := image.Load(*imagePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	var all []report.Finding

	// OS package vulnerabilities.
	for _, db := range img.PackageDBs {
		var pkgs []pkgdb.Package
		switch db.Format {
		case "dpkg":
			pkgs = pkgdb.ParseDpkg(db.Raw)
		case "apk":
			pkgs = pkgdb.ParseApk(db.Raw)
		default:
			continue
		}
		for _, p := range pkgs {
			for _, v := range vuln.Match(p.Name, p.Version) {
				all = append(all, report.Finding{
					Rule:     v.CVE,
					Severity: v.Severity.String(),
					Target:   v.Package,
					Message:  v.Message,
				})
			}
		}
	}

	// Language dependency manifests: report detection as informational.
	for _, d := range img.DepFiles {
		all = append(all, report.Finding{
			Rule:     "dependency-manifest",
			Severity: "Info",
			Target:   d.Path,
			Message:  fmt.Sprintf("Detected %s dependency manifest", d.Ecosystem),
		})
	}

	// Compliance checks.
	for _, f := range lint.CheckCompliance(img) {
		all = append(all, report.Finding{
			Rule:     f.Rule,
			Severity: f.Severity.String(),
			Target:   f.Path,
			Message:  f.Message,
		})
	}

	// Dockerfile best-practice checks.
	if *dockerfile != "" {
		dfFindings, err := lint.CheckDockerfile(*dockerfile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
		for _, f := range dfFindings {
			all = append(all, report.Finding{
				Rule:     f.Rule,
				Severity: f.Severity.String(),
				Target:   f.Path,
				Message:  f.Message,
			})
		}
	}

	// Apply ignore list, then minimum severity threshold.
	all = applyIgnore(all, ignore)
	all = report.FilterByMinSeverity(all, report.MinSeverityRank(*minSev))

	switch strings.ToLower(*format) {
	case "json":
		data, err := report.RenderJSON(all)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
		fmt.Println(string(data))
	case "sarif":
		data, err := report.RenderSARIF(all)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
		fmt.Println(string(data))
	default:
		fmt.Print(report.RenderText(all))
	}

	if len(all) > 0 {
		os.Exit(1)
	}
}

// loadIgnore reads an ignore file (one finding ID/rule name per line). A blank
// path yields an empty set. A provided but unreadable path is an error.
func loadIgnore(path string) (map[string]bool, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read ignore file: %w", err)
	}
	ign := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ign[line] = true
	}
	return ign, nil
}

func applyIgnore(fs []report.Finding, ign map[string]bool) []report.Finding {
	if ign == nil {
		return fs
	}
	out := make([]report.Finding, 0, len(fs))
	for _, f := range fs {
		if ign[f.Rule] {
			continue
		}
		out = append(out, f)
	}
	return out
}
