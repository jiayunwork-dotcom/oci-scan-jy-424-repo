// Package pkgdb parses OS package databases extracted from container image layers
// into a uniform list of installed packages with their names and versions. Only
// the dpkg (Debian/Ubuntu) and apk (Alpine) text formats are supported; rpm
// stores its database in a binary format that is out of scope for this gold
// implementation.
package pkgdb

import "strings"

// Package is an installed OS package.
type Package struct {
	Name    string
	Version string
}

// ParseDpkg parses the contents of a Debian/Ubuntu `dpkg/status` file. Blocks
// are separated by blank lines; each block is a set of `Key: value` stanzas.
func ParseDpkg(status []byte) []Package {
	var out []Package
	for _, block := range strings.Split(string(status), "\n\n") {
		pkg := parseStanza(block)
		if pkg.Name != "" {
			out = append(out, pkg)
		}
	}
	return out
}

// ParseApk parses an Alpine `apk/db/installed` file. Each package is a block of
// single-letter keys: `P:<name>`, `V:<version>`, etc.
func ParseApk(installed []byte) []Package {
	var out []Package
	for _, block := range strings.Split(string(installed), "\n\n") {
		var name, version string
		for _, line := range strings.Split(block, "\n") {
			if len(line) < 2 || line[1] != ':' {
				continue
			}
			key := line[0]
			val := strings.TrimSpace(line[2:])
			switch key {
			case 'P':
				name = val
			case 'V':
				version = val
			}
		}
		if name != "" {
			out = append(out, Package{Name: name, Version: version})
		}
	}
	return out
}

func parseStanza(block string) Package {
	var p Package
	for _, line := range strings.Split(block, "\n") {
		if line == "" {
			continue
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		switch key {
		case "Package":
			p.Name = val
		case "Version":
			p.Version = val
		}
	}
	return p
}
