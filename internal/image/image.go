// Package image parses a saved container image archive (the tar produced by
// `docker save`) into a flat view of its files. It supports the Docker image
// layout: a manifest.json listing the config file and ordered layers, where each
// layer is itself a tar. Overlay semantics are approximated by keeping the last
// write to a given path. OS package databases and language dependency manifests
// are extracted for downstream scanners.
package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// File is a single file entry observed in the image layers.
type File struct {
	Path  string
	Mode  int64 // full tar mode (permission + setuid/setgid/sticky bits)
	Size  int64
	IsDir bool
}

// PackageDB is a raw extracted OS package database file.
type PackageDB struct {
	Format string // "dpkg" | "apk" | "rpm"
	Path   string
	Raw    []byte
}

// DepFile is a raw extracted language dependency manifest.
type DepFile struct {
	Ecosystem string // "pypi" | "npm" | "gomod" | "maven"
	Path      string
	Raw       []byte
}

// Image is the parsed view of a container image archive.
type Image struct {
	User      string
	Files     []File
	PackageDBs []PackageDB
	DepFiles  []DepFile
}

type manifest struct {
	Config string   `json:"Config"`
	Layers []string `json:"Layers"`
}

// Load reads an image archive from path. The archive may be a plain tar or a
// gzip-compressed tar (as produced by `docker save`). A malformed archive
// returns a descriptive error rather than panicking.
func Load(path string) (*Image, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	reader := io.Reader(f)
	if isGzip(path, f) {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, fmt.Errorf("open gzip: %w", err)
		}
		defer gz.Close()
		reader = gz
	}

	entries, err := readAllEntries(reader)
	if err != nil {
		return nil, err
	}

	man, err := findManifest(entries)
	if err != nil {
		return nil, err
	}

	img := &Image{}
	if man.Config != "" {
		if cfg, ok := entries[man.Config]; ok {
			img.User = userFromConfig(cfg)
		}
	}

	// Apply layers in order; later layers override earlier ones (overlay).
	seen := map[string]int{}
	for _, layerName := range man.Layers {
		raw, ok := entries[layerName]
		if !ok {
			continue
		}
		layerFiles, dbs, deps := scanLayer(raw)
		for _, lf := range layerFiles {
			if idx, ok := seen[lf.Path]; ok {
				img.Files[idx] = lf // override
			} else {
				seen[lf.Path] = len(img.Files)
				img.Files = append(img.Files, lf)
			}
		}
		img.PackageDBs = append(img.PackageDBs, dbs...)
		img.DepFiles = append(img.DepFiles, deps...)
	}

	return img, nil
}

func readAllEntries(r io.Reader) (map[string][]byte, error) {
	tr := tar.NewReader(r)
	out := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		// Normalize leading "./" so path matching is stable.
		name := strings.TrimPrefix(hdr.Name, "./")
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("read entry %q: %w", hdr.Name, err)
		}
		out[name] = data
	}
	return out, nil
}

func findManifest(entries map[string][]byte) (*manifest, error) {
	raw, ok := entries["manifest.json"]
	if !ok {
		return nil, fmt.Errorf("manifest.json not found in archive")
	}
	var mans []manifest
	if err := json.Unmarshal(raw, &mans); err != nil {
		return nil, fmt.Errorf("parse manifest.json: %w", err)
	}
	if len(mans) == 0 {
		return nil, fmt.Errorf("manifest.json contains no image descriptors")
	}
	return &mans[0], nil
}

func userFromConfig(cfg []byte) string {
	var c struct {
		Config struct {
			User string `json:"User"`
		} `json:"config"`
	}
	if err := json.Unmarshal(cfg, &c); err != nil {
		return ""
	}
	return c.Config.User
}

// scanLayer enumerates the files in a single layer tar and extracts any package
// databases or dependency manifests it contains.
func scanLayer(raw []byte) (files []File, dbs []PackageDB, deps []DepFile) {
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, dbs, deps
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		f := File{
			Path:  name,
			Mode:  hdr.Mode,
			Size:  hdr.Size,
			IsDir: hdr.Typeflag == tar.TypeDir,
		}
		files = append(files, f)

		if dbFmt := dbFormatFor(name); dbFmt != "" {
			data, _ := io.ReadAll(tr)
			dbs = append(dbs, PackageDB{Format: dbFmt, Path: name, Raw: data})
			continue
		}
		if eco := ecoFor(name); eco != "" {
			data, _ := io.ReadAll(tr)
			deps = append(deps, DepFile{Ecosystem: eco, Path: name, Raw: data})
		}
	}
	return files, dbs, deps
}

func dbFormatFor(p string) string {
	base := path.Clean("/" + p)
	if strings.HasSuffix(base, "/var/lib/dpkg/status") {
		return "dpkg"
	}
	if strings.HasSuffix(base, "/lib/apk/db/installed") {
		return "apk"
	}
	if strings.HasSuffix(base, "/var/lib/rpm/Packages") {
		return "rpm"
	}
	return ""
}

func ecoFor(p string) string {
	base := path.Clean("/" + p)
	switch {
	case strings.HasSuffix(base, "/requirements.txt"):
		return "pypi"
	case strings.HasSuffix(base, "/package.json"):
		return "npm"
	case strings.HasSuffix(base, "/go.mod"):
		return "gomod"
	case strings.HasSuffix(base, "/pom.xml"):
		return "maven"
	}
	return ""
}

func isGzip(p string, f *os.File) bool {
	if strings.HasSuffix(p, ".gz") || strings.HasSuffix(p, ".tgz") {
		return true
	}
	// Peek at the gzip magic bytes (1f 8b).
	buf := make([]byte, 2)
	n, _ := f.ReadAt(buf, 0)
	return n == 2 && buf[0] == 0x1f && buf[1] == 0x8b
}
