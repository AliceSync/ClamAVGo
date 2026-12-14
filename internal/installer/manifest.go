package installer

import (
	_ "embed"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"clamav-gui/internal/system"
)

// These pins were computed after checking BOTH upstream .deb.sig files
// with Cisco Talos key 5BADCA2665EF59DCF8A23D8B707F0DB480836771.
// See SECURITY.md for the release procedure.
const Release = "1.5.5"

//go:embed manifests/x86_64.sha256
var amd64Files string

//go:embed manifests/aarch64.sha256
var arm64Files string

type release struct{ arch, sha, files string }

var releases = map[string]release{
	"amd64": {"x86_64", "fff17fb1f8917d1ea1308c9736dabe376077458aba000a5dadcce7193a8c538c", amd64Files},
	"arm64": {"aarch64", "3df976260dd631936f945c7b92e32bf530f43dab05a8a469b3a8cbb5d83b6100", arm64Files},
}

func (r release) manifest() map[string]string {
	m := map[string]string{}
	for line := range strings.Lines(r.files) {
		hash, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			m[name] = hash
		}
	}
	return m
}

func ValidRuntime(dir string) bool {
	return validRuntimeFor(dir, releases[runtime.GOARCH])
}

func validRuntimeFor(dir string, r release) bool {
	if strings.ContainsAny(dir, ":;$") {
		return false
	}
	files := r.manifest()
	if len(files) != 8 {
		return false
	}
	allowed := map[string]bool{"bin": true, "etc": true, "etc/certs": true, "lib": true}
	for name, want := range files {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<20 {
			return false
		}
		if got, err := system.FileHash(path); err != nil || got != want {
			return false
		}
		allowed[name] = true
		for _, alias := range aliases(name) {
			other, e := os.Lstat(filepath.Join(dir, alias))
			if e != nil || !os.SameFile(info, other) {
				return false
			}
			allowed[alias] = true
		}
	}
	// Also reject extra libraries and loader search subdirectories.
	return filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 || (p != dir && !allowed[strings.TrimPrefix(p, dir+"/")]) {
			return errors.New("unexpected runtime file")
		}
		return nil
	}) == nil
}
