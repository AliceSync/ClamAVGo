package installer

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"clamav-gui/internal/system"
)

func TestBadArchiveRejectedBeforeExtraction(t *testing.T) {
	s := Installer{Dir: t.TempDir()}
	r := releases[runtime.GOARCH]
	if len(r.manifest()) != 8 {
		t.Fatal(r.arch)
	}
	err := s.unpack(context.Background(), strings.NewReader("untrusted content"), r)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(s.Dir)
	if len(entries) > 0 {
		t.Fatal(entries)
	}
	for _, input := range []string{"!<arch>\n", "invalid", "!<arch>\n" + strings.Repeat("0", 60)} {
		if _, err := dataMember(strings.NewReader(input)); err == nil {
			t.Fatal(input)
		}
	}
}

// Hash both architectures without executing untrusted or foreign binaries.
func TestReleaseManifests(t *testing.T) {
	dir := os.Getenv("CLAM_TEST_RELEASES")
	if dir == "" {
		t.Skip("use packaging/verify-upstream.sh")
	}
	for _, r := range releases {
		t.Run(r.arch, func(t *testing.T) {
			path := filepath.Join(dir, "clamav-"+Release+".linux."+r.arch+".deb")
			hash, err := system.FileHash(path)
			if err != nil || hash != r.sha {
				t.Fatal(err, hash)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			dest := t.TempDir()
			if err = extractRuntime(context.Background(), f, dest, r.manifest()); err != nil {
				t.Fatal(err)
			}
			if !validRuntimeFor(dest, r) {
				t.Fatal("extracted runtime does not match pins")
			}
			if err := os.Chmod(filepath.Join(dest, "bin/clamscan"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dest, "bin/clamscan"), []byte("modified"), 0600); err != nil {
				t.Fatal(err)
			}
			if validRuntimeFor(dest, r) {
				t.Fatal("tampered engine accepted")
			}
		})
	}
}
