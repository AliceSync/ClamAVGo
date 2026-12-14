package system

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTrustedSources(t *testing.T) {
	put := func(t *testing.T, path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	path := filepath.Join(root, "sources.list")
	put(t, path, "# trusted=yes\ndeb [signed-by=/usr/share/keyrings/test.gpg] https://example.invalid stable main\n")
	if err := CheckSources(root); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"deb [trusted=yes] https://example.invalid", "Trusted: YES", "Allow-Insecure: true", "Trusted:\n 1"} {
		put(t, path, body)
		if err := CheckSources(root); err == nil {
			t.Fatal(body)
		}
	}
}
