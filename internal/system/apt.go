package system

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func APTOptions(proxy *url.URL) []string {
	args := []string{
		"-o", "Acquire::AllowInsecureRepositories=false",
		"-o", "Acquire::AllowDowngradeToInsecureRepositories=false",
		"-o", "APT::Get::AllowUnauthenticated=false",
		"-o", "Acquire::https::Verify-Peer=true",
	}
	if proxy != nil {
		args = append(args, "-o", "Acquire::http::Proxy="+proxy.String(), "-o", "Acquire::https::Proxy="+proxy.String())
	}
	return args
}

var insecureSource = regexp.MustCompile(`(?i)(trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)\s*[:=]\s*(true|yes|on|1)\b`)

// A per-source override takes precedence over global APT authentication flags.
func CheckSources(dir string) error {
	entries, err := os.ReadDir(filepath.Join(dir, "sources.list.d"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	paths := []string{filepath.Join(dir, "sources.list")}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".list") || strings.HasSuffix(e.Name(), ".sources") {
			paths = append(paths, filepath.Join(dir, "sources.list.d", e.Name()))
		}
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		var settings strings.Builder
		for line := range strings.Lines(string(b)) {
			line, _, _ = strings.Cut(line, "#")
			settings.WriteString(line)
			settings.WriteByte('\n')
		}
		if insecureSource.MatchString(settings.String()) {
			return fmt.Errorf("软件源放宽了签名检查 / Insecure APT source: %s", p)
		}
	}
	return nil
}
