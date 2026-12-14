// Package xdg resolves user directories without evaluating shell code.
package xdg

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func Config(home string) string {
	if dir := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(dir) {
		return filepath.Clean(dir)
	}
	return filepath.Join(home, ".config")
}
func Data(home string) string {
	if dir := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(dir) {
		return filepath.Clean(dir)
	}
	return filepath.Join(home, ".local", "share")
}
func Desktop(home string) (string, error) {
	return directory(home, "XDG_DESKTOP_DIR", "Desktop", "桌面")
}
func Downloads(home string) (string, error) {
	return directory(home, "XDG_DOWNLOAD_DIR", "Downloads", "下载")
}

// Parse the XDG assignment as data, without executing a shell or expanding
// arbitrary variables. A directory equal to HOME disables it.
func directory(home, variable, fallback, local string) (string, error) {
	f, err := os.Open(filepath.Join(Config(home), "user-dirs.dirs"))
	if err == nil {
		defer f.Close()
		lines := bufio.NewScanner(f)
		for lines.Scan() {
			key, value, ok := strings.Cut(lines.Text(), "=")
			if !ok || strings.TrimSpace(key) != variable {
				continue
			}
			value = strings.TrimSpace(value)
			if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
				return "", errors.New("invalid " + variable)
			}
			value = value[1 : len(value)-1]
			value = strings.NewReplacer("\\\\", "\\", "\\\"", "\"", "\\$", "$", "\\`", "`").Replace(value)
			if value == "$HOME" || strings.HasPrefix(value, "$HOME/") {
				value = home + value[5:]
			}
			if !filepath.IsAbs(value) {
				return "", errors.New("invalid " + variable)
			}
			dir := filepath.Clean(value)
			if dir == filepath.Clean(home) {
				return "", nil
			}
			return dir, nil
		}
		if err := lines.Err(); err != nil {
			return "", err
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	for _, name := range []string{fallback, local} {
		dir := filepath.Join(home, name)
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir, nil
		}
	}
	return filepath.Join(home, fallback), nil
}
