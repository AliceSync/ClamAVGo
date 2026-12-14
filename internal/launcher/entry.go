package launcher

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"path/filepath"
	"strings"

	"clamav-gui/internal/system"
)

//go:embed clamav-gui.desktop.in
var template string

//go:embed clamav-gui.svg
var icon string

//go:embed clamav-gui.png
var WindowIcon []byte

const marker = "X-ClamAV-Desktop-Managed="

// Desktop Entry has two layers of escaping. Quote the executable as a
// single argument, then escape backslashes for the key file parser.
func quoteExec(path string) string {
	path = strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "$", "\\$", "`", "\\`", "%", "%%").Replace(path)
	return "\"" + strings.ReplaceAll(path, "\\", "\\\\") + "\""
}

func value(s string) string { return strings.ReplaceAll(s, "\\", "\\\\") }

// GLib checks the executable's existence before expanding %% to %. For
// these paths use a fixed env binary so the escaped path is an argument.
// An absolute path with no '=' cannot be an option or assignment to env.
func (p Paths) command() string {
	exe := quoteExec(p.Executable)
	if strings.Contains(p.Executable, "%") {
		if env := (system.Tools{"/usr/bin", "/bin"}).Find("env"); env != "" {
			return env + " -- " + exe
		}
	}
	return exe
}

func (p Paths) entry() string {
	body := strings.Replace(template, "Icon=clamav-gui\n", "Icon="+value(p.Icon)+"\n", 1)
	// MyGo uses the executable basename for the GTK window class.
	body = strings.Replace(body, "StartupWMClass=clamav-gui\n", "StartupWMClass="+value(filepath.Base(p.Executable))+"\n", 1)
	body += "Exec=" + p.command() + " %f\n"
	return body + marker + fmt.Sprintf("%x\n", sha256.Sum256([]byte(body)))
}

// Recognize the previous make install entry, or a complete generated file.
// Do not adopt a custom desktop entry that happens to have the same name.
func (p Paths) ours(entry string) bool {
	legacy := template + "Exec=\"" + filepath.Join(p.home, ".local/bin/clamav-gui") + "\" %f\n"
	if entry == legacy {
		return true
	}
	i := strings.LastIndex(entry, "\n"+marker)
	if i < 0 || !strings.HasPrefix(entry, "[Desktop Entry]\nType=Application\nName=ClamAV Desktop\n") {
		return false
	}
	return entry[i+1:] == marker+fmt.Sprintf("%x\n", sha256.Sum256([]byte(entry[:i+1])))
}
