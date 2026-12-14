package integrity

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"syscall"

	"clamav-gui/internal/system"
)

type Checker struct {
	Dir   string
	Tools system.Tools
}

type LocalProgress interface {
	Line(string)
	Check(Entry)
	Diagnostic()
}

var packageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*(:[a-z0-9][a-z0-9-]*)?$`)
var verifyLine = regexp.MustCompile(`^([?.A-Za-z0-9]{9}|missing)[ \t]+(?:([a-z])[ \t]+)?(/.*)$`)

// Entry keeps the original checks so reports can be viewed in either language.
type Entry struct {
	Path, Flags             string
	Config, Symlink, Denied bool
}

func (e Entry) Unverified() bool {
	return e.Denied || strings.Trim(e.Flags, "?.") == ""
}

func Parse(line string) (Entry, bool) {
	m := verifyLine.FindStringSubmatch(line)
	if m == nil {
		return Entry{}, false
	}
	e := Entry{Path: m[3], Flags: m[1], Config: m[2] == "c"}
	if e.Flags == "missing" {
		for _, suffix := range []string{" (Permission denied)", " (Operation not permitted)"} {
			if path, ok := strings.CutSuffix(e.Path, suffix); ok {
				e.Denied = true
				e.Path = path
			}
		}
	}
	return e, true
}

func (s Checker) Local(ctx context.Context, j LocalProgress, target string, privileged bool) error {
	target = strings.TrimSpace(target)
	if target != "" && !packageName.MatchString(target) {
		return errors.New("软件包名无效 / Invalid package name")
	}
	name := "dpkg"
	args := []string{"--verify", "--verify-format=rpm"}
	if s.Tools.Find(name) == "" {
		name = "rpm"
		args = []string{"--verify", "--noscripts"}
		if target == "" {
			args = append(args, "--all")
		}
	}
	path := s.Tools.Find(name)
	if path == "" {
		return errors.New("需要 dpkg 或 rpm / Requires dpkg or rpm")
	}
	if target != "" {
		args = append(args, target)
	}
	j.Line(name + " " + strings.Join(args, " "))
	n, diagnostics := 0, 0
	emit := func(line string) {
		j.Line(line)
		entry, ok := Parse(line)
		if !ok {
			diagnostics++
			j.Diagnostic()
			return
		}
		const readAccess = 4 // access(2) R_OK
		if !privileged && entry.Unverified() && os.IsPermission(syscall.Access(entry.Path, readAccess)) {
			entry.Denied = true
		}
		if strings.Contains(entry.Flags, "M") {
			if st, err := os.Lstat(entry.Path); err == nil {
				entry.Symlink = st.Mode()&os.ModeSymlink != 0
			}
		}
		n++
		j.Check(entry)
	}
	cmd := system.Command(ctx, path, args...)
	if privileged {
		var err error
		cmd, err = s.Tools.AuthorizedCommand(ctx, name, args...)
		if err != nil {
			return err
		}
	}
	code, err := system.Stream(ctx, cmd, emit)
	if err != nil {
		return err
	}
	if privileged {
		if err := system.AuthorizationError(code); err != nil {
			return err
		}
	}
	if code != 0 && !(name == "rpm" && code == 1 && n > 0) {
		return fmt.Errorf("校验未完成 / %s exit %d", name, code)
	}
	if diagnostics > 0 {
		return fmt.Errorf("校验未完成，请查看原始输出 / Check diagnostics: %d", diagnostics)
	}
	return nil
}
