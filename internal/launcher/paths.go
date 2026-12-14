// Package launcher manages the per-user Linux application and desktop entries.
package launcher

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"clamav-gui/internal/xdg"
)

const filename = "clamav-gui.desktop"

type Paths struct {
	Executable, Menu, Desktop, Icon string
	home                            string
}

func Resolve(home string) (Paths, error) {
	exe, err := os.Executable()
	if err != nil {
		return Paths{}, err
	}
	return paths(home, exe)
}

func paths(home, exe string) (Paths, error) {
	data := xdg.Data(home)
	p := Paths{home: home, Executable: exe,
		Menu: filepath.Join(data, "applications", filename),
		Icon: filepath.Join(data, "icons", "hicolor", "scalable", "apps", "clamav-gui.svg")}
	dir, err := xdg.Desktop(home)
	if err != nil {
		return p, err
	}
	if dir != "" {
		p.Desktop = filepath.Join(dir, filename)
		if p.Desktop == p.Menu {
			p.Desktop = ""
		}
	}
	for _, path := range []string{exe, p.Menu, p.Desktop, p.Icon} {
		if path != "" && (!filepath.IsAbs(path) || !utf8.ValidString(path) || strings.IndexFunc(path, unicode.IsControl) >= 0) {
			return p, errors.New("快捷方式路径无效 / Invalid launcher path")
		}
	}
	return p, nil
}
