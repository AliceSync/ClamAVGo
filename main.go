package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"

	"github.com/egoist/mygo"

	"clamav-gui/internal/app"
	"clamav-gui/internal/desktop"
	"clamav-gui/internal/launcher"
)

func main() {
	diagnostic := flag.Bool("check", false, "print local engine and package tool status; do not start the UI")
	install := flag.Bool("install-shortcuts", false, "register this executable in the current user's applications and desktop")
	remove := flag.Bool("remove-shortcuts", false, "remove this user's ClamAV Desktop shortcuts and icon")
	flag.Parse()
	if err := run(*diagnostic, *install, *remove); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if !*diagnostic && !*install && !*remove && os.Geteuid() != 0 && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "") {
			// A missing GTK library can prevent even the first MyGo window opening.
			for _, dialog := range [][]string{
				{"/usr/bin/zenity", "--error", "--no-markup", "--title=ClamAV Desktop", "--text=" + err.Error()},
				{"/usr/bin/kdialog", "--error", err.Error()},
				{"/usr/bin/xmessage", "-center", err.Error()},
			} {
				if exec.Command(dialog[0], dialog[1:]...).Run() == nil {
					break
				}
			}
		}
		os.Exit(1)
	}
}

func run(check, install, remove bool) error {
	if install && remove || check && (install || remove) {
		return fmt.Errorf("choose only one operation")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if os.Geteuid() == 0 && !check {
		return fmt.Errorf("请以普通用户运行 / Run the desktop as a regular user")
	}
	if !check && !install && !remove {
		mygo.App.SetName("ClamAV Desktop")
		if !mygo.App.RequestSingleInstanceLock() {
			return nil
		}
	}
	service, err := app.Open(home)
	if err != nil {
		return err
	}
	defer service.Close()
	if check {
		return json.NewEncoder(os.Stdout).Encode(service.Inspect())
	}
	if install || remove {
		paths, err := launcher.Resolve(home)
		if err != nil {
			return err
		}
		if remove {
			return paths.Remove()
		}
		manual, err := paths.Install()
		if manual {
			fmt.Fprintln(os.Stderr, "请在桌面图标上右键选择允许启动 / If required, right-click the desktop shortcut and allow launching.")
		}
		return err
	}
	return desktop.Run(service, flag.Args())
}
