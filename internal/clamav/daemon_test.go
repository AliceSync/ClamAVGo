package clamav

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLiveDaemon(t *testing.T) {
	socket := os.Getenv("CLAM_TEST_DAEMON")
	if socket == "" {
		t.Skip("set CLAM_TEST_DAEMON to a private test clamd socket with Desktop.Test signatures")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	version, _, err := exchange(ctx, socket, "VERSION", nil)
	if err != nil || !strings.HasPrefix(version, "ClamAV ") {
		t.Fatal(version, err)
	}
	t.Log(version)
	d := Daemon{Socket: socket}
	for _, tc := range []struct {
		content string
		hit     bool
	}{{"Harmless sample for ClamAV Desktop.\n", true}, {"different bytes", false}} {
		name := filepath.Join(t.TempDir(), "试验 文件")
		if err := os.WriteFile(name, []byte(tc.content), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		sig, e := d.scanFile(ctx, f)
		f.Close()
		if e != nil || (sig != "") != tc.hit {
			t.Fatal(sig, e)
		}
		t.Log("daemon result", sig)
	}
}

func TestOnAccessConfiguration(t *testing.T) {
	onAccessConfig := func(path, socket string, uid uint32, block bool) (string, error) {
		p := DefaultProtection(true)
		p.Include = []string{path}
		return p.Config(socket, uid, block)
	}
	for _, bad := range []string{"/", "/etc", "/home/test/../../", "/home/user\nOnAccessPrevention yes", "/home/test\\nUser user", "/home/data%a"} {
		if _, err := onAccessConfig(bad, "/run/clamd.sock", 42, true); err == nil {
			t.Fatal(bad)
		}
	}
	for _, socket := range []string{"/tmp/clamd", "/run/../tmp/socket", "/run/test\nBad"} {
		if _, err := onAccessConfig("/home/a", socket, 42, true); err == nil {
			t.Fatal(socket)
		}
	}
	if _, err := onAccessConfig("/home/a", "/run/clamd.sock", 0, true); err == nil {
		t.Fatal("cannot exclude root")
	}
	for _, block := range []bool{true, false} {
		conf, err := onAccessConfig("/home/user/下载 目录", "/run/clamav/clamd.ctl", 101, block)
		if err != nil || !strings.Contains(conf, "OnAccessExcludeUID 101\n") || strings.Contains(conf, "Prevention yes") != block {
			t.Fatal(conf, err)
		}
		arg := credential("clamd.conf", conf)
		if strings.Contains(arg, "\n") || !strings.Contains(arg, "\\nOnAccessIncludePath /home/user/下载 目录\\n") {
			t.Fatal(arg)
		}
	}
}

func TestPingWithVersionDisabled(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "test.ctl")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for range 2 {
			c, err := l.Accept()
			if err != nil {
				return
			}
			cmd, _ := bufio.NewReader(c).ReadString(0)
			reply := "COMMAND UNAVAILABLE"
			if cmd == "zPING\x00" {
				reply = "PONG"
			}
			_, _ = c.Write([]byte(reply + "\x00"))
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var d Daemon
	if !probeDaemon(ctx, &d, socket) || d.Socket != socket || d.Version != "" {
		t.Fatal(d)
	}
}

func TestDaemonSilentLimit(t *testing.T) {
	for _, tc := range []struct {
		reply  string
		limits DaemonLimits
		want   string
	}{
		{"OK", DaemonLimits{FileBytes: 5}, "Heuristics.Limits.Exceeded.MaxFileSize"},
		{"OK", DaemonLimits{ScanBytes: 5}, "Heuristics.Limits.Exceeded.MaxScanSize"},
		{"OK", DaemonLimits{FileBytes: 6, ScanBytes: 6, StreamBytes: 1}, ""},
		{"Desktop.Test FOUND", DaemonLimits{FileBytes: 5}, "Desktop.Test"},
	} {
		t.Run(tc.reply, func(t *testing.T) {
			root, err := os.MkdirTemp("", "sock-*")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(root)
			d := Daemon{Socket: filepath.Join(root, "d"), Limits: tc.limits}
			l, err := net.Listen("unix", d.Socket)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				reader := bufio.NewReader(c)
				if cmd, err := reader.ReadString(0); err != nil || cmd != "zFILDES\x00" {
					return
				}
				if _, err := reader.ReadByte(); err != nil {
					return
				}
				_, _ = c.Write([]byte("fd[12]: " + tc.reply + "\x00"))
			}()
			f, err := os.CreateTemp(root, "file")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err = f.WriteString("sample"); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			sig, err := d.scanFile(ctx, f)
			if sig != tc.want || err != nil {
				t.Fatal(sig, err)
			}
		})
	}
}
