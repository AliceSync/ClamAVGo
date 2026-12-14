package clamav

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"clamav-gui/internal/system"
)

func updateConfig(dir string, proxy *url.URL) (string, error) {
	f, err := os.CreateTemp(dir, "freshclam-*.conf")
	if err != nil {
		return "", err
	}
	contents := configText(proxy)
	_, err = f.WriteString(contents)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func (s Engine) progressArgs(ctx context.Context, path string, args []string) []string {
	if s.Options(ctx, path)["show-progress"] {
		return append(args, "--show-progress")
	}
	return args
}

func (s Engine) Update(ctx context.Context, line func(string), proxy *url.URL) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	path, _ := s.Find(ctx, "freshclam")
	if path == "" {
		return errors.New("请先安装 freshclam / Install freshclam first")
	}
	work, err := updateWorkspace()
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	if err = seedSignatures(ctx, s.DB, work); err != nil {
		return err
	}
	cfg, err := updateConfig(work, proxy)
	if err != nil {
		return err
	}

	args := []string{"--stdout", "--config-file=" + cfg, "--datadir=" + work}
	if proxy != nil {
		args = append(args, "--no-dns")
	}
	cmd := s.engineCommand(ctx, path, s.progressArgs(ctx, path, args)...)
	if proxy != nil {
		cmd.Env = append(cmd.Env, "no_proxy=", "NO_PROXY=")
	}
	updateErr := system.Checked(ctx, cmd, line)
	// Preserve CDN cooldowns and client identity even when the update fails.
	stateErr := publishSignatures(ctx, work, s.DB, []string{"freshclam.dat"})
	if err := errors.Join(updateErr, stateErr); err != nil {
		return err
	}
	dir, _ := findDB([]string{work})
	if dir == "" {
		return errors.New("用户库缺少 main 或 daily / Incomplete database")
	}
	scanner, _ := s.Find(ctx, "clamscan")
	if scanner == "" {
		return errors.New("缺少 clamscan，无法验证病毒库 / Scanner unavailable")
	}
	if err := s.testSignatures(ctx, scanner, dir, line); err != nil {
		return err
	}
	names, err := signatureNames(work, s.DB)
	if err != nil {
		return err
	}
	return publishSignatures(ctx, work, s.DB, names)
}

func (s Engine) testSignatures(ctx context.Context, scanner, dir string, line func(string)) error {
	line("验证病毒库 / Testing database…")
	cmd := s.engineCommand(ctx, scanner, "--stdout", "--database="+dir, "--official-db-only=yes", "-")
	cmd.Stdin = strings.NewReader("ClamAV Desktop database check\n")
	if err := system.Checked(ctx, cmd, line); err != nil {
		return fmt.Errorf("病毒库验证失败，请重新更新。 / Signature validation failed. Retry the update. %w", err)
	}
	return nil
}

func configText(proxy *url.URL) string {
	contents := "DatabaseMirror database.clamav.net\nTestDatabases yes\nConnectTimeout 30\nReceiveTimeout 120\n"
	if proxy != nil {
		host := proxy.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		contents += fmt.Sprintf("HTTPProxyServer %s://%s\nHTTPProxyPort %s\n", proxy.Scheme, host, proxy.Port())
	}
	return contents
}
