package clamav

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"clamav-gui/internal/system"
)

// A batch uses one engine load. The only links followed are descriptors
// inherited by clamscan itself. Never pass a name from a process mapping.
type ImageResult struct{ Signature, Problem string }
type ImageScanner func(context.Context, []*os.File) ([]ImageResult, error)

const DefaultImageMiB = 256

func (e Engine) ImageScanner(ctx context.Context, privileged bool, limit int) (ImageScanner, error) {
	if limit < 1 || limit > 1024 {
		return nil, errors.New("invalid process image limit")
	}
	var bin, db string
	if privileged {
		bin = e.Tools.Find("clamscan")
		db, _ = e.SystemDatabase()
	} else {
		bin, _ = e.Find(ctx, "clamscan")
		db, _ = e.Database()
	}
	if bin == "" || !filepath.IsAbs(db) {
		return nil, errors.New("请先安装扫描引擎并更新病毒库 / Install ClamAV and update signatures first")
	}
	return func(ctx context.Context, files []*os.File) ([]ImageResult, error) {
		args := []string{"--stdout", "--no-summary", "--official-db-only=yes", "--database=" + db}
		var cmd *exec.Cmd
		if privileged {
			cmd = system.Command(ctx, bin, args...)
			cmd.Dir = "/"
		} else {
			cmd = e.engineCommand(ctx, bin, args...)
		}
		return scanImageBatch(ctx, cmd, files, limit)
	}, nil
}

func scanImageBatch(ctx context.Context, cmd *exec.Cmd, files []*os.File, limit int) ([]ImageResult, error) {
	if len(files) == 0 || len(files) > 128 {
		return nil, errors.New("invalid image batch")
	}
	cmd.Args = append(cmd.Args, "--follow-dir-symlinks=0", "--follow-file-symlinks=2", "--alert-exceeds-max=yes", fmt.Sprintf("--max-filesize=%dM", limit), fmt.Sprintf("--max-scansize=%dM", max(400, limit*2)), "--")
	const prefix = "/proc/self/fd/"
	for i, f := range files {
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("invalid process image")
		}
		cmd.Args = append(cmd.Args, prefix+strconv.Itoa(3+i))
	}
	cmd.ExtraFiles = files
	results := make([]ImageResult, len(files))
	for i := range results {
		results[i].Problem = "无扫描结果 / No verdict"
	}
	var diagnostic string
	found, answered := 0, 0
	code, err := system.Stream(ctx, cmd, func(line string) {
		if strings.HasPrefix(line, "ERROR:") {
			diagnostic = fmt.Sprintf("%.240s", line)
			return
		}
		path, result, ok := strings.Cut(line, ": ")
		if !ok || !strings.HasPrefix(path, prefix) {
			return
		}
		fd, err := strconv.Atoi(strings.TrimPrefix(path, prefix))
		if err != nil || fd < 3 || fd >= 3+len(results) {
			return
		}
		item := &results[fd-3]
		answered++
		switch {
		case result == "OK":
			if item.Signature == "" {
				item.Problem = ""
			}
		case strings.HasSuffix(result, " FOUND"):
			sig := strings.TrimSuffix(result, " FOUND")
			found++
			if Classify(sig) == Malware {
				*item = ImageResult{Signature: fmt.Sprintf("%.200s", sig)}
			} else {
				item.Problem = fmt.Sprintf("%.200s", sig)
			}
		case strings.HasSuffix(result, " ERROR"):
			item.Problem = fmt.Sprintf("%.240s", result)
		}
	})
	if err != nil {
		return results, err
	}
	if code > 1 || code == 1 && found == 0 || answered == 0 {
		return results, fmt.Errorf("运行映像扫描未完成 / clamscan exit %d · %s", code, diagnostic)
	}
	return results, nil
}
