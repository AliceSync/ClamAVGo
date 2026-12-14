// Package processcheck takes a read-only snapshot of Linux executable
// mappings. It never attaches a debugger, reads a process's private memory,
// or treats a mapping name as a path to open.
package processcheck

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"clamav-gui/internal/clamav"
)

type Mode string

const (
	Maps     Mode = "maps"
	Volatile Mode = "volatile"
	All      Mode = "images"
)

func (m Mode) Valid() bool { return m == Maps || m == Volatile || m == All }

type Options struct {
	IncludeNormal bool
	MaxMiB        int
	Mode          Mode
	Anonymous     bool
}

func (o Options) Valid() bool { return o.Mode.Valid() && o.MaxMiB >= 1 && o.MaxMiB <= 1024 }
func Defaults() Options       { return Options{Mode: Volatile, MaxMiB: clamav.DefaultImageMiB} }

type Entry struct {
	PID, UID                                  int
	Name, Image                               string
	Writable, Anonymous, MemoryFiles, Deleted int
	MemoryImage, Unlinked, Scanned            bool
	Signature, Problem                        string
}

type Result struct {
	Options                                     Options
	Processes, Maps, Skipped, Vanished, Notices int
	Images, Scanned, Incomplete, Hits           int
	Omitted                                     int
	Rows                                        []Entry `json:",omitempty"`
}

func (e Entry) Notable() bool {
	return e.Writable+e.Anonymous+e.Deleted+e.MemoryFiles > 0 || e.MemoryImage || e.Unlinked
}
func (e Entry) priority() int {
	switch {
	case e.Signature != "":
		return 0
	case e.MemoryImage || e.Unlinked || e.Writable > 0:
		return 1
	case e.Notable():
		return 2
	case e.Problem != "":
		return 3
	default:
		return 4
	}
}

func label(s string) string {
	if len(s) > 384 {
		s = s[:380] + "…"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, s)
}

func readMaps(r io.Reader, row *Entry, includeAnon bool) error {
	in := &io.LimitedReader{R: r, N: 16 << 20}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 8192), 128<<10)
	lines := 0
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || len(f[1]) != 4 {
			return errors.New("invalid memory map")
		}
		lines++
		if f[1][2] != 'x' {
			continue
		}
		if f[1][1] == 'w' {
			row.Writable++
		}
		// Count regions, not paths. A JIT compiler can legitimately create
		// anonymous executable mappings. Exclude kernel-provided vdso/vsyscall.
		switch {
		case len(f) == 5 || strings.HasPrefix(f[5], "[anon:") || strings.HasPrefix(f[5], "[anon_shmem:"):
			if includeAnon {
				row.Anonymous++
			}
		case strings.HasPrefix(f[5], "/memfd:"):
			row.MemoryFiles++
		case f[len(f)-1] == "(deleted)":
			row.Deleted++
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if lines == 0 || in.N == 0 {
		return errors.New("incomplete memory map")
	}
	return nil
}

func readIdentity(r io.Reader, e *Entry) (kernel bool, err error) {
	e.UID = -1
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "\t")
		switch k {
		case "Name:":
			e.Name = label(v)
		case "Kthread:":
			kernel = strings.TrimSpace(v) == "1"
		case "Uid:":
			fields := strings.Fields(v)
			if len(fields) < 2 {
				return false, errors.New("missing uid")
			}
			uid, err := strconv.ParseUint(fields[1], 10, 32)
			if err != nil {
				return false, err
			}
			e.UID = int(uid)
		}
	}
	if e.UID < 0 {
		return false, errors.New("missing uid")
	}
	return kernel, sc.Err()
}

func notice(err error) string {
	switch {
	case os.IsPermission(err):
		return "权限不足 / Access denied"
	case os.IsNotExist(err):
		return "进程已退出或无映像 / Process exited or image unavailable"
	}
	return "无法读取 / Unavailable"
}
func (e *Entry) problem(reason string) {
	if e.Problem != "" {
		e.Problem += " · "
	}
	e.Problem += reason
}

// Hold the proc directory open while gathering attributes. A recycled PID
// must not make us scan an unrelated process or a replacement pathname.
func inspect(dir *os.File, id int, uid int, opts Options, result *Result) (Entry, *os.File, bool) {
	row := Entry{PID: id}
	base := fmt.Sprintf("/proc/self/fd/%d/", dir.Fd())
	status, err := os.Open(base + "status")
	if err != nil {
		if os.IsNotExist(err) {
			result.Vanished++
		} else {
			result.Skipped++
		}
		return row, nil, false
	}
	kernel, err := readIdentity(status, &row)
	status.Close()
	if err != nil {
		result.Skipped++
		return row, nil, false
	}
	if kernel || uid >= 0 && uid != row.UID {
		return row, nil, false
	}
	result.Processes++
	exe := base + "exe"
	info, statErr := os.Stat(exe)
	link, linkErr := os.Readlink(exe)
	if linkErr == nil {
		row.Image = label(link)
		row.MemoryImage = strings.HasPrefix(link, "/memfd:")
	}
	if statErr == nil {
		row.Unlinked = info.Sys().(*syscall.Stat_t).Nlink == 0 && !row.MemoryImage
	}
	maps, err := os.Open(base + "maps")
	if err == nil {
		err = readMaps(maps, &row, opts.Anonymous)
		maps.Close()
	}
	if err == nil {
		result.Maps++
	} else {
		row.problem("maps · " + notice(err))
	}
	if statErr != nil || linkErr != nil {
		if statErr == nil {
			statErr = linkErr
		}
		row.problem("exe · " + notice(statErr))
		if opts.Mode != Maps {
			result.Incomplete++
		}
		return row, nil, true
	}
	if opts.Mode == Maps || opts.Mode == Volatile && !row.Unlinked && !row.MemoryImage {
		return row, nil, true
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > int64(opts.MaxMiB)<<20 {
		row.problem("映像类型或大小超限 / Unsupported image type or size")
		result.Incomplete++
		return row, nil, true
	}
	f, err := os.OpenFile(exe, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		row.problem("exe · " + notice(err))
		result.Incomplete++
		return row, nil, true
	}
	cur, err := f.Stat()
	if err != nil || !os.SameFile(info, cur) || cur.Size() != info.Size() {
		f.Close()
		row.problem("运行映像已变化 / Image changed")
		result.Incomplete++
		return row, nil, true
	}
	return row, f, true
}

type Message struct {
	Done   bool
	Result Result
}
type Callback func(Result)
type imageKey struct {
	dev, ino       uint64
	size, modified int64
}

func Inspect(ctx context.Context, opts Options, scan clamav.ImageScanner, progress Callback) (Result, error) {
	if !opts.Valid() || opts.Mode != Maps && scan == nil {
		return Result{}, errors.New("invalid process inspection request")
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return Result{}, err
	}
	uid := os.Geteuid()
	if uid == 0 {
		uid = -1
	}
	return collect(ctx, entries, uid, opts, scan, progress)
}

func collect(ctx context.Context, entries []os.DirEntry, uid int, opts Options, scan clamav.ImageScanner, progress Callback) (Result, error) {
	out := Result{Options: opts}
	var rows []Entry
	var files []*os.File
	var pending []imageKey
	links := map[imageKey][]int{}
	verdicts := map[imageKey]clamav.ImageResult{}
	closeFiles := func() {
		for _, f := range files {
			_ = f.Close()
		}
		files = nil
	}
	defer closeFiles()
	flush := func() error {
		if len(files) == 0 {
			return nil
		}
		if progress != nil {
			progress(out)
		}
		results, err := scan(ctx, files)
		for i, k := range pending {
			v := clamav.ImageResult{Problem: "检查中断 / Check interrupted"}
			if i < len(results) {
				v = results[i]
			}
			verdicts[k] = v
			if v.Problem != "" {
				out.Incomplete++
			} else {
				out.Scanned++
			}
			if v.Signature != "" {
				out.Hits++
			}
		}
		closeFiles()
		pending = nil
		return err
	}
	var problem error
	for _, de := range entries {
		if ctx.Err() != nil {
			problem = ctx.Err()
			break
		}
		if !de.IsDir() {
			continue
		}
		id, err := strconv.Atoi(de.Name())
		if err != nil || id <= 0 {
			continue
		}
		dir, err := os.Open(filepath.Join("/proc", strconv.Itoa(id)))
		if err != nil {
			if os.IsNotExist(err) {
				out.Vanished++
			} else {
				out.Skipped++
			}
			continue
		}
		row, f, ok := inspect(dir, id, uid, opts, &out)
		dir.Close()
		if !ok {
			continue
		}
		if row.Notable() {
			out.Notices++
		}
		idx := len(rows)
		rows = append(rows, row)
		if f != nil {
			st, err := f.Stat()
			if err != nil {
				f.Close()
				rows[idx].problem(notice(err))
				out.Incomplete++
				continue
			}
			raw := st.Sys().(*syscall.Stat_t)
			key := imageKey{uint64(raw.Dev), raw.Ino, st.Size(), st.ModTime().UnixNano()}
			if _, seen := links[key]; seen {
				f.Close()
			} else {
				out.Images++
				files = append(files, f)
				pending = append(pending, key)
			}
			links[key] = append(links[key], idx)
		}
		if len(files) >= 128 {
			if problem = flush(); problem != nil {
				break
			}
		}
		if progress != nil && len(rows)%64 == 0 {
			progress(out)
		}
	}
	if problem == nil {
		problem = flush()
	}
	for key, idxs := range links {
		v, ok := verdicts[key]
		if !ok {
			out.Incomplete++
			v.Problem = "检查中断 / Check interrupted"
		}
		for _, idx := range idxs {
			e := &rows[idx]
			e.Signature = v.Signature
			e.Scanned = v.Problem == ""
			if v.Problem != "" {
				e.problem(v.Problem)
			}
		}
	}
	slices.SortStableFunc(rows, func(a, b Entry) int {
		if a.priority() != b.priority() {
			return a.priority() - b.priority()
		}
		return a.PID - b.PID
	})
	for _, row := range rows {
		if !opts.IncludeNormal && row.priority() == 4 {
			break
		}
		if len(out.Rows) < 200 {
			out.Rows = append(out.Rows, row)
		} else {
			out.Omitted++
		}
	}
	return out, problem
}
