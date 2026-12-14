package installer

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The pinned releases are ar archives with data.tar.gz. Never run
// maintainer scripts or extract arbitrary archive members or symlinks.
func dataMember(src io.Reader) (io.Reader, error) {
	var magic [8]byte
	if _, err := io.ReadFull(src, magic[:]); err != nil || string(magic[:]) != "!<arch>\n" {
		return nil, errors.New("invalid deb")
	}
	for {
		var hdr [60]byte
		if _, err := io.ReadFull(src, hdr[:]); err != nil {
			return nil, err
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(hdr[48:58])), 10, 64)
		if err != nil || n < 0 || n > maxPackage || hdr[58] != 96 || hdr[59] != '\n' {
			return nil, errors.New("invalid ar header")
		}
		if strings.TrimRight(string(hdr[:16]), " /") == "data.tar.gz" {
			return io.LimitReader(src, n), nil
		}
		if _, err = io.CopyN(io.Discard, src, n+n%2); err != nil {
			return nil, err
		}
	}
}

func aliases(name string) []string {
	base, v, ok := strings.Cut(name, ".so.")
	if !ok {
		return nil
	}
	major, _, _ := strings.Cut(v, ".")
	return []string{base + ".so", base + ".so." + major}
}

func extractRuntime(ctx context.Context, src io.Reader, dir string, files map[string]string) error {
	member, err := dataMember(src)
	if err != nil {
		return err
	}
	gz, err := gzip.NewReader(member)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, 768<<20))
	for len(files) > 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		hdr, err := tr.Next()
		if err != nil {
			return err
		}
		name, ok := strings.CutPrefix(hdr.Name, "./usr/local/")
		if !ok || files[name] == "" {
			continue
		}
		if hdr.Typeflag != tar.TypeReg || !filepath.IsLocal(name) || hdr.Size > 64<<20 {
			return errors.New("unexpected archive entry")
		}
		path := filepath.Join(dir, name)
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, tr)
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
		for _, alias := range aliases(name) {
			if err = os.Link(path, filepath.Join(dir, alias)); err != nil {
				return err
			}
		}
		delete(files, name)
	}
	return nil
}
