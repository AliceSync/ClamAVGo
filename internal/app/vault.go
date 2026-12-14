package app

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/quarantine"
	"clamav-gui/internal/system"
)

// Metadata is compatible with the previous desktop user's .quar files.
type Item struct {
	Proof     *quarantine.Proof `json:"proof,omitempty"`
	Name      string            `json:"-"`
	Original  string            `json:"original_path"`
	Signature string            `json:"signature"`
	When      time.Time         `json:"when"`
}

func (s *Service) item(name string) (Item, error) {
	var item Item
	if filepath.Base(name) != name || !strings.HasSuffix(name, ".quar") {
		return item, errors.New("invalid item")
	}
	path := filepath.Join(s.Vault, name)
	for _, p := range []string{path, path + ".meta.json"} {
		st, err := os.Lstat(p)
		if err != nil {
			return item, err
		}
		if !st.Mode().IsRegular() {
			return item, errors.New("invalid quarantine file")
		}
	}
	err := readJSON(path+".meta.json", &item, 16384)
	item.Name = name
	if !filepath.IsAbs(item.Original) || strings.ContainsAny(item.Original, "\r\n") {
		return item, errors.New("invalid original path")
	}
	return item, err
}

func (s *Service) Items() ([]Item, error) {
	list, err := os.ReadDir(s.Vault)
	if err != nil {
		return nil, err
	}
	var items []Item
	var problem error
	for _, e := range list {
		if !strings.HasSuffix(e.Name(), ".quar") {
			continue
		}
		item, err := s.item(e.Name())
		if err != nil {
			problem = err
			continue
		}
		items = append(items, item)
	}
	return items, problem
}

func (s *Service) isolate(ctx context.Context, j *Job, r Request) error {
	if !filepath.IsAbs(r.Target) || strings.ContainsAny(r.Target, "\r\n") || strings.HasPrefix(filepath.Clean(r.Target), s.Vault+"/") {
		return errors.New("invalid path")
	}
	src := r.Target
	r.Target = "-"
	cmd, err := s.engine().ScanCommand(ctx, r.scanOptions())
	if err != nil {
		return err
	}
	// Treat scan output as untrusted. Confirm a detection on the same opened
	// file, including when the request came from an old activity entry.
	check := func(f *os.File) (string, error) {
		cmd.Stdin = f
		sig := ""
		code, err := system.Stream(ctx, cmd, func(line string) {
			j.Line(line)
			if strings.HasPrefix(line, "stdin: ") && strings.HasSuffix(line, " FOUND") {
				sig = strings.TrimSuffix(strings.TrimPrefix(line, "stdin: "), " FOUND")
			}
		})
		if err != nil {
			return "", err
		}
		if code != 1 || sig == "" || clamav.IsLimit(sig) {
			return "", errors.New("复扫未确认命中，保留原文件 / Detection not confirmed")
		}
		return sig, nil
	}
	dst := filepath.Join(s.Vault, "v2-"+rand.Text()+".quar")
	err = quarantine.HoldManual(ctx, src, dst, check, func(proof quarantine.Proof, sig string) error {
		return saveJSON(dst+".meta.json", Item{Original: src, When: time.Now(), Signature: sig, Proof: &proof})
	})
	if err != nil {
		if _, e := os.Lstat(dst); os.IsNotExist(e) {
			_ = os.Remove(dst + ".meta.json")
		}
	}
	return err
}

func (s *Service) vaultAction(r Request) error {
	item, err := s.item(r.Target)
	if err != nil {
		return err
	}
	path := filepath.Join(s.Vault, item.Name)
	if r.Kind == Delete {
		err = os.Remove(path)
	} else {
		if item.Proof == nil && strings.HasPrefix(item.Name, "v2-") {
			return errors.New("隔离校验信息缺失 / Missing quarantine proof")
		}
		err = quarantine.RestoreManual(path, item.Original, item.Proof)
	}
	if err != nil {
		return err
	}
	return os.Remove(path + ".meta.json")
}
