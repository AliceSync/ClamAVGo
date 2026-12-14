package quarantine

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clamav-gui/internal/clamav"
)

const sample = "Harmless quarantine test, not an actual threat"
const signature = "Desktop.Test"

func fixture(t *testing.T) (Store, clamav.Protection, string) {
	t.Helper()
	root := t.TempDir()
	src := filepath.Join(root, "test.txt")
	if err := os.WriteFile(src, []byte(sample), 0755); err != nil {
		t.Fatal(err)
	}
	p := clamav.DefaultProtection(false)
	p.Include = []string{root}
	p.Auto = true
	return Store{Dir: filepath.Join(t.TempDir(), "vault")}, p, src
}
func confirmed(f *os.File) (string, error) {
	b, err := io.ReadAll(f)
	if err != nil || string(b) != sample {
		return "", errors.New("not the tested content")
	}
	return signature, nil
}
func TestCapturedAndRestored(t *testing.T) {
	s, p, src := fixture(t)
	r, err := s.Capture(t.Context(), p, src, signature, confirmed)
	if err != nil || r.State != Held || !ValidID(r.ID) || len(r.SHA256) != 64 {
		t.Fatal(r, err)
	}
	if _, e := os.Lstat(src); !os.IsNotExist(e) {
		t.Fatal("source still present")
	}
	records, err := s.List()
	if err != nil || len(records) != 1 || records[0].Original != src {
		t.Fatal(records, err)
	}
	if err = os.WriteFile(src, []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Action(r.ID, true); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(src); string(data) != "unrelated" {
		t.Fatal("overwrote file")
	}
	os.Remove(src)
	if _, err = s.Action(r.ID, true); err != nil {
		t.Fatal(err)
	}
	if st, e := os.Stat(src); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, e)
	}
	if data, e := os.ReadFile(src); e != nil || string(data) != sample {
		t.Fatal(string(data), e)
	}
	records, err = s.List()
	if err != nil || records[0].State != Restored {
		t.Fatal(records, err)
	}
	if _, err = s.Action(r.ID, false); err == nil {
		t.Fatal("deleted restored file")
	}
}
func TestDeniedQuarantines(t *testing.T) {
	for _, kind := range []string{"outside", "excluded", "changed", "replaced", "symlink", "hardlink", "mismatch", "encrypted", "pua", "incomplete"} {
		t.Run(kind, func(t *testing.T) {
			s, p, src := fixture(t)
			sig := signature
			scan := confirmed
			other := src + ".new"
			switch kind {
			case "outside":
				p.Include = []string{src + ".other"}
			case "excluded":
				p.Exclude = p.Include
			case "changed":
				scan = func(f *os.File) (string, error) { return sig, os.WriteFile(src, []byte("changed content"), 0600) }
			case "replaced":
				scan = func(f *os.File) (string, error) {
					if e := os.Rename(src, other); e != nil {
						t.Fatal(e)
					}
					return sig, os.WriteFile(src, []byte("replacement"), 0600)
				}
			case "symlink":
				os.Rename(src, other)
				if err := os.Symlink(other, src); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(src, other); err != nil {
					t.Fatal(err)
				}
			case "mismatch":
				scan = func(f *os.File) (string, error) { return "Different.Test", nil }
			case "encrypted":
				sig = "Heuristics.Encrypted.Zip"
			case "pua":
				sig = "PUA.Win.Test"
			case "incomplete":
				sig = "Heuristics.Limits.Exceeded.MaxScanSize"
			}
			if r, e := s.Capture(t.Context(), p, src, sig, scan); e == nil || r.State == Held {
				t.Fatal(r, e)
			}
			if _, e := os.Lstat(src); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestQuarantineTamperAndDelete(t *testing.T) {
	s, p, src := fixture(t)
	r, err := s.Capture(t.Context(), p, src, signature, confirmed)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(s.file(r.ID), make([]byte, r.Size), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Action(r.ID, true); err == nil {
		t.Fatal("restored altered content")
	}
	if _, err = s.Action("../"+r.ID, false); err == nil {
		t.Fatal("accepted path")
	}
	if rec, err := s.Action(r.ID, false); err != nil || rec.State != Deleted {
		t.Fatal(rec, err)
	}
	if _, err = os.Stat(s.file(r.ID)); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestRecoveryPreservesOnlyCopy(t *testing.T) {
	for _, step := range []string{"verifying", "moved", "original missing"} {
		t.Run(step, func(t *testing.T) {
			s, p, src := fixture(t)
			r, e := s.Capture(t.Context(), p, src, signature, confirmed)
			if e != nil {
				t.Fatal(e)
			}
			check := filepath.Join(s.Dir, ".check-"+r.ID)
			if e = os.Link(s.file(r.ID), check); e != nil {
				t.Fatal(e)
			}
			switch step {
			case "verifying":
				e = os.Rename(s.file(r.ID), src)
			case "original missing":
				e = os.Remove(s.file(r.ID))
			}
			if e != nil {
				t.Fatal(e)
			}
			r.State = Pending
			dir, e := s.open()
			if e != nil {
				t.Fatal(e)
			}
			e = s.save(dir, r)
			dir.Close()
			if e != nil {
				t.Fatal(e)
			}
			records, e := s.List()
			if e != nil || len(records) != 1 {
				t.Fatal(e, records)
			}
			verify := src
			switch step {
			case "moved":
				if records[0].State != Held {
					t.Fatal(records)
				}
				if _, e = s.Action(r.ID, true); e != nil {
					t.Fatal(e)
				}
			case "original missing":
				verify = check
				if records[0].State != Pending {
					t.Fatal(records)
				}
			default:
				if records[0].State != Failed {
					t.Fatal(records)
				}
			}
			if b, e := os.ReadFile(verify); e != nil || string(b) != sample {
				t.Fatal(e, string(b))
			}
		})
	}
}

func TestStopBeforeCommit(t *testing.T) {
	s, p, src := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r, err := s.Capture(ctx, p, src, signature, func(f *os.File) (string, error) {
		got, err := confirmed(f)
		cancel()
		return got, err
	})
	if !errors.Is(err, context.Canceled) || r.State != Failed {
		t.Fatal(r, err)
	}
	if data, err := os.ReadFile(src); err != nil || string(data) != sample {
		t.Fatal(err, string(data))
	}
	if _, err := os.Stat(s.file(r.ID)); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestOriginalRemovedDuringRescan(t *testing.T) {
	s, p, src := fixture(t)
	r, err := s.Capture(t.Context(), p, src, signature, func(f *os.File) (string, error) {
		if err := os.Remove(src); err != nil {
			t.Fatal(err)
		}
		return confirmed(f)
	})
	if err == nil || r.State != Pending {
		t.Fatal(r, err)
	}
	check := filepath.Join(s.Dir, ".check-"+r.ID)
	for range 2 {
		records, err := s.List()
		if err != nil || len(records) != 1 || records[0].State != Pending || !strings.Contains(records[0].Problem, check) {
			t.Fatal(records, err)
		}
		if b, err := os.ReadFile(check); err != nil || string(b) != sample {
			t.Fatal(string(b), err)
		}
	}
}
