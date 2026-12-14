package app

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestPersonalQuarantineVerification(t *testing.T) {
	for _, scenario := range []string{"restore", "tamper", "directory", "parent symlink", "hard link", "lost proof", "same name"} {
		t.Run(scenario, func(t *testing.T) {
			s := testService(t)
			fake(t, s, "clamscan", `if [ "$1" = --version ]; then echo 'ClamAV 1.5.5'; exit 0; fi
cat >/dev/null
echo 'stdin: Desktop.Test FOUND'
exit 1`)
			dir := filepath.Join(s.Home, "folder")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join(dir, "文件")
			put(t, src, "sample")
			runTest(t, s, Request{Kind: Isolate, Target: src, Database: s.DB})
			items, err := s.Items()
			if err != nil || len(items) != 1 || items[0].Proof == nil || items[0].Proof.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("sample"))) {
				t.Fatal(items, err)
			}
			item := items[0]
			dst := filepath.Join(s.Vault, item.Name)
			switch scenario {
			case "restore":
				if err = os.Chmod(dst, 0755); err != nil {
					t.Fatal(err)
				}
			case "tamper":
				put(t, dst, "change")
			case "same name":
				put(t, src, "another")
			case "directory", "parent symlink":
				if err = os.Rename(dir, dir+".saved"); err != nil {
					t.Fatal(err)
				}
				if scenario == "directory" {
					err = os.Mkdir(dir, 0700)
				} else {
					err = os.Symlink(dir+".saved", dir)
				}
			case "hard link":
				err = os.Link(dst, dst+".extra")
			case "lost proof":
				item.Proof = nil
				err = saveJSON(dst+".meta.json", item)
			}
			if err != nil {
				t.Fatal(err)
			}
			err = s.vaultAction(Request{Kind: Restore, Target: item.Name})
			if scenario == "restore" {
				if err != nil {
					t.Fatal(err)
				}
				if st, e := os.Stat(src); e != nil || st.Mode().Perm() != 0600 {
					t.Fatal(st, e)
				}
				if b, e := os.ReadFile(src); e != nil || string(b) != "sample" {
					t.Fatal(string(b), e)
				}
				return
			}
			if err == nil {
				t.Fatal("unsafe restore succeeded")
			}
			if _, e := os.Stat(dst); e != nil {
				t.Fatal(e)
			}
			if scenario == "same name" {
				if b, e := os.ReadFile(src); e != nil || string(b) != "another" {
					t.Fatal(string(b), e)
				}
			} else if _, e := os.Stat(src); !os.IsNotExist(e) {
				t.Fatal("unexpected restore", e)
			}
		})
	}
}
