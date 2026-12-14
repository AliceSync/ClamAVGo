package clamav

import (
	"crypto/md5"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"clamav-gui/internal/system"
)

func TestImageBatchReport(t *testing.T) {
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	cmd := exec.Command("/bin/sh", "-c", `echo '/proc/self/fd/3: OK'
echo '/proc/self/fd/4: Desktop.Test FOUND'
echo '/proc/self/fd/5: Heuristics.Encrypted.Zip FOUND'
echo '/proc/self/fd/6: Heuristics.Limits.Exceeded.MaxScanSize FOUND'
echo '/tmp/unsupported: Fake.Test FOUND'
exit 1`)
	results, err := scanImageBatch(t.Context(), cmd, []*os.File{self, self, self, self, self}, DefaultImageMiB)
	if err != nil || len(results) != 5 || results[0] != (ImageResult{}) || results[1].Signature != "Desktop.Test" {
		t.Fatal(results, err)
	}
	for _, r := range results[2:] {
		if r.Signature != "" || r.Problem == "" {
			t.Fatal(r)
		}
	}
}

func TestLiveClamscanImages(t *testing.T) {
	if os.Getenv("CLAM_TEST_IMAGES") != "yes" {
		t.Skip("local clamscan required")
	}
	dir := t.TempDir()
	data := []byte("This is a harmless local image check.\n")
	hdb := filepath.Join(dir, "private.hdb")
	if err := os.WriteFile(hdb, []byte(fmt.Sprintf("%x:%d:Desktop.ImageTest\n", md5.Sum(data), len(data))), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(dir, "sample")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(f.Name()); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Open("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Close()
	cmd := system.Command(t.Context(), "/usr/bin/clamscan", "--stdout", "--no-summary", "--database="+hdb)
	results, err := scanImageBatch(t.Context(), cmd, []*os.File{f, exe}, DefaultImageMiB)
	if err != nil || len(results) != 2 || results[0].Signature != "Desktop.ImageTest.UNOFFICIAL" || results[1] != (ImageResult{}) {
		t.Fatal(results, err)
	}
	e := Engine{DB: dir, Tools: system.Tools{"/usr/bin"}, DBDirs: []string{"/var/lib/clamav"}}
	scan, err := e.ImageScanner(t.Context(), false, DefaultImageMiB)
	if err != nil {
		t.Fatal(err)
	}
	results, err = scan(t.Context(), []*os.File{f, exe})
	if err != nil || len(results) != 2 || results[0] != (ImageResult{}) || results[1] != (ImageResult{}) {
		t.Fatal(results, err)
	}
}
