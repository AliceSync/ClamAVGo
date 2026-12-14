package integrity

import (
	"archive/tar"
	"bytes"
	"context"
	"strings"
	"testing"
)

type comparison struct {
	differences int
}

func (j *comparison) Line(string)                  {}
func (j *comparison) Counts(_, differences, _ int) { j.differences = differences }
func TestPackageMetadataAndList(t *testing.T) {
	pkg := installed{"libc6:amd64", "2.0-3", "amd64"}
	record := "Package: libc6\nVersion: 2.0-3\nArchitecture: amd64\nSHA256: verified"
	if !matchesPackage(record, pkg, "verified") || matchesPackage(record, pkg, "tampered") || matchesPackage(record, installed{"libc6", "2.0-3", "arm64"}, "verified") {
		t.Fatal("hash, version or architecture mismatch")
	}
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, name := range []string{"./", "./etc/", "./etc/path with spaces"} {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0600}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		list string
		n    int
	}{
		{"/.\n/etc\n/etc/path with spaces\n", 0},
		{"/.\n/etc\n/etc\n/extra\n", 3},
		{"/.\n/etc\r\n/etc/path with spaces\n", 2},
		{"", 3},
	} {
		names, err := tarNames(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		j := &comparison{}
		if err = compareList(context.Background(), j, names, strings.NewReader(tc.list)); err != nil || j.differences != tc.n {
			t.Fatal(err, j)
		}
	}
}
