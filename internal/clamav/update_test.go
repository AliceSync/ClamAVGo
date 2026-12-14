package clamav

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	for _, raw := range []string{"http://127.0.0.1:8090", "socks5h://local.net:1080", "http://[::1]:8090"} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(raw, err)
		}
		cfg, err := updateConfig(dir, u)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(cfg)
		if !strings.Contains(string(data), "HTTPProxyPort "+u.Port()+"\n") || !strings.Contains(string(data), "HTTPProxyServer "+u.Scheme+"://") {
			t.Fatal(string(data))
		}
	}
}
func TestSystemUpdateUsesProxyAndRestoresService(t *testing.T) {
	proxy, _ := url.Parse("http://127.0.0.1:8090")
	args := strings.Join(systemUpdateArgs("/usr/bin/freshclam", "clamav", "clamav-freshclam.service", proxy), " ")
	for _, flag := range []string{"--wait", "--property=User=clamav", "--setenv=https_proxy=http://127.0.0.1:8090", "--setenv=http_proxy=http://127.0.0.1:8090", "--property=Conflicts=clamav-freshclam.service", "--property=After=clamav-freshclam.service", "--property=OnSuccess=clamav-freshclam.service", "--property=OnFailure=clamav-freshclam.service", "/usr/bin/freshclam --stdout --datadir=/var/lib/clamav --no-dns"} {
		if !strings.Contains(args, flag) {
			t.Fatal(flag, args)
		}
	}
	idle := strings.Join(systemUpdateArgs("/usr/bin/freshclam", "clamav", "", nil), " ")
	for _, flag := range []string{"OnSuccess", "OnFailure", "Conflicts", "--setenv", "--no-dns"} {
		if strings.Contains(idle, flag) {
			t.Fatal(idle)
		}
	}
}
