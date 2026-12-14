package installer

import (
	"net/url"
	"strings"
	"testing"
)

func TestInstallArgs(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:8090", "socks5h://local.net:1080", "http://[::1]:8090"} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(raw, err)
		}
		for _, m := range []string{"apt-get", "dnf", "dnf5"} {
			args := strings.Join(installArgs(m, u), " ")
			if !strings.Contains(args, raw) || !strings.Contains(args, "install clamav clamav-freshclam") {
				t.Fatal(args)
			}
		}
	}
}
