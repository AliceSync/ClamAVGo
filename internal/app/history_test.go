package app

import "testing"

func TestRestoreChecks(t *testing.T) {
	r := Report{Kind: Verify, Findings: 2, Lines: []string{"dpkg --verify", "?????????   /boot/kernel", "??5?????? c /etc/config"}}
	restoreChecks(&r)
	restoreChecks(&r)
	if r.Unverified != 1 || r.Findings != 1 || len(r.Checks) != 2 {
		t.Fatal(r)
	}
	partial := Report{Kind: Verify, Findings: 4, Lines: r.Lines}
	restoreChecks(&partial)
	if partial.Findings != 4 || partial.Unverified != 0 || len(partial.Checks) > 0 {
		t.Fatal(partial)
	}
}
