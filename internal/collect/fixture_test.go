package collect

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// Real lines from Debian 13 (OpenSSH's sshd-session, sudo with and without a terminal), captured
// by `nix run .#e2e` with the machine's names replaced. A format change in a future OpenSSH or
// sudo shows up here instead of as silently unparsed events.
func TestParsesRealDebian13Lines(t *testing.T) {
	f, err := os.Open("testdata/debian13-auth.log")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	expect := []struct{ marker, action string }{
		{"Failed password", "ssh_fail"},
		{"Invalid user", "ssh_invalid_user"},
		{"Accepted publickey", "ssh_accept"},
		{"COMMAND=", "sudo_command"},
	}
	seen := map[string]int{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		want := ""
		for _, e := range expect {
			if strings.Contains(line, e.marker) {
				want = e.action
				break
			}
		}
		e := ParseLine("auth", []byte(line), arrival, berlin)
		if e.Action != want {
			t.Errorf("%.90q: action %q, want %q", line, e.Action, want)
		}
		if e.Fields["user"] == "" || e.Host != "web-1" {
			t.Errorf("%.90q: user %q host %q, want both parsed", line, e.Fields["user"], e.Host)
		}
		seen[e.Action]++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	for _, e := range expect {
		if seen[e.action] == 0 {
			t.Errorf("fixture has no %s line; rerun nix run .#e2e", e.action)
		}
	}
}
