package collect

import (
	"maps"
	"strings"
	"testing"
	"time"
)

var (
	berlin  = mustZone("Europe/Berlin")
	arrival = time.Date(2026, 11, 29, 15, 40, 0, 0, time.UTC)
)

func mustZone(name string) *time.Location {
	loc, err := time.LoadLocation(name)
	if err != nil {
		panic(err)
	}
	return loc
}

func TestParseTimestamps(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		arrival time.Time
		want    time.Time
	}{
		{name: "rfc3339 with micros and offset", line: "2026-11-29T15:34:22.717465+01:00 h sshd[1]: x", arrival: arrival,
			want: time.Date(2026, 11, 29, 14, 34, 22, 717465000, time.UTC)},
		{name: "traditional in the local zone", line: "Nov 29 15:34:22 h sshd[1]: x", arrival: arrival,
			want: time.Date(2026, 11, 29, 15, 34, 22, 0, berlin)},
		{name: "traditional single-digit day", line: "Nov  9 08:01:02 h sshd[1]: x", arrival: arrival,
			want: time.Date(2026, 11, 9, 8, 1, 2, 0, berlin)},
		{name: "december line read on january 1st", line: "Dec 31 23:59:58 h sshd[1]: x",
			arrival: time.Date(2027, 1, 1, 0, 0, 5, 0, time.UTC), want: time.Date(2026, 12, 31, 23, 59, 58, 0, berlin)},
		{name: "garbage timestamp falls back to arrival", line: "yesterday-ish h sshd[1]: x", arrival: arrival, want: arrival},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := ParseLine("auth", []byte(tt.line), tt.arrival, berlin)
			if !e.TS.Equal(tt.want) {
				t.Errorf("ts = %v, want %v", e.TS, tt.want)
			}
			if e.Raw != tt.line || e.Source != "auth" {
				t.Errorf("raw %q source %q, want the line and auth", e.Raw, e.Source)
			}
		})
	}
}

func TestParseHeader(t *testing.T) {
	e := ParseLine("auth", []byte("2026-11-29T15:34:22+00:00 web-1 CRON[1203]: pam_unix(cron:session): session opened"), arrival, berlin)
	if e.Host != "web-1" || e.Fields["program"] != "CRON" || e.Fields["pid"] != "1203" || e.Action != "unparsed" {
		t.Errorf("event %+v, want host web-1, program CRON, pid 1203, unparsed", e)
	}
	e = ParseLine("auth", []byte("2026-11-29T15:34:22+00:00 web-1 kernel: something"), arrival, berlin)
	if e.Fields["program"] != "kernel" || e.Fields["pid"] != "" {
		t.Errorf("fields %v, want program kernel and no pid", e.Fields)
	}
}

func TestParsePatterns(t *testing.T) {
	const hdr = "2026-11-29T15:34:22+00:00 web-1 "
	tests := []struct {
		name   string
		msg    string
		action string
		fields map[string]string
	}{
		{name: "failed password", msg: "sshd[812]: Failed password for root from 203.0.113.7 port 52144 ssh2", action: "ssh_fail",
			fields: map[string]string{"user": "root", "src_ip": "203.0.113.7", "port": "52144", "method": "password"}},
		{name: "failed password, invalid user", msg: "sshd[812]: Failed password for invalid user oracle from 203.0.113.7 port 52144 ssh2", action: "ssh_fail",
			fields: map[string]string{"user": "oracle", "src_ip": "203.0.113.7", "port": "52144", "method": "password", "invalid_user": "true"}},
		{name: "failed publickey from sshd-session", msg: "sshd-session[90]: Failed publickey for alice from 2001:db8::1 port 4022 ssh2", action: "ssh_fail",
			fields: map[string]string{"user": "alice", "src_ip": "2001:db8::1", "port": "4022", "method": "publickey"}},
		{name: "accepted publickey with key suffix", msg: "sshd-session[91]: Accepted publickey for alice from 198.51.100.4 port 51000 ssh2: ED25519 SHA256:abcDEF123", action: "ssh_accept",
			fields: map[string]string{"user": "alice", "src_ip": "198.51.100.4", "port": "51000", "method": "publickey"}},
		{name: "accepted password", msg: "sshd[92]: Accepted password for bob from 198.51.100.5 port 51001 ssh2", action: "ssh_accept",
			fields: map[string]string{"user": "bob", "src_ip": "198.51.100.5", "port": "51001", "method": "password"}},
		{name: "invalid user", msg: "sshd[93]: Invalid user admin from 203.0.113.9 port 40000", action: "ssh_invalid_user",
			fields: map[string]string{"user": "admin", "src_ip": "203.0.113.9", "port": "40000"}},
		{name: "sudo command", msg: "sudo[94]:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx", action: "sudo_command",
			fields: map[string]string{"user": "alice", "tty": "pts/0", "pwd": "/home/alice", "target_user": "root", "command": "/usr/bin/systemctl restart nginx"}},
		{name: "sudo command without a terminal (no TTY=), as logged by Debian 13", msg: "sudo: melonlorrd : PWD=/home/melonlorrd ; USER=root ; COMMAND=/usr/bin/true", action: "sudo_command",
			fields: map[string]string{"user": "melonlorrd", "pwd": "/home/melonlorrd", "target_user": "root", "command": "/usr/bin/true"}},
		{name: "sudo command with extra env key", msg: "sudo[95]: alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; ENV=FOO=1 ; COMMAND=/bin/true", action: "sudo_command",
			fields: map[string]string{"user": "alice", "tty": "pts/0", "pwd": "/tmp", "target_user": "root", "command": "/bin/true"}},
		{name: "sudo failed attempts", msg: "sudo[96]: mallory : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/mallory ; USER=root ; COMMAND=/bin/bash", action: "sudo_fail",
			fields: map[string]string{"user": "mallory", "attempts": "3", "tty": "pts/1", "pwd": "/home/mallory", "target_user": "root", "command": "/bin/bash"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := ParseLine("auth", []byte(hdr+tt.msg), arrival, berlin)
			got := maps.Clone(e.Fields)
			delete(got, "program")
			delete(got, "pid")
			if e.Action != tt.action || !maps.Equal(got, tt.fields) {
				t.Errorf("action %q fields %v\nwant %q %v", e.Action, got, tt.action, tt.fields)
			}
		})
	}
}

func TestParseInjection(t *testing.T) {
	const hdr = "2026-11-29T15:34:22+00:00 web-1 "
	e := ParseLine("auth", []byte(hdr+"sshd[1]: Failed password for invalid user x from 6.6.6.6 port 1 ssh2 from 203.0.113.7 port 52144 ssh2"), arrival, berlin)
	if e.Fields["src_ip"] != "203.0.113.7" || e.Fields["port"] != "52144" || e.Fields["user"] != "x from 6.6.6.6 port 1 ssh2" {
		t.Errorf("crafted username moved the source: %v", e.Fields)
	}
	e = ParseLine("auth", []byte(hdr+"sudo[2]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/echo ; USER=nobody ; COMMAND=x"), arrival, berlin)
	if e.Fields["target_user"] != "root" || e.Fields["command"] != "/bin/echo ; USER=nobody ; COMMAND=x" {
		t.Errorf("crafted command moved the target user: %v", e.Fields)
	}
}

func TestParseUnparsed(t *testing.T) {
	const hdr = "2026-11-29T15:34:22+00:00 web-1 "
	for _, msg := range []string{
		"sshd[1]: Connection closed by 203.0.113.7 port 52144 [preauth]",
		"systemd-logind[401]: New session 5 of user alice.",
		"sudo[3]: pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)",
	} {
		e := ParseLine("auth", []byte(hdr+msg), arrival, berlin)
		if e.Action != "unparsed" || e.Host != "web-1" || e.Fields["program"] == "" {
			t.Errorf("%q: action %q host %q fields %v, want unparsed with the header parsed", msg, e.Action, e.Host, e.Fields)
		}
		for _, k := range []string{"user", "src_ip", "command"} {
			if _, ok := e.Fields[k]; ok {
				t.Errorf("%q: unparsed line has field %s", msg, k)
			}
		}
	}
}

func TestParseHostileInput(t *testing.T) {
	for _, line := range []string{
		"",
		"2026-11-29T15:34:22+00:00",
		"2026-11-29T15:34:22+00:00 h",
		"2026-11-29T15:34:22+00:00 h sshd[",
		"Nov 29 15:3",
		strings.Repeat(":", 64<<10),
		"2026-11-29T15:34:22+00:00 h sshd[1]: Failed password for " + strings.Repeat(" from ", 5000),
	} {
		e := ParseLine("auth", []byte(line), arrival, berlin)
		if e.Raw != line || e.TS.IsZero() || e.Action == "" {
			t.Errorf("%.40q: raw kept %v, ts %v, action %q", line, e.Raw == line, e.TS, e.Action)
		}
	}
}
