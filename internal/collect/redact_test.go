package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"melonlorrd/cairn/internal/seal"
)

func TestRedact(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		want      string
		wantKinds []string
	}{
		{name: "mysql -p glued password", in: "/usr/bin/mysql -u root -pS3cret! shop",
			want: "/usr/bin/mysql -u root -p[cairn: redacted password-flag] shop", wantKinds: []string{"password-flag"}},
		{name: "--password=", in: "pg_dump --password=hunter2 db",
			want: "pg_dump --password=[cairn: redacted password-flag] db", wantKinds: []string{"password-flag"}},
		{name: "--password with a space", in: "tool --password hunter2 -v",
			want: "tool --password [cairn: redacted password-flag] -v", wantKinds: []string{"password-flag"}},
		{name: "assignment", in: "env AWS_SECRET_ACCESS_KEY=abc/def+ghi aws s3 ls",
			want: "env AWS_SECRET_ACCESS_KEY=[cairn: redacted assignment] aws s3 ls", wantKinds: []string{"assignment"}},
		{name: "token assignment", in: "curl https://x?a=1 GITHUB_TOKEN=ghp_abc",
			want: "curl https://x?a=1 GITHUB_TOKEN=[cairn: redacted assignment]", wantKinds: []string{"assignment"}},
		{name: "authorization header", in: `curl -H "Authorization: Bearer eyJhbGciOi.x.y" https://api`,
			want: `curl -H "Authorization: Bearer [cairn: redacted auth-header] https://api`, wantKinds: []string{"auth-header"}},
		{name: "aws access key id", in: "aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE",
			want: "aws configure set aws_access_key_id [cairn: redacted aws-key]", wantKinds: []string{"aws-key"}},
		{name: "private key block", in: "echo -----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXk",
			want: "echo [cairn: redacted private-key]", wantKinds: []string{"private-key"}},
		{name: "password in url", in: "git clone https://alice:pa55word@git.example.com/repo",
			want: "git clone https://alice:[cairn: redacted url-password]@git.example.com/repo", wantKinds: []string{"url-password"}},
		{name: "two kinds, sorted", in: "mysql -pX https://u:p@h/",
			want: "mysql -p[cairn: redacted password-flag] https://u:[cairn: redacted url-password]@h/", wantKinds: []string{"password-flag", "url-password"}},

		{name: "cp -pr is not a password", in: "/bin/cp -pr /srv/a /srv/b", want: "/bin/cp -pr /srv/a /srv/b"},
		{name: "kinds sorted, not in rule order", in: "mysql -pX TOKEN=y",
			want: "mysql -p[cairn: redacted password-flag] TOKEN=[cairn: redacted assignment]", wantKinds: []string{"assignment", "password-flag"}},
		{name: "mkdir -p is not a password", in: "/usr/bin/mkdir -p /srv/data", want: "/usr/bin/mkdir -p /srv/data"},
		{name: "sudo's own PWD= is not a secret", in: "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls", want: "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls"},
		{name: "token inside a word without = stays", in: "the tokenizer and passwords.txt", want: "the tokenizer and passwords.txt"},
		{name: "--pass-through is not --pass", in: "tool --pass-through x", want: "tool --pass-through x"},
		{name: "url without password", in: "curl https://alice@example.com/", want: "curl https://alice@example.com/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, kinds := redact(tt.in)
			if got != tt.want || !slices.Equal(kinds, tt.wantKinds) {
				t.Errorf("redact(%q)\n = %q %v\nwant %q %v", tt.in, got, kinds, tt.want, tt.wantKinds)
			}
		})
	}
}

func TestParseLineRedactsRawAndFields(t *testing.T) {
	line := "2026-11-29T15:34:22+00:00 web-1 sudo[1]: alice : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/mysql -u root -pS3cret!"
	e := ParseLine("auth", []byte(line), arrival, berlin)
	for k, v := range e.Fields {
		if strings.Contains(v, "S3cret!") {
			t.Errorf("field %s still holds the secret: %q", k, v)
		}
	}
	if strings.Contains(e.Raw, "S3cret!") {
		t.Errorf("raw still holds the secret: %q", e.Raw)
	}
	if e.Action != "sudo_command" || e.Fields["cairn.redacted"] != "password-flag" || !strings.HasPrefix(e.Fields["command"], "/usr/bin/mysql -u root -p[cairn: redacted") {
		t.Errorf("event %+v, want sudo_command with the command redacted and cairn.redacted=password-flag", e)
	}
	if _, ok := e.Fields["cairn.escaped"]; ok {
		t.Error("valid line marked as escaped")
	}
}

func TestParseLineEscapes(t *testing.T) {
	e := ParseLine("auth", []byte("2026-11-29T15:34:22+00:00 web-1 sshd[1]: Invalid user r\xffot\\x from 203.0.113.7 port 22"), arrival, berlin)
	if e.Fields["user"] != `r\xffot\\x` || e.Fields["cairn.escaped"] != "true" || e.Action != "ssh_invalid_user" {
		t.Errorf("event %+v, want escaped user and cairn.escaped", e)
	}
}

func TestNoHashOfUnredactedLine(t *testing.T) {
	cfg := seal.DefaultConfig()
	cfg.FieldPriority = map[string]map[string]seal.Priority{"auth": AuthPriority()}
	secret := "S3cret!" + strings.Repeat("Z", 10)
	line := "2026-11-29T15:34:22+00:00 web-1 sudo[1]: alice : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/mysql -p" + secret + " " + strings.Repeat("a", cfg.MaxRaw)
	e := ParseLine("auth", []byte(line), arrival, berlin)

	now := seal.Now{Wall: arrival, Elapsed: 1}
	b, err := seal.NewBatcher(cfg, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Add(seal.Line{Source: "auth", File: seal.FileID{Dev: 1, Ino: 1}, From: 0, To: int64(len(line)) + 1, Event: e}, now); err != nil {
		t.Fatalf("Add: %v", err)
	}
	later := seal.Now{Wall: arrival.Add(time.Minute), Elapsed: int64(time.Minute)}
	batch, err := b.Tick(later)
	if err != nil || batch == nil {
		t.Fatalf("Tick = %v, %v", batch, err)
	}
	got := batch.Events[0]
	if got.Fields["cairn.raw_sha256"] == "" {
		t.Fatal("long line was not truncated, so the hash case wasn't exercised")
	}
	if got.Fields["cairn.raw_sha256"] != sha256Hex(e.Raw) || got.Fields["cairn.raw_sha256"] == sha256Hex(line) {
		t.Error("cairn.raw_sha256 is not the hash of the redacted line")
	}
	for k, v := range got.Fields {
		if strings.Contains(v, "S3cret!") {
			t.Errorf("sealed field %s holds the secret", k)
		}
	}
}

func TestAuthPrioritySchemaIsValid(t *testing.T) {
	cfg := seal.DefaultConfig()
	cfg.FieldPriority = map[string]map[string]seal.Priority{"auth": AuthPriority()}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
	p := AuthPriority()
	for _, k := range []string{"user", "src_ip", "command", "target_user"} {
		if p[k] != seal.PriorityCritical {
			t.Errorf("%s is %d, want critical", k, p[k])
		}
	}
	if p["pid"] != seal.PriorityLow {
		t.Errorf("pid is %d, want low", p["pid"])
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
