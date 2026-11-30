package main

import (
	"strings"
	"testing"
)

func TestDispatch(t *testing.T) {
	tests := []struct {
		name               string
		args               []string
		wantCode           int
		wantStdout         string
		wantStderrContains string
	}{
		{name: "version", args: []string{"version"}, wantCode: 0, wantStdout: "cairn 1.2.3\n"},
		{name: "version with extra arg", args: []string{"version", "x"}, wantCode: 2, wantStderrContains: "takes no arguments"},
		{name: "no args", args: nil, wantCode: 2, wantStderrContains: "Usage: cairn"},
		{name: "unknown command", args: []string{"frobnicate"}, wantCode: 2, wantStderrContains: `unknown command "frobnicate"`},
		{name: "help", args: []string{"help"}, wantCode: 0, wantStdout: usage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := dispatch(tt.args, "1.2.3").out
			if got.code != tt.wantCode {
				t.Errorf("code = %d, want %d", got.code, tt.wantCode)
			}
			if got.stdout != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", got.stdout, tt.wantStdout)
			}
			if !strings.Contains(got.stderr, tt.wantStderrContains) {
				t.Errorf("stderr = %q, want substring %q", got.stderr, tt.wantStderrContains)
			}
		})
	}
}

func TestDispatchInit(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		want     plan
		wantCode int
	}{
		{name: "defaults", args: []string{"init"}, want: plan{cmd: "init", config: "/etc/cairn/cairn.yaml"}},
		{name: "explicit config", args: []string{"init", "--config", "/srv/cairn.yaml"}, want: plan{cmd: "init", config: "/srv/cairn.yaml", explicit: true}},
		{name: "unknown flag", args: []string{"init", "--bogus"}, wantCode: 2},
		{name: "stray argument", args: []string{"init", "now"}, wantCode: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := dispatch(tt.args, "dev")
			if tt.wantCode != 0 {
				if got.cmd != "" || got.out.code != tt.wantCode || !strings.Contains(got.out.stderr, "Usage") {
					t.Errorf("plan %+v, want exit %d with usage", got, tt.wantCode)
				}
				return
			}
			if got.cmd != tt.want.cmd || got.config != tt.want.config || got.explicit != tt.want.explicit {
				t.Errorf("plan %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestDispatchVerify(t *testing.T) {
	const id = "12D3KooWK99VoVxNE7XzyBwXEzW7xhK7Gpv85r9F3V3fyKSUKPH5"
	const c = "baguqeera7h7mdtwkzbtqv6rqd5xzun7auqotw6f2ptht7fg73x6p74dxiwzq"
	got := dispatch([]string{"verify"}, "dev")
	if got.cmd != "verify" || got.config != "/etc/cairn/cairn.yaml" || got.explicit || got.node != "" || got.head.Defined() || got.checkpoints != nil {
		t.Errorf("defaults: plan %+v", got)
	}
	got = dispatch([]string{"verify", "--config", "/srv/c.yaml", "--node", id, "--head", c, "--expect", "seq=3,cid=" + c, "--expect", "seq=0,cid=" + c}, "dev")
	if got.cmd != "verify" || !got.explicit || got.node.String() != id || got.head.String() != c || len(got.checkpoints) != 2 ||
		got.checkpoints[0].Seq != 3 || got.checkpoints[1].Seq != 0 || got.checkpoints[0].CID.String() != c {
		t.Errorf("all flags: plan %+v", got)
	}
	for _, args := range [][]string{
		{"verify", "--expect", "seq=3"},
		{"verify", "--expect", "seq=x,cid=" + c},
		{"verify", "--expect", "seq=-1,cid=" + c},
		{"verify", "--expect", "cid=" + c + ",seq=3"},
		{"verify", "--expect", "seq=3,cid=nope"},
		{"verify", "--node", "nope"},
		{"verify", "--head", "nope"},
		{"verify", "extra"},
	} {
		if got := dispatch(args, "dev"); got.cmd != "" || got.out.code != 2 || !strings.Contains(got.out.stderr, "Usage") {
			t.Errorf("%v: plan %+v, want exit 2 with usage", args[1:], got)
		}
	}
}
