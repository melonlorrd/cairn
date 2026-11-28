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
			got := dispatch(tt.args, "1.2.3")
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
