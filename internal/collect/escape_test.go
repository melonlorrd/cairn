package collect

import (
	"bytes"
	"math/rand/v2"
	"strconv"
	"testing"
	"unicode/utf8"
)

func unescape(t *testing.T, s string) []byte {
	t.Helper()
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		switch {
		case i+1 < len(s) && s[i+1] == '\\':
			out = append(out, '\\')
			i++
		case i+3 < len(s) && s[i+1] == 'x':
			v, err := strconv.ParseUint(s[i+2:i+4], 16, 8)
			if err != nil {
				t.Fatalf("bad escape in %q at %d", s, i)
			}
			out = append(out, byte(v))
			i += 3
		default:
			t.Fatalf("lone backslash in escaped %q at %d", s, i)
		}
	}
	return out
}

func TestEscapeLine(t *testing.T) {
	tests := []struct {
		name        string
		in          string
		want        string
		wantEscaped bool
	}{
		{name: "valid line untouched", in: `user "root" é \ ok`, want: `user "root" é \ ok`},
		{name: "valid U+FFFD untouched", in: "a�b", want: "a�b"},
		{name: "invalid byte escaped, backslash doubled", in: "user \xff root \\ x", want: `user \xff root \\ x`, wantEscaped: true},
		{name: "truncated multi-byte sequence", in: "caf\xc3", want: `caf\xc3`, wantEscaped: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, escaped := escapeLine([]byte(tt.in))
			if got != tt.want || escaped != tt.wantEscaped {
				t.Errorf("escapeLine(%q) = %q, %v; want %q, %v", tt.in, got, escaped, tt.want, tt.wantEscaped)
			}
		})
	}
}

func TestEscapeIsReversible(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 2000 {
		b := make([]byte, r.IntN(40))
		for j := range b {
			b[j] = []byte{'a', '\\', 0xff, 0xc3, 0xa9, 'x', 0x80}[r.IntN(7)]
		}
		got, escaped := escapeLine(b)
		if !utf8.ValidString(got) {
			t.Fatalf("case %d: escaped %q is not valid UTF-8", i, got)
		}
		if !escaped {
			if got != string(b) {
				t.Fatalf("case %d: valid input changed", i)
			}
			continue
		}
		if back := unescape(t, got); !bytes.Equal(back, b) {
			t.Fatalf("case %d: %q escaped to %q unescapes to %q", i, b, got, back)
		}
	}
}
