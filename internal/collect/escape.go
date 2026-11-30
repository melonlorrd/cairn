package collect

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Only lines with invalid UTF-8 are escaped, so every valid line stays byte-exact. In an escaped
// line a real backslash is doubled, which makes the escaping exactly reversible.
func escapeLine(b []byte) (string, bool) {
	if utf8.Valid(b) {
		return string(b), false
	}
	var sb strings.Builder
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&sb, `\x%02x`, b[0])
		case r == '\\':
			sb.WriteString(`\\`)
		default:
			sb.Write(b[:size])
		}
		b = b[size:]
	}
	return sb.String(), true
}
