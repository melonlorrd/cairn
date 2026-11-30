package collect

import (
	"regexp"
	"slices"
	"strings"
)

type secretRule struct {
	kind  string
	re    *regexp.Regexp
	group int
}

// Only the captured group (the secret) is replaced, so the surrounding command stays readable as
// evidence. Order matters: the generic assignment rule must not see "--password=", which the
// password-flag rule already covers.
var secretRules = []secretRule{
	{kind: "password-flag", re: regexp.MustCompile(`(?i)--(?:password|passwd|pass)[= ](\S+)`), group: 1},
	{kind: "password-flag", re: regexp.MustCompile(`\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^;|&]*?\s-p(\S+)`), group: 1},
	{kind: "assignment", re: regexp.MustCompile(`(?i)(?:^|[\s;"'])\w*?(?:password|passwd|secret|token|api_?key|access_?key)\w*=(\S+)`), group: 1},
	{kind: "auth-header", re: regexp.MustCompile(`(?i)\bauthorization:\s*(?:bearer|basic|token)\s+(\S+)`), group: 1},
	{kind: "aws-key", re: regexp.MustCompile(`\b((?:AKIA|ASIA)[A-Z0-9]{16})\b`), group: 1},
	{kind: "private-key", re: regexp.MustCompile(`(-----BEGIN [A-Z ]*PRIVATE KEY-----.*)`), group: 1},
	{kind: "url-password", re: regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:([^/\s@]+)@`), group: 1},
}

func redact(s string) (string, []string) {
	var kinds []string
	for _, r := range secretRules {
		matches := r.re.FindAllStringSubmatchIndex(s, -1)
		if matches == nil {
			continue
		}
		var sb strings.Builder
		last := 0
		for _, m := range matches {
			start, end := m[2*r.group], m[2*r.group+1]
			sb.WriteString(s[last:start])
			sb.WriteString("[cairn: redacted " + r.kind + "]")
			last = end
		}
		sb.WriteString(s[last:])
		s = sb.String()
		if !slices.Contains(kinds, r.kind) {
			kinds = append(kinds, r.kind)
		}
	}
	slices.Sort(kinds)
	return s, kinds
}
