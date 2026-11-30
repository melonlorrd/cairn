package collect

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"melonlorrd/cairn/internal/event"
)

// Go's regexp is linear-time, so an attacker-crafted line can't make matching hang.
var (
	tagPattern = regexp.MustCompile(`^([^\s\[:]+)(?:\[(\d+)\])?: `)

	// sshd's own " from IP port N ssh2" always comes last. Matching the username greedily and
	// anchoring at the end each keep a username containing that text from moving the source
	// address; both are kept, as either alone is enough.
	sshFail    = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(.*) from (\S+) port (\d+) ssh2$`)
	sshAccept  = regexp.MustCompile(`^Accepted (\S+) for (.*) from (\S+) port (\d+) ssh2(?:: .*)?$`)
	sshInvalid = regexp.MustCompile(`^Invalid user (.*) from (\S+) port (\d+)$`)

	// sudo's format is ambiguous: PWD is matched up to the first " ; USER=", so a crafted
	// directory name can fake the target user, but the command (last, to end of line) can't.
	// The extra keys are listed rather than matched as any KEY=: RE2 has no lookahead to keep a
	// generic pattern from swallowing a "COMMAND=... ;" written inside the command.
	sudoLine = regexp.MustCompile(`^\s*(\S+) : (?:(\d+) incorrect password attempts? ; )?(?:TTY=(\S+) ; )?PWD=(.*?) ; USER=(\S+) ; (?:(?:GROUP|ENV|TSID|CHROOT|CWD)=\S* ; )*COMMAND=(.*)$`)
)

const traditionalStamp = "Jan _2 15:04:05"

// Escaping comes first so parsing sees valid text; redaction comes last so it also covers every
// field extracted from the line.
func ParseLine(source string, text []byte, arrival time.Time, loc *time.Location) event.Event {
	line, escaped := escapeLine(text)
	e := parseEscaped(source, line, arrival, loc)
	if escaped {
		flag(&e, "cairn.escaped", "true")
	}
	var kinds []string
	e.Raw, kinds = redact(e.Raw)
	for k, v := range e.Fields {
		var more []string
		e.Fields[k], more = redact(v)
		kinds = append(kinds, more...)
	}
	if len(kinds) > 0 {
		slices.Sort(kinds)
		flag(&e, "cairn.redacted", strings.Join(slices.Compact(kinds), ","))
	}
	return e
}

func flag(e *event.Event, k, v string) {
	if e.Fields == nil {
		e.Fields = map[string]string{}
	}
	e.Fields[k] = v
}

func parseEscaped(source, line string, arrival time.Time, loc *time.Location) event.Event {
	e := event.Event{TS: arrival, Source: source, Action: "unparsed", Raw: line}
	ts, rest, ok := parseTimestamp(line, arrival, loc)
	if !ok {
		return e
	}
	e.TS = ts
	host, rest, ok := strings.Cut(rest, " ")
	if !ok {
		return e
	}
	e.Host = host
	m := tagPattern.FindStringSubmatch(rest)
	if m == nil {
		return e
	}
	e.Fields = map[string]string{"program": m[1]}
	set(e.Fields, "pid", m[2])
	e.Action = matchMessage(m[1], rest[len(m[0]):], e.Fields)
	return e
}

func parseTimestamp(line string, arrival time.Time, loc *time.Location) (time.Time, string, bool) {
	if stamp, rest, ok := strings.Cut(line, " "); ok {
		if t, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			return t, rest, true
		}
	}
	if len(line) > len(traditionalStamp) && line[len(traditionalStamp)] == ' ' {
		if t, err := time.ParseInLocation(traditionalStamp, line[:len(traditionalStamp)], loc); err == nil {
			return withYear(t, arrival, loc), line[len(traditionalStamp)+1:], true
		}
	}
	return time.Time{}, "", false
}

// The traditional stamp has no year: assume the arrival's, unless that puts the line more than a
// day in the future (a December line read in January).
func withYear(t, arrival time.Time, loc *time.Location) time.Time {
	year := arrival.In(loc).Year()
	dated := time.Date(year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc)
	if dated.After(arrival.Add(24 * time.Hour)) {
		dated = time.Date(year-1, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc)
	}
	return dated
}

func matchMessage(program, msg string, fields map[string]string) string {
	switch program {
	case "sshd", "sshd-session":
		if m := sshFail.FindStringSubmatch(msg); m != nil {
			set(fields, "method", m[1])
			if m[2] != "" {
				fields["invalid_user"] = "true"
			}
			setAll(fields, "user", m[3], "src_ip", m[4], "port", m[5])
			return "ssh_fail"
		}
		if m := sshAccept.FindStringSubmatch(msg); m != nil {
			setAll(fields, "method", m[1], "user", m[2], "src_ip", m[3], "port", m[4])
			return "ssh_accept"
		}
		if m := sshInvalid.FindStringSubmatch(msg); m != nil {
			setAll(fields, "user", m[1], "src_ip", m[2], "port", m[3])
			return "ssh_invalid_user"
		}
	case "sudo":
		if m := sudoLine.FindStringSubmatch(msg); m != nil {
			setAll(fields, "user", m[1], "tty", m[3], "pwd", m[4], "target_user", m[5], "command", m[6])
			if m[2] != "" {
				fields["attempts"] = m[2]
				return "sudo_fail"
			}
			return "sudo_command"
		}
	}
	return "unparsed"
}

func set(fields map[string]string, k, v string) {
	if v != "" {
		fields[k] = v
	}
}

func setAll(fields map[string]string, kv ...string) {
	for i := 0; i+1 < len(kv); i += 2 {
		set(fields, kv[i], kv[i+1])
	}
}
