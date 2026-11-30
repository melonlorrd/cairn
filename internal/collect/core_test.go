package collect

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"testing"

	"melonlorrd/cairn/internal/seal"
)

func TestSplitLines(t *testing.T) {
	tests := []struct {
		name      string
		buf       string
		base      int64
		maxLine   int
		wantLines []rawLine
		wantRest  string
	}{
		{name: "empty", buf: "", maxLine: 64},
		{name: "complete lines", buf: "a\nbb\n", base: 100, maxLine: 64,
			wantLines: []rawLine{{from: 100, to: 102, text: []byte("a")}, {from: 102, to: 105, text: []byte("bb")}}},
		{name: "partial held back", buf: "a\npart", base: 0, maxLine: 64,
			wantLines: []rawLine{{from: 0, to: 2, text: []byte("a")}}, wantRest: "part"},
		{name: "only a partial", buf: "part", maxLine: 64, wantRest: "part"},
		{name: "overlong line forced out", buf: "0123456789xy", base: 5, maxLine: 10,
			wantLines: []rawLine{{from: 5, to: 15, text: []byte("0123456789")}}, wantRest: "xy"},
		{name: "empty line", buf: "\n", base: 0, maxLine: 64,
			wantLines: []rawLine{{from: 0, to: 1, text: []byte{}}}},
		{name: "line of exactly maxLine plus newline", buf: "0123456789\n", base: 0, maxLine: 10,
			wantLines: []rawLine{{from: 0, to: 11, text: []byte("0123456789")}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lines, rest := splitLines([]byte(tt.buf), tt.base, tt.maxLine)
			if !reflect.DeepEqual(lines, tt.wantLines) {
				t.Errorf("lines = %+v, want %+v", lines, tt.wantLines)
			}
			if string(rest) != tt.wantRest {
				t.Errorf("rest = %q, want %q", rest, tt.wantRest)
			}
		})
	}
	t.Run("line split across two reads", func(t *testing.T) {
		_, rest := splitLines([]byte("hel"), 0, 64)
		lines, rest := splitLines(append(rest, "lo\n"...), 0, 64)
		if len(lines) != 1 || string(lines[0].text) != "hello" || lines[0].to != 6 || len(rest) != 0 {
			t.Errorf("lines %+v rest %q, want one line hello 0..6", lines, rest)
		}
	})
}

func TestFingerprint(t *testing.T) {
	sum := sha256.Sum256([]byte("first line\n"))
	if got := fingerprint([]byte("first line\nsecond")); !bytes.Equal(got, sum[:]) {
		t.Errorf("fingerprint = %x, want sha256 of the first line including \\n", got)
	}
	if got := fingerprint([]byte("no newline yet")); got != nil {
		t.Errorf("fingerprint without a complete first line = %x, want nil", got)
	}
}

func TestResumeFrom(t *testing.T) {
	fp := func(s string) []byte { sum := sha256.Sum256([]byte(s)); return sum[:] }
	idA := seal.FileID{Dev: 1, Ino: 10, Fingerprint: fp("a\n")}
	idB := seal.FileID{Dev: 1, Ino: 20, Fingerprint: fp("b\n")}
	cursorA := &seal.Segment{File: idA, From: 0, To: 500}

	tests := []struct {
		name    string
		cursor  *seal.Segment
		current *observed
		rotated []observed
		want    resume
		wantGap bool
	}{
		{name: "new chain", cursor: nil, current: &observed{name: "auth.log", id: idA, size: 900},
			want: resume{currentAt: 0}},
		{name: "same file resumes at offset", cursor: cursorA, current: &observed{name: "auth.log", id: idA, size: 900},
			want: resume{currentAt: 500}},
		{name: "rotated file finished first", cursor: cursorA,
			current: &observed{name: "auth.log", id: idB, size: 30},
			rotated: []observed{{name: "auth.log.1", id: idA, size: 700}},
			want:    resume{finish: &observed{name: "auth.log.1", id: idA, size: 700}, finishAt: 500, currentAt: 0}},
		{name: "file found nowhere", cursor: cursorA, current: &observed{name: "auth.log", id: idB, size: 30},
			want: resume{currentAt: 0}, wantGap: true},
		{name: "reused inode, different first line", cursor: cursorA,
			current: &observed{name: "auth.log", id: seal.FileID{Dev: 1, Ino: 10, Fingerprint: fp("x\n")}, size: 900},
			want:    resume{currentAt: 0}, wantGap: true},
		{name: "same file now smaller than offset", cursor: cursorA, current: &observed{name: "auth.log", id: idA, size: 100},
			want: resume{currentAt: 0}, wantGap: true},
		{name: "empty cursor fingerprint falls back to dev and inode", cursor: &seal.Segment{File: seal.FileID{Dev: 1, Ino: 10}, To: 0},
			current: &observed{name: "auth.log", id: idA, size: 900}, want: resume{currentAt: 0}},
		{name: "empty cursor fingerprint resumes mid-file", cursor: &seal.Segment{File: seal.FileID{Dev: 1, Ino: 10}, To: 40},
			current: &observed{name: "auth.log", id: idA, size: 900}, want: resume{currentAt: 40}},
		{name: "rotated file now smaller than offset", cursor: cursorA,
			current: &observed{name: "auth.log", id: idB, size: 30},
			rotated: []observed{{name: "auth.log.1", id: idA, size: 100}},
			want:    resume{currentAt: 0}, wantGap: true},
		{name: "path missing, rotated file finished", cursor: cursorA, current: nil,
			rotated: []observed{{name: "auth.log.1", id: idA, size: 700}},
			want:    resume{finish: &observed{name: "auth.log.1", id: idA, size: 700}, finishAt: 500}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resumeFrom(tt.cursor, tt.current, tt.rotated)
			if (got.gap != "") != tt.wantGap {
				t.Errorf("gap = %q, want a gap: %v", got.gap, tt.wantGap)
			}
			got.gap = ""
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("resume = %+v, want %+v", got, tt.want)
			}
		})
	}
}
