package collect

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"melonlorrd/cairn/internal/seal"
)

const maxLine = 64 << 10

type logFile struct {
	t    *testing.T
	path string
}

func (f logFile) write(s string) {
	f.t.Helper()
	fh, err := os.OpenFile(f.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := fh.WriteString(s); err != nil {
		f.t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		f.t.Fatal(err)
	}
}

func setup(t *testing.T) (Source, logFile) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	return Source{Name: "auth", Path: path, Rotated: []string{path + ".1"}}, logFile{t: t, path: path}
}

func tail(t *testing.T, src Source, cursor *seal.Segment, log *slog.Logger) *Tailer {
	t.Helper()
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	tl, err := OpenTailer(src, cursor, maxLine, log)
	if err != nil {
		t.Fatalf("OpenTailer: %v", err)
	}
	t.Cleanup(func() { _ = tl.Close() })
	return tl
}

func poll(t *testing.T, tl *Tailer) []Line {
	t.Helper()
	lines, err := tl.Poll()
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	return lines
}

func texts(lines []Line) []string {
	out := []string{}
	for _, l := range lines {
		out = append(out, string(l.Text))
	}
	return out
}

func want(t *testing.T, got []Line, texts_ ...string) {
	t.Helper()
	if g := texts(got); strings.Join(g, "|") != strings.Join(texts_, "|") {
		t.Errorf("lines %q, want %q", g, texts_)
	}
}

func identity(t *testing.T, path string) seal.FileID {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	id, err := fileID(f, maxLine)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestNewChainReadsFromStart(t *testing.T) {
	src, f := setup(t)
	f.write("first line\nsecond\n")
	got := poll(t, tail(t, src, nil, nil))
	want(t, got, "first line", "second")
	if len(got) == 2 {
		if got[0].From != 0 || got[0].To != 11 || got[1].From != 11 || got[1].To != 18 {
			t.Errorf("offsets %d..%d %d..%d, want 0..11 11..18", got[0].From, got[0].To, got[1].From, got[1].To)
		}
		if got[0].Source != "auth" {
			t.Errorf("source %q, want auth", got[0].Source)
		}
		id := identity(t, src.Path)
		if got[0].File.Dev != id.Dev || got[0].File.Ino != id.Ino || !bytes.Equal(got[0].File.Fingerprint, fingerprint([]byte("first line\n"))) {
			t.Errorf("file id %+v, want dev/ino of the file and the first line's fingerprint", got[0].File)
		}
	}
}

func TestAppendsAndPartialLines(t *testing.T) {
	src, f := setup(t)
	f.write("one\n")
	tl := tail(t, src, nil, nil)
	want(t, poll(t, tl), "one")
	f.write("tw")
	want(t, poll(t, tl))
	f.write("o\nthree\n")
	got := poll(t, tl)
	want(t, got, "two", "three")
	if len(got) == 2 && (got[0].From != 4 || got[0].To != 8) {
		t.Errorf("joined line at %d..%d, want 4..8", got[0].From, got[0].To)
	}
}

func TestRenameRotation(t *testing.T) {
	src, f := setup(t)
	f.write("old 1\n")
	tl := tail(t, src, nil, nil)
	want(t, poll(t, tl), "old 1")
	oldID := identity(t, src.Path)

	f.write("old 2\nold partial")
	if err := os.Rename(src.Path, src.Rotated[0]); err != nil {
		t.Fatal(err)
	}
	f.write("new 1\n")
	got := poll(t, tl)
	want(t, got, "old 2", "old partial", "new 1")
	if len(got) == 3 {
		if got[1].File.Ino != oldID.Ino || got[2].File.Ino == oldID.Ino || got[2].From != 0 {
			t.Errorf("rotation: partial in inode %d, new line in inode %d from %d", got[1].File.Ino, got[2].File.Ino, got[2].From)
		}
	}
}

func TestCopyTruncate(t *testing.T) {
	t.Run("emptied, then new lines", func(t *testing.T) {
		src, f := setup(t)
		f.write("before 1\nbefore 2\n")
		tl := tail(t, src, nil, nil)
		before := poll(t, tl)
		if err := os.Truncate(src.Path, 0); err != nil {
			t.Fatal(err)
		}
		f.write("after\n")
		got := poll(t, tl)
		want(t, got, "after")
		if len(got) == 1 && len(before) > 0 && (got[0].From != 0 || bytes.Equal(got[0].File.Fingerprint, before[0].File.Fingerprint)) {
			t.Errorf("after truncate: from %d, same fingerprint %v; want 0 and a new fingerprint", got[0].From, bytes.Equal(got[0].File.Fingerprint, before[0].File.Fingerprint))
		}
	})
	t.Run("no first line yet, so only the size shows the truncate", func(t *testing.T) {
		src, f := setup(t)
		f.write("partial without newline")
		tl := tail(t, src, nil, nil)
		want(t, poll(t, tl))
		if err := os.Truncate(src.Path, 0); err != nil {
			t.Fatal(err)
		}
		f.write("x\n")
		got := poll(t, tl)
		want(t, got, "partial without newline", "x")
		if len(got) == 2 && got[1].From != 0 {
			t.Errorf("line after truncate from %d, want 0", got[1].From)
		}
	})
	t.Run("emptied and regrown past the old offset between polls", func(t *testing.T) {
		src, f := setup(t)
		f.write("a\n")
		tl := tail(t, src, nil, nil)
		want(t, poll(t, tl), "a")
		if err := os.Truncate(src.Path, 0); err != nil {
			t.Fatal(err)
		}
		f.write("regrown line\n")
		want(t, poll(t, tl), "regrown line")
	})
}

func TestResumeAfterCrashDuringRotation(t *testing.T) {
	src, f := setup(t)
	f.write("l1\nl2\nl3\n")
	cursor := &seal.Segment{File: identity(t, src.Path), From: 0, To: 6}
	if err := os.Rename(src.Path, src.Rotated[0]); err != nil {
		t.Fatal(err)
	}
	f.write("n1\n")
	got := poll(t, tail(t, src, cursor, nil))
	want(t, got, "l3", "n1")
	if len(got) == 2 && (got[0].From != 6 || got[1].From != 0) {
		t.Errorf("offsets %d and %d, want 6 (rest of the rotated file) and 0 (new file)", got[0].From, got[1].From)
	}
}

func TestResumeSameFile(t *testing.T) {
	src, f := setup(t)
	f.write("l1\nl2\n")
	cursor := &seal.Segment{File: identity(t, src.Path), From: 0, To: 3}
	want(t, poll(t, tail(t, src, cursor, nil)), "l2")
}

func TestResumeFileGone(t *testing.T) {
	src, f := setup(t)
	f.write("current\n")
	var logged bytes.Buffer
	cursor := &seal.Segment{File: seal.FileID{Dev: 999, Ino: 999, Fingerprint: fingerprint([]byte("x\n"))}, To: 50}
	want(t, poll(t, tail(t, src, cursor, slog.New(slog.NewTextHandler(&logged, nil)))), "current")
	if !strings.Contains(logged.String(), "level=WARN") {
		t.Errorf("no warning for the coverage gap: %q", logged.String())
	}
}

func TestPathAppearsLate(t *testing.T) {
	src, f := setup(t)
	tl := tail(t, src, nil, nil)
	want(t, poll(t, tl))
	f.write("finally\n")
	got := poll(t, tl)
	want(t, got, "finally")
	if len(got) == 1 && got[0].From != 0 {
		t.Errorf("from %d, want 0", got[0].From)
	}
}
