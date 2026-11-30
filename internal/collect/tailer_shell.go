package collect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"syscall"

	"melonlorrd/cairn/internal/seal"
)

const pollLimit = 1 << 20

type Source struct {
	Name    string
	Path    string
	Rotated []string
}

type Line struct {
	Source string
	File   seal.FileID
	From   int64
	To     int64
	Text   []byte
}

type openFile struct {
	f        *os.File
	id       seal.FileID
	firstLen int
	off      int64
	rest     []byte
	restAt   int64
}

type Tailer struct {
	src           Source
	maxLine       int
	log           *slog.Logger
	cur           *openFile
	missingWarned bool
}

func OpenTailer(src Source, cursor *seal.Segment, maxLine int, log *slog.Logger) (*Tailer, error) {
	t := &Tailer{src: src, maxLine: maxLine, log: log}
	current, err := observe(src.Path, maxLine)
	if err != nil {
		return nil, err
	}
	var rotated []observed
	for _, p := range src.Rotated {
		o, err := observe(p, maxLine)
		if err != nil {
			return nil, err
		}
		if o != nil {
			rotated = append(rotated, *o)
		}
	}
	r := resumeFrom(cursor, current, rotated)
	if r.gap != "" {
		log.Warn("log coverage gap", "source", src.Name, "reason", r.gap)
	}
	switch {
	case r.finish != nil:
		// The rotated file is drained and left by the normal rotation check: its inode differs
		// from whatever is at the path.
		t.cur, err = openAt(r.finish.name, r.finishAt, maxLine)
	case current != nil:
		t.cur, err = openAt(src.Path, r.currentAt, maxLine)
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (t *Tailer) Close() error {
	if t.cur == nil {
		return nil
	}
	return t.cur.f.Close()
}

// On rotation the old file is read to its end, its last partial line included, before the
// new one is opened.
func (t *Tailer) Poll() ([]Line, error) {
	if t.cur == nil {
		if opened, err := t.openPath(); err != nil || !opened {
			return nil, err
		}
	}
	// Checked before reading: after a truncate-and-regrow, reading first would emit new bytes
	// from the old offset as a bogus line. A truncate between this check and the read still
	// can, the same race copytruncate itself has.
	rotated, truncated, err := t.checkPath()
	if err != nil {
		return nil, err
	}
	switch {
	case rotated:
		// Switch only once the old file is read to its end; until then the rotation is seen
		// again on every poll.
		lines, eof, err := t.read()
		if err != nil || !eof {
			return lines, err
		}
		return t.switchFiles(lines)
	case truncated:
		lines := t.flushPartial()
		if err := t.restart(); err != nil {
			return nil, err
		}
		more, _, err := t.read()
		return append(lines, more...), err
	}
	lines, _, err := t.read()
	return lines, err
}

func (t *Tailer) switchFiles(lines []Line) ([]Line, error) {
	lines = append(lines, t.flushPartial()...)
	if err := t.cur.f.Close(); err != nil {
		return nil, fmt.Errorf("close %s: %w", t.src.Name, err)
	}
	t.cur = nil
	more, err := t.Poll()
	return append(lines, more...), err
}

func (t *Tailer) openPath() (bool, error) {
	f, err := openAt(t.src.Path, 0, t.maxLine)
	if errors.Is(err, fs.ErrNotExist) {
		if !t.missingWarned {
			t.log.Warn("log file missing; waiting for it", "source", t.src.Name, "path", t.src.Path)
			t.missingWarned = true
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	t.cur, t.missingWarned = f, false
	return true, nil
}

// read stops after pollLimit bytes, so one poll never loads an arbitrarily large backlog; eof
// reports whether the file was read to its end.
func (t *Tailer) read() (lines []Line, eof bool, err error) {
	buf := make([]byte, 64<<10)
	for total := 0; total < pollLimit; {
		n, err := t.cur.f.Read(buf)
		total += n
		if n > 0 {
			t.cur.off += int64(n)
			if t.cur.id.Fingerprint == nil {
				if err := t.cur.refreshFingerprint(t.maxLine); err != nil {
					return nil, false, err
				}
			}
			raw, rest := splitLines(append(t.cur.rest, buf[:n]...), t.cur.restAt, t.maxLine)
			for _, r := range raw {
				lines = append(lines, Line{Source: t.src.Name, File: t.cur.id, From: r.from, To: r.to, Text: bytes.Clone(r.text)})
				t.cur.restAt = r.to
			}
			t.cur.rest = bytes.Clone(rest)
		}
		if errors.Is(err, io.EOF) {
			return lines, true, nil
		}
		if err != nil {
			return nil, false, fmt.Errorf("read %s: %w", t.src.Name, err)
		}
	}
	return lines, false, nil
}

func (t *Tailer) flushPartial() []Line {
	if len(t.cur.rest) == 0 {
		return nil
	}
	l := Line{Source: t.src.Name, File: t.cur.id, From: t.cur.restAt, To: t.cur.restAt + int64(len(t.cur.rest)), Text: t.cur.rest}
	t.cur.restAt, t.cur.rest = l.To, nil
	return []Line{l}
}

// A changed inode at the path means rename rotation. The same inode but smaller than our offset,
// or with a different first line, means copytruncate (possibly already regrown past us).
func (t *Tailer) checkPath() (rotated, truncated bool, err error) {
	fi, err := os.Stat(t.src.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("stat %s: %w", t.src.Path, err)
	}
	dev, ino, err := devIno(fi)
	if err != nil {
		return false, false, err
	}
	if dev != t.cur.id.Dev || ino != t.cur.id.Ino {
		return true, false, nil
	}
	if fi.Size() < t.cur.off {
		return false, true, nil
	}
	if t.cur.id.Fingerprint == nil {
		return false, false, nil
	}
	head := make([]byte, t.cur.firstLen)
	if _, err := t.cur.f.ReadAt(head, 0); err != nil && !errors.Is(err, io.EOF) {
		return false, false, fmt.Errorf("reread first line of %s: %w", t.src.Path, err)
	}
	return false, !bytes.Equal(fingerprint(head), t.cur.id.Fingerprint), nil
}

func (t *Tailer) restart() error {
	if _, err := t.cur.f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind %s: %w", t.src.Path, err)
	}
	t.cur.off, t.cur.rest, t.cur.restAt = 0, nil, 0
	t.cur.id.Fingerprint, t.cur.firstLen = nil, 0
	return t.cur.refreshFingerprint(t.maxLine)
}

func (o *openFile) refreshFingerprint(maxLine int) error {
	fp, n, err := headFingerprint(o.f, maxLine)
	if err != nil {
		return err
	}
	o.id.Fingerprint, o.firstLen = fp, n
	return nil
}

func openAt(path string, off int64, maxLine int) (*openFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	id, err := fileID(f, maxLine)
	if err == nil {
		_, err = f.Seek(off, io.SeekStart)
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	_, firstLen, _ := headFingerprint(f, maxLine)
	return &openFile{f: f, id: id, firstLen: firstLen, off: off, restAt: off}, nil
}

func observe(path string, maxLine int) (*observed, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	id, err := fileID(f, maxLine)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	return &observed{name: path, id: id, size: fi.Size()}, nil
}

func fileID(f *os.File, maxLine int) (seal.FileID, error) {
	fi, err := f.Stat()
	if err != nil {
		return seal.FileID{}, fmt.Errorf("stat %s: %w", f.Name(), err)
	}
	fp, _, err := headFingerprint(f, maxLine)
	if err != nil {
		return seal.FileID{}, err
	}
	dev, ino, err := devIno(fi)
	if err != nil {
		return seal.FileID{}, err
	}
	return seal.FileID{Dev: dev, Ino: ino, Fingerprint: fp}, nil
}

func headFingerprint(f *os.File, maxLine int) ([]byte, int, error) {
	head := make([]byte, maxLine+1)
	n, err := f.ReadAt(head, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, fmt.Errorf("read first line of %s: %w", f.Name(), err)
	}
	fp := fingerprint(head[:n])
	if fp == nil {
		return nil, 0, nil
	}
	return fp, bytes.IndexByte(head[:n], '\n') + 1, nil
}

func devIno(fi os.FileInfo) (uint64, uint64, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("%s: no device and inode on this platform", fi.Name())
	}
	return uint64(st.Dev), uint64(st.Ino), nil
}
