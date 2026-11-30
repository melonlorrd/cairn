package collect

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"melonlorrd/cairn/internal/seal"
)

type runner struct {
	t      *testing.T
	lines  chan seal.Line
	ticks  chan time.Time
	cancel context.CancelFunc
	done   chan error
}

func run(t *testing.T, src Source) *runner {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &runner{t: t, lines: make(chan seal.Line), ticks: make(chan time.Time), cancel: cancel, done: make(chan error, 1)}
	go func() {
		r.done <- Run(ctx, src, nil, r.lines, r.ticks, func() time.Time { return arrival }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(cancel)
	return r
}

func (r *runner) tick() {
	r.t.Helper()
	select {
	case r.ticks <- arrival:
	case err := <-r.done:
		r.t.Fatalf("Run ended early: %v", err)
	case <-time.After(5 * time.Second):
		r.t.Fatal("Run did not take the tick within 5s")
	}
}

func (r *runner) next() seal.Line {
	r.t.Helper()
	select {
	case l := <-r.lines:
		return l
	case err := <-r.done:
		r.t.Fatalf("Run ended early: %v", err)
	case <-time.After(5 * time.Second):
		r.t.Fatal("no line within 5s")
	}
	return seal.Line{}
}

func TestRunSendsParsedLines(t *testing.T) {
	src, f := setup(t)
	const text = "2026-11-29T15:34:22+00:00 web-1 sshd-session[9]: Failed password for root from 203.0.113.7 port 52144 ssh2"
	f.write(text + "\n")
	r := run(t, src)
	r.tick()
	l := r.next()
	id := identity(t, src.Path)
	if l.Source != "auth" || l.File.Ino != id.Ino || l.From != 0 || l.To != int64(len(text))+1 {
		t.Errorf("line source %q ino %d range %d..%d, want auth, inode %d, 0..%d", l.Source, l.File.Ino, l.From, l.To, id.Ino, len(text)+1)
	}
	e := l.Event
	if e.Action != "ssh_fail" || e.Fields["src_ip"] != "203.0.113.7" || e.Source != "auth" || !e.TS.Equal(time.Date(2026, 11, 29, 15, 34, 22, 0, time.UTC)) {
		t.Errorf("event %+v, want a parsed ssh_fail from 203.0.113.7 at the line's time", e)
	}
}

func TestRunStopsReadingWhileBlocked(t *testing.T) {
	src, f := setup(t)
	f.write("one\ntwo\nthree\n")
	r := run(t, src)
	r.tick()
	if got := string(r.next().Event.Raw); got != "one" {
		t.Fatalf("first line %q", got)
	}
	f.write("four\n")
	two, three := r.next(), r.next()
	if two.Event.Raw != "two" || three.Event.Raw != "three" {
		t.Fatalf("lines %q %q, want two three from the same poll", two.Event.Raw, three.Event.Raw)
	}
	select {
	case l := <-r.lines:
		t.Fatalf("line %q sent without a tick: Run read on while it should wait", l.Event.Raw)
	case <-time.After(100 * time.Millisecond):
	}
	r.tick()
	four := r.next()
	if four.Event.Raw != "four" || four.From != three.To {
		t.Errorf("after the next tick: %q from %d, want four from %d", four.Event.Raw, four.From, three.To)
	}
}

func TestRunCancelWhileBlocked(t *testing.T) {
	src, f := setup(t)
	f.write("one\ntwo\n")
	r := run(t, src)
	r.tick()
	_ = r.next()
	r.cancel()
	select {
	case err := <-r.done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run = %v, want %v", err, context.Canceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop after cancel")
	}
}

func TestRunReturnsReadErrors(t *testing.T) {
	src, _ := setup(t)
	if err := os.Mkdir(src.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	r := run(t, src)
	var err error
	select {
	case r.ticks <- arrival:
		select {
		case err = <-r.done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not report the read error")
		}
	case err = <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run neither took the tick nor ended")
	}
	if err == nil {
		t.Error("Run ended without an error on an unreadable log")
	}
}

func TestRunReadsTraditionalStampsAsUTC(t *testing.T) {
	src, f := setup(t)
	f.write("Nov 29 15:34:22 web-1 sshd[9]: Invalid user admin from 203.0.113.9 port 40000\n")
	r := run(t, src)
	r.tick()
	if ts := r.next().Event.TS; !ts.Equal(time.Date(2026, 11, 29, 15, 34, 22, 0, time.UTC)) {
		t.Errorf("ts = %v, want 15:34:22 UTC", ts)
	}
}
