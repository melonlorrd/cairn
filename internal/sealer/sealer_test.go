package sealer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/event"
	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/verify"
)

// disk is what survives a crash: the block store and the head file.
type disk struct {
	mu     sync.Mutex
	blocks map[cid.Cid][]byte
	head   seal.HeadRef
	calls  []string

	putFailures int
	wrongCID    bool
	publishErr  error
	sleeps      []time.Duration

	// crash, when set, runs at the named point of the given commit and kills the run.
	crashAt     string
	crashCommit int
	commits     int
	kill        context.CancelFunc
}

func newDisk() *disk { return &disk{blocks: map[cid.Cid][]byte{}, head: seal.HeadRef{Seq: -1}} }

func (d *disk) crash(point string) bool {
	if d.crashAt == point && d.commits == d.crashCommit && d.kill != nil {
		d.kill()
		return true
	}
	return false
}

func (d *disk) Put(_ context.Context, data []byte) (cid.Cid, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.commits++
	d.calls = append(d.calls, "put")
	if d.crash("before store") {
		return cid.Undef, errors.New("crashed")
	}
	if d.putFailures > 0 {
		d.putFailures--
		return cid.Undef, errors.New("kubo: connection refused")
	}
	c, err := seal.CID(data)
	if err != nil {
		return cid.Undef, err
	}
	d.blocks[c] = bytes.Clone(data)
	if d.crash("after store") {
		return cid.Undef, errors.New("crashed")
	}
	if d.wrongCID {
		return blockCID("something else"), nil
	}
	return c, nil
}

func (d *disk) Get(_ context.Context, c cid.Cid) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	data, ok := d.blocks[c]
	if !ok {
		return nil, fmt.Errorf("fake store: %s: %w", c, verify.ErrMissingBlock)
	}
	return bytes.Clone(data), nil
}

func (d *disk) Read() (seal.HeadRef, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.head, nil
}

func (d *disk) Write(ref seal.HeadRef) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, "write head")
	d.head = ref
	if d.crash("after head write") {
		return errors.New("crashed")
	}
	return nil
}

func (d *disk) Publish(_ context.Context, ref seal.HeadRef) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, fmt.Sprintf("publish %d", ref.Seq))
	d.crash("after publish")
	return d.publishErr
}

func (d *disk) Sleep(ctx context.Context, delay time.Duration) error {
	d.mu.Lock()
	d.sleeps = append(d.sleeps, delay)
	d.mu.Unlock()
	return ctx.Err()
}

type clock struct{ elapsed atomic.Int64 }

var t0 = time.Date(2026, 11, 25, 17, 0, 0, 0, time.UTC)

func (c *clock) now() seal.Now {
	e := c.elapsed.Load()
	return seal.Now{Wall: t0.Add(time.Duration(e)), Elapsed: e, BootID: "boot-a"}
}

func (c *clock) advance(d time.Duration) { c.elapsed.Add(int64(d)) }

func testKey(t *testing.T, seed byte) crypto.PrivKey {
	t.Helper()
	k, err := crypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func blockCID(s string) cid.Cid {
	c, err := seal.CID([]byte(s))
	if err != nil {
		panic(err)
	}
	return c
}

func testConfig() seal.Config {
	c := seal.DefaultConfig()
	c.Window, c.Idle = time.Second, 5*time.Second
	return c
}

func deps(d *disk, c *clock) Deps {
	return Deps{Blocks: d, Heads: d, Publish: d, Clock: c.now, Sleep: d.Sleep, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

var file = seal.FileID{Dev: 1, Ino: 7, Fingerprint: bytes.Repeat([]byte{1}, 32)}

func logLines(n int) []seal.Line {
	var out []seal.Line
	var off int64
	for i := range n {
		raw := fmt.Sprintf("line %02d", i)
		out = append(out, seal.Line{
			Source: "auth", File: file, From: off, To: off + int64(len(raw)) + 1,
			Event: event.Event{TS: t0, Host: "web-1", Source: "auth", Action: "unparsed", Raw: raw},
		})
		off += int64(len(raw)) + 1
	}
	return out
}

type session struct {
	t      *testing.T
	s      *Sealer
	clk    *clock
	lines  chan seal.Line
	ticks  chan time.Time
	cancel context.CancelFunc
	done   chan error
}

func start(t *testing.T, d *disk, clk *clock, key crypto.PrivKey) *session {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	d.mu.Lock()
	d.kill = cancel
	d.mu.Unlock()
	s, err := Open(ctx, testConfig(), key, deps(d, clk))
	if err != nil {
		cancel()
		t.Fatalf("Open: %v", err)
	}
	ss := &session{t: t, s: s, clk: clk, lines: make(chan seal.Line), ticks: make(chan time.Time), cancel: cancel, done: make(chan error, 1)}
	go func() { ss.done <- s.Run(ctx, ss.lines, ss.ticks) }()
	return ss
}

func (ss *session) send(l seal.Line) bool {
	select {
	case ss.lines <- l:
		return true
	case err := <-ss.done:
		ss.done <- err
		return false
	}
}

func (ss *session) tick(d time.Duration) bool {
	ss.clk.advance(d)
	select {
	case ss.ticks <- t0:
		return true
	case err := <-ss.done:
		ss.done <- err
		return false
	}
}

// The final tick lets a pending commit finish before cancelling.
func (ss *session) stop() error {
	ss.tick(0)
	ss.cancel()
	return <-ss.done
}

func resumeOffset(t *testing.T, d *disk) int64 {
	t.Helper()
	if d.head.Empty() {
		return 0
	}
	b, err := seal.Decode(d.blocks[d.head.CID])
	if err != nil {
		t.Fatal(err)
	}
	segs := b.Cursor["auth"]
	if len(segs) == 0 {
		return 0
	}
	return segs[len(segs)-1].To
}

func (ss *session) feed(all []seal.Line, from int64) bool {
	for _, l := range all {
		if l.From < from {
			continue
		}
		ss.clk.advance(400 * time.Millisecond)
		if !ss.send(l) || !ss.tick(0) {
			return false
		}
	}
	return ss.tick(2 * time.Second)
}

func chainRaws(t *testing.T, d *disk, key crypto.PrivKey) []string {
	t.Helper()
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify.Walk(context.Background(), d.Get, d.head.CID, id, nil); err != nil {
		t.Fatalf("chain does not verify: %v", err)
	}
	var batches [][]string
	for c := d.head.CID; c.Defined(); {
		b, err := seal.Decode(d.blocks[c])
		if err != nil {
			t.Fatal(err)
		}
		var raws []string
		for _, e := range b.Events {
			raws = append(raws, e.Raw)
		}
		batches = append(batches, raws)
		c = b.Prev
	}
	slices.Reverse(batches)
	return slices.Concat(batches...)
}

func wantRaws(lines []seal.Line) []string {
	var out []string
	for _, l := range lines {
		out = append(out, l.Event.Raw)
	}
	return out
}

func TestLock(t *testing.T) {
	dir := t.TempDir()
	unlock, err := Lock(dir)
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if _, err := Lock(dir); !errors.Is(err, ErrLocked) {
		t.Errorf("second Lock = %v, want %v", err, ErrLocked)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	unlock2, err := Lock(dir)
	if err != nil {
		t.Fatalf("Lock after unlock: %v", err)
	}
	_ = unlock2()
}

func TestOpenRefuses(t *testing.T) {
	key := testKey(t, 1)
	clk := &clock{}
	sealOne := func(t *testing.T, signer crypto.PrivKey) (*disk, []byte, cid.Cid) {
		t.Helper()
		b, err := seal.Sign(seal.Batch{V: seal.Version, Seq: 0, TSStart: t0, TSEnd: t0}, signer)
		if err != nil {
			t.Fatal(err)
		}
		data, err := seal.Encode(b)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := seal.CID(data)
		d := newDisk()
		d.blocks[c] = data
		d.head = seal.HeadRef{Seq: 0, CID: c}
		return d, data, c
	}
	tests := []struct {
		name  string
		setup func(t *testing.T) Deps
		want  error
	}{
		{name: "no head file", want: seal.ErrNoHeadFile, setup: func(t *testing.T) Deps {
			dd := deps(newDisk(), clk)
			dd.Heads = FileHeads{Dir: t.TempDir()}
			return dd
		}},
		{name: "head block missing", want: ErrHeadBlockMissing, setup: func(t *testing.T) Deps {
			d := newDisk()
			d.head = seal.HeadRef{Seq: 3, CID: blockCID("gone")}
			return deps(d, clk)
		}},
		{name: "another valid block stored under the head's CID", want: ErrHeadMismatch, setup: func(t *testing.T) Deps {
			d, _, c := sealOne(t, key)
			other, err := seal.Sign(seal.Batch{V: seal.Version, Seq: 0, TSStart: t0.Add(time.Hour), TSEnd: t0.Add(time.Hour)}, key)
			if err != nil {
				t.Fatal(err)
			}
			if d.blocks[c], err = seal.Encode(other); err != nil {
				t.Fatal(err)
			}
			return deps(d, clk)
		}},
		{name: "seq differs from the head file", want: ErrHeadMismatch, setup: func(t *testing.T) Deps {
			d, _, c := sealOne(t, key)
			d.head = seal.HeadRef{Seq: 1, CID: c}
			return deps(d, clk)
		}},
		{name: "head signed by another key", want: verify.ErrUnexpectedNode, setup: func(t *testing.T) Deps {
			d, _, _ := sealOne(t, testKey(t, 2))
			return deps(d, clk)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Open(context.Background(), testConfig(), key, tt.setup(t)); !errors.Is(err, tt.want) {
				t.Errorf("Open = %v, want %v", err, tt.want)
			}
		})
	}
	t.Run("corrupt head file", func(t *testing.T) {
		dir := t.TempDir()
		if err := seal.WriteHeadFile(dir, seal.HeadRef{Seq: -1}); err != nil {
			t.Fatal(err)
		}
		dd := deps(newDisk(), clk)
		dd.Heads = corruptHeads{}
		if _, err := Open(context.Background(), testConfig(), key, dd); !errors.Is(err, seal.ErrCorruptHead) {
			t.Errorf("Open = %v, want %v", err, seal.ErrCorruptHead)
		}
	})
}

type corruptHeads struct{}

func (corruptHeads) Read() (seal.HeadRef, error) {
	return seal.ParseHead([]byte("garbage"))
}
func (corruptHeads) Write(seal.HeadRef) error { return nil }

func TestOpenAndResume(t *testing.T) {
	key := testKey(t, 1)
	lines := logLines(10)

	d, clk := newDisk(), &clock{}
	ss := start(t, d, clk, key)
	ss.feed(lines[:5], 0)
	if err := ss.stop(); !errors.Is(err, context.Canceled) {
		t.Fatalf("first run ended with %v", err)
	}
	first := d.head

	d.calls = nil
	ss = start(t, d, clk, key)
	if len(d.calls) != 1 || d.calls[0] != fmt.Sprintf("publish %d", first.Seq) {
		t.Errorf("start calls %v, want the head re-published", d.calls)
	}
	ss.feed(lines, resumeOffset(t, d))
	_ = ss.stop()

	if got := chainRaws(t, d, key); !slices.Equal(got, wantRaws(lines)) {
		t.Errorf("chain holds %v, want %v", got, wantRaws(lines))
	}
}

func TestCommitOrder(t *testing.T) {
	key := testKey(t, 1)
	d, clk := newDisk(), &clock{}
	ss := start(t, d, clk, key)
	ss.feed(logLines(1), 0)
	_ = ss.stop()
	want := []string{"put", "write head", "publish 0"}
	if !slices.Equal(d.calls, want) {
		t.Errorf("calls %v, want %v", d.calls, want)
	}
}

func TestStoreRetry(t *testing.T) {
	key := testKey(t, 1)
	d, clk := newDisk(), &clock{}
	d.putFailures = 3
	ss := start(t, d, clk, key)
	ss.feed(logLines(3), 0)
	_ = ss.stop()

	if want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}; !slices.Equal(d.sleeps, want) {
		t.Errorf("backoff %v, want %v", d.sleeps, want)
	}
	if got := chainRaws(t, d, key); !slices.Equal(got, wantRaws(logLines(3))) {
		t.Errorf("chain holds %v after retries", got)
	}
}

func TestBackoffSchedule(t *testing.T) {
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30}
	for i, w := range want {
		if got := backoff(i); got != w*time.Second {
			t.Errorf("backoff(%d) = %s, want %s", i, got, w*time.Second)
		}
	}
	if got := backoff(100); got != maxBackoff {
		t.Errorf("backoff(100) = %s, want %s", got, maxBackoff)
	}
}

func TestCancelDuringBackoff(t *testing.T) {
	key := testKey(t, 1)
	d, clk := newDisk(), &clock{}
	d.putFailures = 1 << 30
	ctx, cancel := context.WithCancel(context.Background())
	dd := deps(d, clk)
	dd.Sleep = func(ctx context.Context, _ time.Duration) error {
		cancel()
		return ctx.Err()
	}
	s, err := Open(ctx, testConfig(), key, dd)
	if err != nil {
		t.Fatal(err)
	}
	lines, ticks := make(chan seal.Line), make(chan time.Time)
	go func() {
		lines <- logLines(1)[0]
		ticks <- t0 // completes only once the line is handled, so the clock moves after it
		clk.advance(2 * time.Second)
		ticks <- t0
	}()
	if err := s.Run(ctx, lines, ticks); !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, want %v", err, context.Canceled)
	}
	if d.commits != 1 {
		t.Errorf("%d store attempts, want 1: nothing may be retried after cancellation", d.commits)
	}
}

func TestStoreReturnsWrongCID(t *testing.T) {
	key := testKey(t, 1)
	d, clk := newDisk(), &clock{}
	d.wrongCID = true
	ss := start(t, d, clk, key)
	ss.feed(logLines(1), 0)
	if err := ss.stop(); !errors.Is(err, ErrStoreMismatch) {
		t.Errorf("Run = %v, want %v", err, ErrStoreMismatch)
	}
}

func TestRejectedAndBrokenLines(t *testing.T) {
	key := testKey(t, 1)
	t.Run("bad event becomes a replacement", func(t *testing.T) {
		d, clk := newDisk(), &clock{}
		lines := logLines(2)
		lines[0].Event.Raw = "user \xff root"
		ss := start(t, d, clk, key)
		ss.feed(lines, 0)
		_ = ss.stop()
		b, err := seal.Decode(d.blocks[d.head.CID])
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Events) != 2 || b.Events[0].Action != "rejected" || b.Events[1].Raw != "line 01" {
			t.Errorf("events %+v, want a replacement followed by the next line", b.Events)
		}
	})
	t.Run("broken line stops the sealer", func(t *testing.T) {
		d, clk := newDisk(), &clock{}
		bad := logLines(1)[0]
		bad.From = -1
		ss := start(t, d, clk, key)
		ss.send(bad)
		if err := ss.stop(); !errors.Is(err, seal.ErrBadLine) {
			t.Errorf("Run = %v, want %v", err, seal.ErrBadLine)
		}
	})
}

func TestPublishFailureDoesNotBlock(t *testing.T) {
	key := testKey(t, 1)
	d, clk := newDisk(), &clock{}
	d.publishErr = errors.New("ipns: timeout")
	ss := start(t, d, clk, key)
	ss.feed(logLines(10), 0)
	_ = ss.stop()

	var publishes int
	for _, c := range d.calls {
		if strings.HasPrefix(c, "publish") {
			publishes++
		}
	}
	if publishes != int(d.head.Seq)+1 {
		t.Errorf("%d publishes for %d commits; every commit should try", publishes, d.head.Seq+1)
	}
	if got := chainRaws(t, d, key); !slices.Equal(got, wantRaws(logLines(10))) {
		t.Errorf("sealing stalled behind publish failures: %v", got)
	}
}

func TestCrashPoints(t *testing.T) {
	key := testKey(t, 1)
	lines := logLines(12)
	for _, point := range []string{"before store", "after store", "after head write", "after publish"} {
		t.Run(point, func(t *testing.T) {
			d, clk := newDisk(), &clock{}
			d.crashAt, d.crashCommit = point, 2

			ss := start(t, d, clk, key)
			if ss.feed(lines, 0) {
				t.Fatalf("crash at %q never happened", point)
			}
			if err := <-ss.done; !errors.Is(err, context.Canceled) {
				t.Fatalf("crashed run ended with %v", err)
			}

			d.crashAt = ""
			ss = start(t, d, clk, key)
			ss.feed(lines, resumeOffset(t, d))
			_ = ss.stop()

			if got := chainRaws(t, d, key); !slices.Equal(got, wantRaws(lines)) {
				t.Errorf("after a crash %s the chain holds\n %v\nwant every line once, in order\n %v", point, got, wantRaws(lines))
			}
		})
	}
}

func TestCursorHandover(t *testing.T) {
	key := testKey(t, 1)
	d, clk := newDisk(), &clock{}
	s, err := Open(context.Background(), testConfig(), key, deps(d, clk))
	if err != nil {
		t.Fatal(err)
	}
	if c := s.Cursor("auth"); c != nil {
		t.Errorf("empty chain cursor %+v, want nil", c)
	}

	ss := start(t, d, clk, key)
	lines := logLines(3)
	ss.feed(lines, 0)
	_ = ss.stop()

	s, err = Open(context.Background(), testConfig(), key, deps(d, clk))
	if err != nil {
		t.Fatal(err)
	}
	c := s.Cursor("auth")
	if c == nil || c.To != lines[2].To || c.File.Ino != file.Ino {
		t.Errorf("cursor %+v, want the last segment ending at %d", c, lines[2].To)
	}
	if s.Cursor("syslog") != nil {
		t.Error("unknown source has a cursor")
	}
}

func TestCursorIsTheLastSegment(t *testing.T) {
	old := seal.Segment{File: seal.FileID{Dev: 1, Ino: 1}, From: 900, To: 1000}
	current := seal.Segment{File: seal.FileID{Dev: 1, Ino: 2}, From: 0, To: 40}
	s := &Sealer{cursor: map[string][]seal.Segment{"auth": {old, current}}}
	if got := s.Cursor("auth"); got == nil || got.File.Ino != current.File.Ino || got.From != current.From || got.To != current.To {
		t.Errorf("Cursor = %+v, want the segment of the current file %+v", got, current)
	}
}
