package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"

	"melonlorrd/cairn/internal/event"
)

var t0 = time.Date(2026, 11, 25, 17, 0, 0, 0, time.UTC)

func at(sec float64) Now {
	d := time.Duration(sec * float64(time.Second))
	return Now{Wall: t0.Add(d), Elapsed: int64(d) + 1_000_000_000_000, BootID: "boot-a"}
}

var fileA = FileID{Dev: 1, Ino: 100, Fingerprint: fingerprint("first line of A\n")}
var fileB = FileID{Dev: 1, Ino: 200, Fingerprint: fingerprint("first line of B\n")}

func line(file FileID, from int64, raw string, ts Now) Line {
	return Line{
		Source: "auth",
		File:   file,
		From:   from,
		To:     from + int64(len(raw)) + 1,
		Event:  event.Event{TS: ts.Wall, Host: "web-1", Source: "auth", Action: "unparsed", Raw: raw},
	}
}

func blockCID(t *testing.T, s string) cid.Cid {
	t.Helper()
	c, err := cid.Prefix{Version: 1, Codec: cid.DagJSON, MhType: multihash.SHA2_256, MhLength: -1}.Sum([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newBatcher(t *testing.T, cfg Config, head *Head, now Now) *Batcher {
	t.Helper()
	b, err := NewBatcher(cfg, head, now)
	if err != nil {
		t.Fatalf("NewBatcher: %v", err)
	}
	return b
}

func mustAdd(t *testing.T, b *Batcher, l Line, now Now) *Batch {
	t.Helper()
	out, err := b.Add(l, now)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	return out
}

func mustTick(t *testing.T, b *Batcher, now Now) *Batch {
	t.Helper()
	out, err := b.Tick(now)
	if err != nil {
		t.Fatalf("Tick: %v", err)
	}
	return out
}

func mustCommit(t *testing.T, b *Batcher, c cid.Cid) {
	t.Helper()
	if err := b.Commit(c); err != nil {
		t.Fatalf("Commit: %v", err)
	}
}

func TestBatcherNewChainStartsAtGenesis(t *testing.T) {
	b := newBatcher(t, DefaultConfig(), nil, at(0))
	mustAdd(t, b, line(fileA, 0, "hello", at(1)), at(1))
	got := mustTick(t, b, at(11))
	if got == nil {
		t.Fatal("no batch after the window")
	}
	if got.Seq != 0 || got.Prev.Defined() {
		t.Errorf("first batch seq %d prev %v, want genesis", got.Seq, got.Prev)
	}
	if _, err := EncodeUnsigned(*got); err != nil {
		t.Errorf("genesis does not encode: %v", err)
	}
}

func TestBatcherWindow(t *testing.T) {
	b := newBatcher(t, DefaultConfig(), nil, at(0))
	if got := mustAdd(t, b, line(fileA, 0, "one", at(1)), at(1)); got != nil {
		t.Fatal("Add sealed a batch inside the window")
	}
	mustAdd(t, b, line(fileA, 4, "two", at(5)), at(5))
	if got := mustTick(t, b, at(10.9)); got != nil {
		t.Fatal("sealed before the window ended")
	}
	got := mustTick(t, b, at(11))
	if got == nil || len(got.Events) != 2 {
		t.Fatalf("want one batch with 2 events at the window's end, got %+v", got)
	}
	if !got.TSStart.Equal(at(1).Wall) || !got.TSEnd.Equal(at(11).Wall) {
		t.Errorf("window %s..%s, want %s..%s", got.TSStart, got.TSEnd, at(1).Wall, at(11).Wall)
	}
}

func TestBatcherSizeCap(t *testing.T) {
	// Tiny lines leave less room below the cap than signing adds, so a missing signing margin
	// always shows; large lines check the split itself.
	for _, tc := range []struct {
		name    string
		rawSize int
		lines   int
	}{{"large lines", 2000, 200}, {"tiny lines", 1, 4000}} {
		t.Run(tc.name, func(t *testing.T) { testSizeCap(t, tc.rawSize, tc.lines) })
	}
}

func testSizeCap(t *testing.T, rawSize, lines int) {
	cfg := DefaultConfig()
	cfg.MaxBytes = worstCaseEventBytes(cfg) + headroom
	key := testKey(t, 1)
	b := newBatcher(t, cfg, nil, at(0))

	var sealed []*Batch
	raw := strings.Repeat("r", rawSize)
	var from int64
	for i := range lines {
		l := line(fileA, from, fmt.Sprintf("%04d %s", i, raw), at(1))
		from = l.To
		if got := mustAdd(t, b, l, at(1)); got != nil {
			sealed = append(sealed, got)
			mustCommit(t, b, blockCID(t, fmt.Sprint(len(sealed))))
		}
	}
	if len(sealed) < 2 {
		t.Fatalf("sealed %d batches, want the cap to split the flood", len(sealed))
	}
	for i, s := range sealed {
		signed, err := Sign(*s, key)
		if err != nil {
			t.Fatal(err)
		}
		if data := mustEncode(t, signed); len(data) > cfg.MaxBytes {
			t.Errorf("batch %d is %d bytes, cap %d", i, len(data), cfg.MaxBytes)
		}
	}
	first, second := sealed[0], sealed[1]
	lastOfFirst := first.Events[len(first.Events)-1].Raw[:4]
	firstOfSecond := second.Events[0].Raw[:4]
	if fmt.Sprint(atoi(t, lastOfFirst)+1) != strings.TrimLeft(firstOfSecond, "0") {
		t.Errorf("second batch starts with line %s, want the one after %s", firstOfSecond, lastOfFirst)
	}
	if first.Cursor["auth"][0].To != second.Cursor["auth"][0].From {
		t.Errorf("cursor gap between batches: %d then %d", first.Cursor["auth"][0].To, second.Cursor["auth"][0].From)
	}
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestBatcherCommitProtocol(t *testing.T) {
	b := newBatcher(t, DefaultConfig(), nil, at(0))
	if err := b.Commit(blockCID(t, "x")); !errors.Is(err, ErrNothingToCommit) {
		t.Errorf("Commit with nothing sealed = %v, want %v", err, ErrNothingToCommit)
	}
	mustAdd(t, b, line(fileA, 0, "one", at(1)), at(1))
	first := mustTick(t, b, at(11))

	if _, err := b.Add(line(fileA, 4, "two", at(12)), at(12)); !errors.Is(err, ErrUncommitted) {
		t.Errorf("Add before Commit = %v, want %v", err, ErrUncommitted)
	}
	if _, err := b.Tick(at(12)); !errors.Is(err, ErrUncommitted) {
		t.Errorf("Tick before Commit = %v, want %v", err, ErrUncommitted)
	}

	c0 := blockCID(t, "batch 0")
	mustCommit(t, b, c0)
	mustAdd(t, b, line(fileA, 4, "two", at(12)), at(12))
	second := mustTick(t, b, at(22))
	if second.Seq != first.Seq+1 || !second.Prev.Equals(c0) {
		t.Errorf("second batch seq %d prev %v, want seq %d prev %v", second.Seq, second.Prev, first.Seq+1, c0)
	}
}

func TestBatcherCursor(t *testing.T) {
	t.Run("contiguous lines make one segment", func(t *testing.T) {
		b := newBatcher(t, DefaultConfig(), nil, at(0))
		l1 := line(fileA, 0, "one", at(1))
		l2 := line(fileA, l1.To, "two", at(2))
		mustAdd(t, b, l1, at(1))
		mustAdd(t, b, l2, at(2))
		got := mustTick(t, b, at(11))
		want := []Segment{{File: fileA, From: 0, To: l2.To}}
		if !segmentsEqual(got.Cursor["auth"], want) {
			t.Errorf("cursor %+v, want %+v", got.Cursor["auth"], want)
		}
	})
	t.Run("file change makes two segments", func(t *testing.T) {
		b := newBatcher(t, DefaultConfig(), nil, at(0))
		l1 := line(fileA, 900, "last line of old file", at(1))
		l2 := line(fileB, 0, "first line of B", at(2))
		mustAdd(t, b, l1, at(1))
		mustAdd(t, b, l2, at(2))
		got := mustTick(t, b, at(11))
		want := []Segment{{File: fileA, From: 900, To: l1.To}, {File: fileB, From: 0, To: l2.To}}
		if !segmentsEqual(got.Cursor["auth"], want) {
			t.Errorf("cursor %+v, want %+v", got.Cursor["auth"], want)
		}
	})
	t.Run("different file at a contiguous offset makes two segments", func(t *testing.T) {
		b := newBatcher(t, DefaultConfig(), nil, at(0))
		l1 := line(fileA, 0, "line in A", at(1))
		l2 := line(fileB, l1.To, "line in B at the same offset", at(2))
		mustAdd(t, b, l1, at(1))
		mustAdd(t, b, l2, at(2))
		got := mustTick(t, b, at(11))
		want := []Segment{{File: fileA, From: 0, To: l1.To}, {File: fileB, From: l1.To, To: l2.To}}
		if !segmentsEqual(got.Cursor["auth"], want) {
			t.Errorf("cursor %+v, want %+v", got.Cursor["auth"], want)
		}
	})
	t.Run("restart resumes from the head's cursor", func(t *testing.T) {
		head := &Head{Seq: 7, CID: blockCID(t, "batch 7"), Cursor: map[string][]Segment{"auth": {{File: fileA, From: 0, To: 5000}}}}
		b := newBatcher(t, DefaultConfig(), head, at(0))
		got := mustTick(t, b, at(60))
		want := []Segment{{File: fileA, From: 5000, To: 5000}}
		if got == nil || got.Seq != 8 || !got.Prev.Equals(head.CID) || !segmentsEqual(got.Cursor["auth"], want) {
			t.Errorf("first batch after restart = %+v, want seq 8 after the head with cursor %+v", got, want)
		}
	})
}

func segmentsEqual(a, b []Segment) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].From != b[i].From || a[i].To != b[i].To || a[i].File.Dev != b[i].File.Dev ||
			a[i].File.Ino != b[i].File.Ino || !bytes.Equal(a[i].File.Fingerprint, b[i].File.Fingerprint) {
			return false
		}
	}
	return true
}

func TestBatcherIdle(t *testing.T) {
	t.Run("nothing before the idle time", func(t *testing.T) {
		b := newBatcher(t, DefaultConfig(), nil, at(0))
		if got := mustTick(t, b, at(59.9)); got != nil {
			t.Errorf("idle batch before 60s: %+v", got)
		}
	})
	t.Run("empty batch at the idle time covers every known source", func(t *testing.T) {
		head := &Head{Seq: 3, CID: blockCID(t, "batch 3"), Cursor: map[string][]Segment{
			"auth":   {{File: fileA, From: 0, To: 700}},
			"syslog": {{File: fileB, From: 10, To: 90}},
		}}
		b := newBatcher(t, DefaultConfig(), head, at(0))
		got := mustTick(t, b, at(60))
		if got == nil || len(got.Events) != 0 {
			t.Fatalf("want an empty idle batch, got %+v", got)
		}
		if !segmentsEqual(got.Cursor["auth"], []Segment{{File: fileA, From: 700, To: 700}}) ||
			!segmentsEqual(got.Cursor["syslog"], []Segment{{File: fileB, From: 90, To: 90}}) {
			t.Errorf("idle cursor %+v, want empty ranges at each source's position", got.Cursor)
		}
	})
	t.Run("new chain with nothing read seals an idle genesis without cursor", func(t *testing.T) {
		b := newBatcher(t, DefaultConfig(), nil, at(0))
		got := mustTick(t, b, at(60))
		if got == nil || got.Seq != 0 || got.Cursor != nil {
			t.Errorf("want idle genesis without cursor, got %+v", got)
		}
	})
}

func TestBatcherRestartNeverClaimsDowntime(t *testing.T) {
	head := &Head{Seq: 12, CID: blockCID(t, "batch 12"), Cursor: map[string][]Segment{"auth": {{File: fileA, From: 0, To: 10}}}}
	restart := at(3 * 3600)
	b := newBatcher(t, DefaultConfig(), head, restart)
	got := mustTick(t, b, at(3*3600+60))
	if got == nil || !got.TSStart.Equal(restart.Wall) {
		t.Errorf("first idle batch after restart starts at %v, want the restart time %v", got.TSStart, restart.Wall)
	}
}

func TestBatcherWallClockJumps(t *testing.T) {
	t.Run("back: ts_end clamped, window closes on time", func(t *testing.T) {
		b := newBatcher(t, DefaultConfig(), nil, at(0))
		mustAdd(t, b, line(fileA, 0, "one", at(5)), at(5))
		jumped := at(15)
		jumped.Wall = t0.Add(-time.Hour)
		got := mustTick(t, b, jumped)
		if got == nil {
			t.Fatal("window did not close after 10s of elapsed time")
		}
		if !got.TSEnd.Equal(got.TSStart) {
			t.Errorf("ts_end %v not clamped to ts_start %v", got.TSEnd, got.TSStart)
		}
	})
	t.Run("forward: window still lasts 10s of elapsed time", func(t *testing.T) {
		b := newBatcher(t, DefaultConfig(), nil, at(0))
		mustAdd(t, b, line(fileA, 0, "one", at(5)), at(5))
		jumped := at(6)
		jumped.Wall = t0.Add(time.Hour)
		if got := mustTick(t, b, jumped); got != nil {
			t.Error("window closed early after the wall clock jumped forward")
		}
	})
}

func TestBatcherClockField(t *testing.T) {
	b := newBatcher(t, DefaultConfig(), nil, at(0))
	got := mustTick(t, b, at(60))
	want := Clock{Boot: "boot-a", BootStart: at(0).Elapsed, BootEnd: at(60).Elapsed}
	if got.Clock != want {
		t.Errorf("clock %+v, want %+v", got.Clock, want)
	}

	noBoot := func(n Now) Now { n.BootID = ""; return n }
	b = newBatcher(t, DefaultConfig(), nil, noBoot(at(0)))
	if got := mustTick(t, b, noBoot(at(60))); got.Clock != (Clock{}) {
		t.Errorf("clock %+v without a boot id, want none", got.Clock)
	}
}

func TestBatcherRejectedLineLeavesStateUnchanged(t *testing.T) {
	b := newBatcher(t, DefaultConfig(), nil, at(0))
	bad := line(fileA, 0, "user \xff root", at(1))
	if _, err := b.Add(bad, at(1)); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("Add of invalid line = %v, want %v", err, ErrInvalidUTF8)
	}
	if got := mustTick(t, b, at(11)); got != nil {
		t.Errorf("rejected line opened a window: %+v", got)
	}
}

func TestBatcherAddRejected(t *testing.T) {
	bad := line(fileA, 0, "user \xff root", at(1))
	bad.Event.Host = "web-\xff"
	sum := sha256Hex("user \xff root")

	b := newBatcher(t, DefaultConfig(), nil, at(0))
	good := line(fileA, bad.To, "fine", at(2))
	if _, err := b.AddRejected(bad, "event raw: string is not valid \xffUTF-8", at(1)); err != nil {
		t.Fatalf("AddRejected: %v", err)
	}
	mustAdd(t, b, good, at(2))
	if got := mustTick(t, b, at(10.9)); got != nil {
		t.Fatal("a rejected line changed the window timing")
	}
	got := mustTick(t, b, at(11))
	if got == nil || len(got.Events) != 2 {
		t.Fatalf("want one batch with the replacement and the next line, got %+v", got)
	}

	r := got.Events[0]
	if r.Action != "rejected" || r.Raw != "" {
		t.Errorf("replacement action %q raw %q, want rejected with no text", r.Action, r.Raw)
	}
	if r.Fields["cairn.raw_len"] != fmt.Sprint(len(bad.Event.Raw)) || r.Fields["cairn.raw_sha256"] != sum {
		t.Errorf("replacement length/hash %q/%q, want %d/%s", r.Fields["cairn.raw_len"], r.Fields["cairn.raw_sha256"], len(bad.Event.Raw), sum)
	}
	if !strings.Contains(r.Fields["cairn.rejected"], "not valid") {
		t.Errorf("replacement reason %q", r.Fields["cairn.rejected"])
	}
	if r.Host != "" || r.Source != "auth" {
		t.Errorf("invalid host should be dropped, valid source kept: host %q source %q", r.Host, r.Source)
	}
	if want := []Segment{{File: fileA, From: 0, To: good.To}}; !segmentsEqual(got.Cursor["auth"], want) {
		t.Errorf("cursor %+v, want the rejected line's bytes covered: %+v", got.Cursor["auth"], want)
	}
	if _, err := EncodeUnsigned(*got); err != nil {
		t.Errorf("batch with a replacement event does not encode: %v", err)
	}
}

func TestBatcherAddRejectedZeroTime(t *testing.T) {
	b := newBatcher(t, DefaultConfig(), nil, at(0))
	l := line(fileA, 0, "no time", at(1))
	l.Event.TS = time.Time{}
	if _, err := b.AddRejected(l, "ts: zero timestamp", at(3)); err != nil {
		t.Fatalf("AddRejected: %v", err)
	}
	got := mustTick(t, b, at(13))
	if !got.Events[0].TS.Equal(at(3).Wall) {
		t.Errorf("replacement ts %v, want the arrival time %v", got.Events[0].TS, at(3).Wall)
	}
}

func TestBatcherBrokenLine(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Line)
	}{
		{name: "empty source", mutate: func(l *Line) { l.Source = "" }},
		{name: "invalid utf8 source", mutate: func(l *Line) { l.Source = "a\xff" }},
		{name: "negative from", mutate: func(l *Line) { l.From = -1 }},
		{name: "to before from", mutate: func(l *Line) { l.To = l.From - 1 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newBatcher(t, DefaultConfig(), nil, at(0))
			l := line(fileA, 10, "x", at(1))
			tt.mutate(&l)
			if _, err := b.Add(l, at(1)); !errors.Is(err, ErrBadLine) || IsRejectable(err) {
				t.Errorf("Add = %v, want %v and not rejectable", err, ErrBadLine)
			}
			if _, err := b.AddRejected(l, "x", at(1)); !errors.Is(err, ErrBadLine) {
				t.Errorf("AddRejected = %v, want %v", err, ErrBadLine)
			}
		})
	}
}

func TestIsRejectable(t *testing.T) {
	for _, err := range []error{ErrEventTooLarge, ErrReservedField, ErrTooManyFields, ErrInvalidUTF8, ErrZeroTime} {
		if !IsRejectable(fmt.Errorf("wrapped: %w", err)) {
			t.Errorf("%v not rejectable", err)
		}
	}
	for _, err := range []error{ErrBadLine, ErrUncommitted, ErrBatchTooLarge, ErrBadCursor, errors.New("other")} {
		if IsRejectable(err) {
			t.Errorf("%v rejectable", err)
		}
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func from(src string, l Line) Line {
	l.Source = src
	l.Event.Source = src
	return l
}

func TestBatcherCarriesEverySource(t *testing.T) {
	b := newBatcher(t, DefaultConfig(), nil, at(0))
	mustAdd(t, b, from("auth", line(fileA, 0, "a1", at(1))), at(1))
	mustAdd(t, b, from("syslog", line(fileB, 0, "s1", at(1))), at(1))
	first := mustTick(t, b, at(11))
	mustCommit(t, b, blockCID(t, "batch 0"))

	mustAdd(t, b, from("syslog", line(fileB, 3, "s2", at(12))), at(12))
	second := mustTick(t, b, at(22))
	want := []Segment{{File: fileA, From: first.Cursor["auth"][0].To, To: first.Cursor["auth"][0].To}}
	if !segmentsEqual(second.Cursor["auth"], want) {
		t.Errorf("batch with only syslog lines: auth cursor %+v, want an empty range at auth's position %+v", second.Cursor["auth"], want)
	}

	t.Run("restart from a head without lines for auth still knows auth", func(t *testing.T) {
		head := &Head{Seq: second.Seq, CID: blockCID(t, "batch 1"), Cursor: second.Cursor}
		r := newBatcher(t, DefaultConfig(), head, at(100))
		idle := mustTick(t, r, at(160))
		if !segmentsEqual(idle.Cursor["auth"], want) {
			t.Errorf("after restart auth cursor %+v, want %+v", idle.Cursor["auth"], want)
		}
	})
}

func TestBatcherManySourcesStayUnderCap(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxBytes = worstCaseEventBytes(cfg) + headroom
	key := testKey(t, 1)
	b := newBatcher(t, cfg, nil, at(0))
	for i := range 50 {
		mustAdd(t, b, from(fmt.Sprintf("src-%02d", i), line(fileB, 0, "x", at(1))), at(1))
	}
	if mustTick(t, b, at(12)) == nil {
		t.Fatal("setup batch not sealed")
	}
	mustCommit(t, b, blockCID(t, "setup"))

	var sealed []*Batch
	var off int64
	for i := range 4000 {
		l := line(fileA, off, fmt.Sprintf("%04d", i), at(1))
		off = l.To
		got, err := b.Add(l, at(13))
		if errors.Is(err, ErrUncommitted) {
			mustCommit(t, b, blockCID(t, fmt.Sprint("pending ", i)))
			got, err = b.Add(l, at(13))
		}
		if err != nil {
			t.Fatalf("Add: %v", err)
		}
		if got != nil {
			sealed = append(sealed, got)
			mustCommit(t, b, blockCID(t, fmt.Sprint(len(sealed))))
		}
	}
	if len(sealed) == 0 {
		t.Fatal("no batch reached the cap")
	}
	for i, s := range sealed {
		if len(s.Cursor) != 51 {
			t.Errorf("batch %d carries %d sources, want 51", i, len(s.Cursor))
		}
		signed, err := Sign(*s, key)
		if err != nil {
			t.Fatal(err)
		}
		if data := mustEncode(t, signed); len(data) > cfg.MaxBytes {
			t.Errorf("batch %d is %d bytes, cap %d", i, len(data), cfg.MaxBytes)
		}
	}
}
