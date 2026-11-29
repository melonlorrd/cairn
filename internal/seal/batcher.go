package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ipfs/go-cid"

	"melonlorrd/cairn/internal/event"
)

var (
	ErrUncommitted     = errors.New("previous batch not committed")
	ErrNothingToCommit = errors.New("no batch waiting for commit")
	ErrBatchTooLarge   = errors.New("batch exceeds the size cap")
	ErrBadHead         = errors.New("invalid head")
	ErrBadLine         = errors.New("invalid line")
)

// rejectable are the errors about an event's content. The line itself is sound, so its bytes
// can still be covered honestly by a replacement event (AddRejected).
var rejectable = []error{ErrEventTooLarge, ErrReservedField, ErrTooManyFields, ErrInvalidUTF8, ErrZeroTime}

func IsRejectable(err error) bool {
	return slices.ContainsFunc(rejectable, func(target error) bool { return errors.Is(err, target) })
}

const (
	// signingOverhead bounds what Sign adds to an unsigned batch: node_id and sig.
	signingOverhead = 256
	// clockMargin covers boot_end gaining digits between a size estimate and the seal.
	clockMargin = 32
)

// Now is one reading of the shell's clocks. Elapsed is monotonic (CLOCK_BOOTTIME on Linux) and
// times every window; Wall only labels ts_start/ts_end, so wall-clock jumps can't stretch or
// shrink a window. BootID is empty where there is no boot clock, and then no Clock is sealed.
type Now struct {
	Wall    time.Time
	Elapsed int64
	BootID  string
}

// Line is one log line as read by the collector: the byte range it occupies and its event.
type Line struct {
	Source string
	File   FileID
	From   int64
	To     int64
	Event  event.Event
}

// Head is the last committed batch, as the sealer resumes from it. A nil Head starts a new chain.
type Head struct {
	Seq    int64
	CID    cid.Cid
	Cursor map[string][]Segment
}

type position struct {
	file FileID
	off  int64
}

// Batcher decides when to seal and what goes in each batch. It does no I/O: the shell feeds it
// lines and clock readings, signs and stores what it returns, then calls Commit with the block
// CID. Until then it refuses to seal again, because the next batch's prev is that CID.
type Batcher struct {
	cfg       Config
	nextSeq   int64
	prev      cid.Cid
	pos       map[string]position
	lastEnd   Now
	awaiting  bool
	sealedEnd Now

	open       bool
	start      Now
	events     []event.Event
	eventBytes int
	segs       map[string][]Segment
}

// NewBatcher starts at now, never earlier: after a restart the downtime since the head's
// ts_end stays a visible gap instead of being covered by an idle batch.
func NewBatcher(cfg Config, head *Head, now Now) (*Batcher, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	b := &Batcher{cfg: cfg, pos: map[string]position{}, lastEnd: now}
	if head != nil {
		if head.Seq < 0 || !head.CID.Defined() {
			return nil, fmt.Errorf("%w: seq %d, cid %v", ErrBadHead, head.Seq, head.CID)
		}
		b.nextSeq, b.prev = head.Seq+1, head.CID
		for src, segs := range head.Cursor {
			if n := len(segs); n > 0 {
				b.pos[src] = position{file: segs[n-1].File, off: segs[n-1].To}
			}
		}
	}
	return b, nil
}

// Add takes one line. It returns a batch when the open window had expired or the line doesn't
// fit under the cap; the line then opens the next window. A rejected line changes nothing.
func (b *Batcher) Add(l Line, now Now) (*Batch, error) {
	if err := b.checkLine(l); err != nil {
		return nil, err
	}
	e, size, err := prepareEvent(l.Event, b.cfg)
	if err != nil {
		return nil, err
	}
	return b.add(l, e, size, now)
}

// AddRejected covers a line whose event was refused (IsRejectable) with a replacement event:
// the reason and the original text's length and sha2-256, but not the text itself.
func (b *Batcher) AddRejected(l Line, reason string, now Now) (*Batch, error) {
	if err := b.checkLine(l); err != nil {
		return nil, err
	}
	e := rejectedEvent(l.Event, reason, now.Wall)
	size, err := eventSize(e)
	if err != nil {
		return nil, err
	}
	return b.add(l, e, size, now)
}

func (b *Batcher) checkLine(l Line) error {
	if b.awaiting {
		return ErrUncommitted
	}
	if l.Source == "" || !utf8.ValidString(l.Source) || l.From < 0 || l.To < l.From {
		return fmt.Errorf("%w: source %q, bytes %d..%d", ErrBadLine, l.Source, l.From, l.To)
	}
	return nil
}

func rejectedEvent(orig event.Event, reason string, arrival time.Time) event.Event {
	ts := orig.TS
	if ts.IsZero() {
		ts = arrival
	}
	keep := func(s string) string {
		if utf8.ValidString(s) && len(s) <= maxShortString {
			return s
		}
		return ""
	}
	sum := sha256.Sum256([]byte(orig.Raw))
	return event.Event{
		TS:     ts,
		Host:   keep(orig.Host),
		Source: keep(orig.Source),
		Action: "rejected",
		Fields: map[string]string{
			reservedPrefix + "rejected":   elide(strings.ToValidUTF8(reason, "�"), maxShortString),
			reservedPrefix + "raw_len":    strconv.Itoa(len(orig.Raw)),
			reservedPrefix + "raw_sha256": hex.EncodeToString(sum[:]),
		},
	}
}

func (b *Batcher) add(l Line, e event.Event, size int, now Now) (*Batch, error) {
	var sealed *Batch
	if b.open {
		fits, err := b.fits(l, size)
		if err != nil {
			return nil, err
		}
		if b.expired(now) || !fits {
			if sealed, err = b.seal(now); err != nil {
				return nil, err
			}
		}
	}
	if !b.open {
		b.open, b.start, b.segs = true, now, map[string][]Segment{}
	}
	b.events = append(b.events, e)
	b.eventBytes += size
	b.segs[l.Source] = extend(b.segs[l.Source], l)
	b.pos[l.Source] = position{file: l.File, off: l.To}
	return sealed, nil
}

// Tick seals the open window once it has lasted cfg.Window, or an empty batch once nothing has
// been sealed for cfg.Idle.
func (b *Batcher) Tick(now Now) (*Batch, error) {
	if b.awaiting {
		return nil, ErrUncommitted
	}
	if b.open {
		if b.expired(now) {
			return b.seal(now)
		}
		return nil, nil
	}
	if now.Elapsed-b.lastEnd.Elapsed >= int64(b.cfg.Idle) {
		return b.sealIdle(now)
	}
	return nil, nil
}

// Commit records the block CID of the batch last returned, once the shell has signed, stored
// and durably saved it as the head.
func (b *Batcher) Commit(c cid.Cid) error {
	if !b.awaiting {
		return ErrNothingToCommit
	}
	if !c.Defined() {
		return fmt.Errorf("%w: undefined cid", ErrBadHead)
	}
	b.prev, b.nextSeq, b.lastEnd, b.awaiting = c, b.nextSeq+1, b.sealedEnd, false
	return nil
}

func (b *Batcher) expired(now Now) bool {
	return now.Elapsed-b.start.Elapsed >= int64(b.cfg.Window)
}

// fits reports whether the open batch plus l stays under the cap once signed. The header is
// encoded exactly (it is small); events are summed from their sizes measured on arrival.
func (b *Batcher) fits(l Line, size int) (bool, error) {
	cursor := maps.Clone(b.segs)
	cursor[l.Source] = extend(slices.Clone(cursor[l.Source]), l)
	header, err := EncodeUnsigned(b.build(b.start, b.start, nil, cursor))
	if err != nil {
		return false, err
	}
	separators := len(b.events)
	total := len(header) + clockMargin + signingOverhead + b.eventBytes + size + separators
	return total <= b.cfg.MaxBytes, nil
}

func (b *Batcher) seal(now Now) (*Batch, error) {
	batch := b.build(b.start, now, b.events, b.segs)
	if err := b.checkSize(batch); err != nil {
		return nil, err
	}
	b.awaiting, b.sealedEnd = true, now
	b.open, b.events, b.eventBytes, b.segs = false, nil, 0, nil
	return &batch, nil
}

func (b *Batcher) sealIdle(now Now) (*Batch, error) {
	var cursor map[string][]Segment
	if len(b.pos) > 0 {
		cursor = make(map[string][]Segment, len(b.pos))
		for src, p := range b.pos {
			cursor[src] = []Segment{{File: p.file, From: p.off, To: p.off}}
		}
	}
	batch := b.build(b.lastEnd, now, nil, cursor)
	if err := b.checkSize(batch); err != nil {
		return nil, err
	}
	b.awaiting, b.sealedEnd = true, now
	return &batch, nil
}

func (b *Batcher) build(start, end Now, events []event.Event, cursor map[string][]Segment) Batch {
	if len(cursor) == 0 {
		cursor = nil
	}
	tsEnd := end.Wall
	if tsEnd.Before(start.Wall) {
		tsEnd = start.Wall
	}
	var clock Clock
	if start.BootID != "" && start.BootID == end.BootID {
		clock = Clock{Boot: start.BootID, BootStart: start.Elapsed, BootEnd: end.Elapsed}
	}
	return Batch{
		V:       Version,
		Seq:     b.nextSeq,
		Prev:    b.prev,
		TSStart: start.Wall,
		TSEnd:   tsEnd,
		Events:  events,
		Cursor:  cursor,
		Clock:   clock,
	}
}

// checkSize is the exact check behind the running estimate. The estimate is an upper bound, so
// this failing means a bug, not a large batch.
func (b *Batcher) checkSize(batch Batch) error {
	data, err := EncodeUnsigned(batch)
	if err != nil {
		return err
	}
	if len(data)+signingOverhead > b.cfg.MaxBytes {
		return fmt.Errorf("%w: %d bytes before signing, cap %d", ErrBatchTooLarge, len(data), b.cfg.MaxBytes)
	}
	return nil
}

// extend adds l to a source's segments: it continues the last segment when l is the next line
// of the same file, and otherwise starts a new one (a rotation, or a gap made visible).
func extend(segs []Segment, l Line) []Segment {
	if n := len(segs); n > 0 && sameFile(segs[n-1].File, l.File) && segs[n-1].To == l.From {
		segs[n-1].To = l.To
		return segs
	}
	return append(segs, Segment{File: l.File, From: l.From, To: l.To})
}

func sameFile(a, b FileID) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && bytes.Equal(a.Fingerprint, b.Fingerprint)
}
