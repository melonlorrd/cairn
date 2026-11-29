package seal

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/ipfs/go-cid"
	"github.com/ipld/go-ipld-prime/codec/dagjson"
	"github.com/ipld/go-ipld-prime/datamodel"
	"github.com/ipld/go-ipld-prime/fluent/qp"
	cidlink "github.com/ipld/go-ipld-prime/linking/cid"
	"github.com/ipld/go-ipld-prime/node/basicnode"
	"github.com/multiformats/go-multihash"

	"melonlorrd/cairn/internal/event"
)

const timeLayout = "2006-01-02T15:04:05.000000000Z"

var cidPrefix = cid.Prefix{Version: 1, Codec: cid.DagJSON, MhType: multihash.SHA2_256, MhLength: -1}

func Encode(b Batch) ([]byte, error) { return encode(b, true) }

func EncodeUnsigned(b Batch) ([]byte, error) { return encode(b, false) }

func CID(data []byte) (cid.Cid, error) {
	c, err := cidPrefix.Sum(data)
	if err != nil {
		return cid.Undef, fmt.Errorf("compute cid: %w", err)
	}
	return c, nil
}

// Decode accepts only bytes that Encode would produce for the decoded batch;
// see docs/log.md "Verify rejects non-canonical batch bytes".
func Decode(data []byte) (Batch, error) {
	nb := basicnode.Prototype.Any.NewBuilder()
	if err := dagjson.Decode(nb, bytes.NewReader(data)); err != nil {
		return Batch{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	b, err := batchFromNode(nb.Build())
	if err != nil {
		return Batch{}, err
	}
	again, err := Encode(b)
	if err != nil {
		return Batch{}, err
	}
	if !bytes.Equal(again, data) {
		return Batch{}, ErrNonCanonical
	}
	return b, nil
}

func validate(b Batch) error {
	switch {
	case b.V != Version:
		return fmt.Errorf("%w: %d", ErrVersion, b.V)
	case b.Seq < 0:
		return fmt.Errorf("%w: %d", ErrNegativeSeq, b.Seq)
	case b.Seq == 0 && b.Prev.Defined():
		return ErrGenesisWithPrev
	case b.Seq > 0 && !b.Prev.Defined():
		return fmt.Errorf("%w: seq %d", ErrMissingPrev, b.Seq)
	}
	if !utf8.ValidString(b.NodeID) {
		return fmt.Errorf("node_id: %w", ErrInvalidUTF8)
	}
	if b.TSStart.IsZero() || b.TSEnd.IsZero() {
		return fmt.Errorf("batch window: %w", ErrZeroTime)
	}
	for i, e := range b.Events {
		if err := validateEvent(e); err != nil {
			return fmt.Errorf("event %d %w", i, err)
		}
	}
	if err := validateClock(b.Clock); err != nil {
		return err
	}
	return validateCursor(b.Cursor)
}

func validateEvent(e event.Event) error {
	if e.TS.IsZero() {
		return fmt.Errorf("ts: %w", ErrZeroTime)
	}
	for name, s := range map[string]string{"host": e.Host, "source": e.Source, "action": e.Action, "raw": e.Raw} {
		if !utf8.ValidString(s) {
			return fmt.Errorf("%s: %w", name, ErrInvalidUTF8)
		}
	}
	for k, v := range e.Fields {
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return fmt.Errorf("field %q: %w", k, ErrInvalidUTF8)
		}
	}
	return nil
}

func validateClock(c Clock) error {
	switch {
	case !utf8.ValidString(c.Boot):
		return fmt.Errorf("clock boot: %w", ErrInvalidUTF8)
	case c.Boot == "" && (c.BootStart != 0 || c.BootEnd != 0):
		return fmt.Errorf("%w: boot clock values without a boot id", ErrBadClock)
	case c.BootStart < 0 || c.BootEnd < c.BootStart:
		return fmt.Errorf("%w: boot clock range %d..%d", ErrBadClock, c.BootStart, c.BootEnd)
	}
	return nil
}

func validateCursor(cursor map[string][]Segment) error {
	for src, segs := range cursor {
		switch {
		case !utf8.ValidString(src):
			return fmt.Errorf("cursor source %q: %w", src, ErrInvalidUTF8)
		case src == "":
			return fmt.Errorf("%w: empty source name", ErrBadCursor)
		case len(segs) == 0:
			return fmt.Errorf("%w: source %q has no segments", ErrBadCursor, src)
		}
		for i, sg := range segs {
			if sg.From < 0 || sg.To < sg.From {
				return fmt.Errorf("%w: source %q segment %d: range %d..%d", ErrBadCursor, src, i, sg.From, sg.To)
			}
			if n := len(sg.File.Fingerprint); n != 0 && n != sha256.Size {
				return fmt.Errorf("%w: source %q segment %d: fingerprint is %d bytes", ErrBadCursor, src, i, n)
			}
		}
	}
	return nil
}

func encode(b Batch, withSig bool) ([]byte, error) {
	if err := validate(b); err != nil {
		return nil, err
	}
	n, err := qp.BuildMap(basicnode.Prototype.Any, -1, func(ma datamodel.MapAssembler) {
		qp.MapEntry(ma, "v", qp.Int(int64(b.V)))
		qp.MapEntry(ma, "seq", qp.Int(b.Seq))
		if b.Prev.Defined() {
			qp.MapEntry(ma, "prev", qp.Link(cidlink.Link{Cid: b.Prev}))
		} else {
			qp.MapEntry(ma, "prev", qp.Null())
		}
		putString(ma, "node_id", b.NodeID)
		qp.MapEntry(ma, "ts_start", qp.String(formatTime(b.TSStart)))
		qp.MapEntry(ma, "ts_end", qp.String(formatTime(b.TSEnd)))
		qp.MapEntry(ma, "events", qp.List(int64(len(b.Events)), func(la datamodel.ListAssembler) {
			for _, e := range b.Events {
				qp.ListEntry(la, qp.Map(-1, func(ma datamodel.MapAssembler) { assembleEvent(ma, e) }))
			}
		}))
		if len(b.Cursor) > 0 {
			qp.MapEntry(ma, "cursor", qp.Map(int64(len(b.Cursor)), func(ma datamodel.MapAssembler) {
				for src, segs := range b.Cursor {
					qp.MapEntry(ma, src, qp.List(int64(len(segs)), func(la datamodel.ListAssembler) {
						for _, sg := range segs {
							qp.ListEntry(la, qp.Map(-1, func(ma datamodel.MapAssembler) { assembleSegment(ma, sg) }))
						}
					}))
				}
			}))
		}
		if b.Clock.Boot != "" {
			qp.MapEntry(ma, "clock", qp.Map(3, func(ma datamodel.MapAssembler) {
				qp.MapEntry(ma, "boot", qp.String(b.Clock.Boot))
				qp.MapEntry(ma, "boot_start", qp.Int(b.Clock.BootStart))
				qp.MapEntry(ma, "boot_end", qp.Int(b.Clock.BootEnd))
			}))
		}
		if withSig && len(b.Sig) > 0 {
			qp.MapEntry(ma, "sig", qp.Bytes(b.Sig))
		}
	})
	if err != nil {
		return nil, fmt.Errorf("build batch %d: %w", b.Seq, err)
	}
	var buf bytes.Buffer
	if err := dagjson.Encode(n, &buf); err != nil {
		return nil, fmt.Errorf("encode batch %d: %w", b.Seq, err)
	}
	return buf.Bytes(), nil
}

// IPLD integers are signed 64-bit. dev and ino are bit-cast, not range-checked, so every uint64
// round-trips exactly (overlayfs with xino may set the top bits of inode numbers).
func assembleSegment(ma datamodel.MapAssembler, sg Segment) {
	qp.MapEntry(ma, "file", qp.Map(-1, func(ma datamodel.MapAssembler) {
		qp.MapEntry(ma, "dev", qp.Int(int64(sg.File.Dev)))
		qp.MapEntry(ma, "ino", qp.Int(int64(sg.File.Ino)))
		if len(sg.File.Fingerprint) > 0 {
			qp.MapEntry(ma, "fingerprint", qp.Bytes(sg.File.Fingerprint))
		}
	}))
	qp.MapEntry(ma, "from", qp.Int(sg.From))
	qp.MapEntry(ma, "to", qp.Int(sg.To))
}

func assembleEvent(ma datamodel.MapAssembler, e event.Event) {
	qp.MapEntry(ma, "ts", qp.String(formatTime(e.TS)))
	putString(ma, "host", e.Host)
	putString(ma, "source", e.Source)
	putString(ma, "action", e.Action)
	putString(ma, "raw", e.Raw)
	if len(e.Fields) > 0 {
		qp.MapEntry(ma, "fields", qp.Map(int64(len(e.Fields)), func(ma datamodel.MapAssembler) {
			for k, v := range e.Fields {
				qp.MapEntry(ma, k, qp.String(v))
			}
		}))
	}
}

func putString(ma datamodel.MapAssembler, key, s string) {
	if s != "" {
		qp.MapEntry(ma, key, qp.String(s))
	}
}

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

func batchFromNode(n datamodel.Node) (Batch, error) {
	if n.Kind() != datamodel.Kind_Map {
		return Batch{}, fmt.Errorf("%w: batch is %s, not map", ErrMalformed, n.Kind())
	}
	var b Batch
	for it := n.MapIterator(); !it.Done(); {
		k, v, err := it.Next()
		if err != nil {
			return Batch{}, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		key, err := k.AsString()
		if err != nil {
			return Batch{}, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		if err := setBatchField(&b, key, v); err != nil {
			return Batch{}, fmt.Errorf("%w: %s: %w", ErrMalformed, key, err)
		}
	}
	return b, nil
}

func setBatchField(b *Batch, key string, v datamodel.Node) error {
	var err error
	switch key {
	case "v":
		var i int64
		if i, err = v.AsInt(); err == nil {
			b.V = int(i)
		}
	case "seq":
		b.Seq, err = v.AsInt()
	case "prev":
		b.Prev, err = asPrev(v)
	case "node_id":
		b.NodeID, err = v.AsString()
	case "ts_start":
		b.TSStart, err = asTime(v)
	case "ts_end":
		b.TSEnd, err = asTime(v)
	case "events":
		b.Events, err = asEvents(v)
	case "cursor":
		b.Cursor, err = asCursor(v)
	case "clock":
		b.Clock, err = asClock(v)
	case "sig":
		b.Sig, err = v.AsBytes()
	default:
		err = fmt.Errorf("unknown field")
	}
	return err
}

func asPrev(v datamodel.Node) (cid.Cid, error) {
	if v.IsNull() {
		return cid.Undef, nil
	}
	l, err := v.AsLink()
	if err != nil {
		return cid.Undef, err
	}
	cl, ok := l.(cidlink.Link)
	if !ok {
		return cid.Undef, fmt.Errorf("prev is not a CID link")
	}
	return cl.Cid, nil
}

func asTime(v datamodel.Node) (time.Time, error) {
	s, err := v.AsString()
	if err != nil {
		return time.Time{}, err
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func asEvents(v datamodel.Node) ([]event.Event, error) {
	if v.Kind() != datamodel.Kind_List {
		return nil, fmt.Errorf("events is %s, not list", v.Kind())
	}
	events := make([]event.Event, 0, v.Length())
	for it := v.ListIterator(); !it.Done(); {
		i, en, err := it.Next()
		if err != nil {
			return nil, err
		}
		e, err := asEvent(en)
		if err != nil {
			return nil, fmt.Errorf("event %d: %w", i, err)
		}
		events = append(events, e)
	}
	return events, nil
}

func asEvent(n datamodel.Node) (event.Event, error) {
	if n.Kind() != datamodel.Kind_Map {
		return event.Event{}, fmt.Errorf("event is %s, not map", n.Kind())
	}
	var e event.Event
	for it := n.MapIterator(); !it.Done(); {
		k, v, err := it.Next()
		if err != nil {
			return event.Event{}, err
		}
		key, err := k.AsString()
		if err != nil {
			return event.Event{}, err
		}
		switch key {
		case "ts":
			e.TS, err = asTime(v)
		case "host":
			e.Host, err = v.AsString()
		case "source":
			e.Source, err = v.AsString()
		case "action":
			e.Action, err = v.AsString()
		case "raw":
			e.Raw, err = v.AsString()
		case "fields":
			e.Fields, err = asFields(v)
		default:
			err = fmt.Errorf("unknown field")
		}
		if err != nil {
			return event.Event{}, fmt.Errorf("%s: %w", key, err)
		}
	}
	return e, nil
}

func asFields(v datamodel.Node) (map[string]string, error) {
	if v.Kind() != datamodel.Kind_Map {
		return nil, fmt.Errorf("fields is %s, not map", v.Kind())
	}
	fields := make(map[string]string, v.Length())
	for it := v.MapIterator(); !it.Done(); {
		k, fv, err := it.Next()
		if err != nil {
			return nil, err
		}
		key, err := k.AsString()
		if err != nil {
			return nil, err
		}
		if fields[key], err = fv.AsString(); err != nil {
			return nil, fmt.Errorf("%q: %w", key, err)
		}
	}
	return fields, nil
}

func asCursor(v datamodel.Node) (map[string][]Segment, error) {
	if v.Kind() != datamodel.Kind_Map {
		return nil, fmt.Errorf("cursor is %s, not map", v.Kind())
	}
	cursor := make(map[string][]Segment, v.Length())
	for it := v.MapIterator(); !it.Done(); {
		k, sv, err := it.Next()
		if err != nil {
			return nil, err
		}
		src, err := k.AsString()
		if err != nil {
			return nil, err
		}
		if sv.Kind() != datamodel.Kind_List {
			return nil, fmt.Errorf("cursor %q is %s, not list", src, sv.Kind())
		}
		segs := make([]Segment, 0, sv.Length())
		for lit := sv.ListIterator(); !lit.Done(); {
			i, segNode, err := lit.Next()
			if err != nil {
				return nil, err
			}
			sg, err := asSegment(segNode)
			if err != nil {
				return nil, fmt.Errorf("cursor %q segment %d: %w", src, i, err)
			}
			segs = append(segs, sg)
		}
		cursor[src] = segs
	}
	return cursor, nil
}

func asSegment(n datamodel.Node) (Segment, error) {
	if n.Kind() != datamodel.Kind_Map {
		return Segment{}, fmt.Errorf("segment is %s, not map", n.Kind())
	}
	var sg Segment
	for it := n.MapIterator(); !it.Done(); {
		k, v, err := it.Next()
		if err != nil {
			return Segment{}, err
		}
		key, err := k.AsString()
		if err != nil {
			return Segment{}, err
		}
		switch key {
		case "file":
			sg.File, err = asFileID(v)
		case "from":
			sg.From, err = v.AsInt()
		case "to":
			sg.To, err = v.AsInt()
		default:
			err = fmt.Errorf("unknown field")
		}
		if err != nil {
			return Segment{}, fmt.Errorf("%s: %w", key, err)
		}
	}
	return sg, nil
}

func asFileID(n datamodel.Node) (FileID, error) {
	if n.Kind() != datamodel.Kind_Map {
		return FileID{}, fmt.Errorf("file is %s, not map", n.Kind())
	}
	var f FileID
	for it := n.MapIterator(); !it.Done(); {
		k, v, err := it.Next()
		if err != nil {
			return FileID{}, err
		}
		key, err := k.AsString()
		if err != nil {
			return FileID{}, err
		}
		var i int64
		switch key {
		case "dev":
			i, err = v.AsInt()
			f.Dev = uint64(i)
		case "ino":
			i, err = v.AsInt()
			f.Ino = uint64(i)
		case "fingerprint":
			f.Fingerprint, err = v.AsBytes()
		default:
			err = fmt.Errorf("unknown field")
		}
		if err != nil {
			return FileID{}, fmt.Errorf("%s: %w", key, err)
		}
	}
	return f, nil
}

func asClock(n datamodel.Node) (Clock, error) {
	if n.Kind() != datamodel.Kind_Map {
		return Clock{}, fmt.Errorf("clock is %s, not map", n.Kind())
	}
	var c Clock
	for it := n.MapIterator(); !it.Done(); {
		k, v, err := it.Next()
		if err != nil {
			return Clock{}, err
		}
		key, err := k.AsString()
		if err != nil {
			return Clock{}, err
		}
		switch key {
		case "boot":
			c.Boot, err = v.AsString()
		case "boot_start":
			c.BootStart, err = v.AsInt()
		case "boot_end":
			c.BootEnd, err = v.AsInt()
		default:
			err = fmt.Errorf("unknown field")
		}
		if err != nil {
			return Clock{}, fmt.Errorf("%s: %w", key, err)
		}
	}
	return c, nil
}
