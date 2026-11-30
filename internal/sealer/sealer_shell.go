package sealer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/verify"
)

// Get must wrap verify.ErrMissingBlock for an absent block, so a lost head is never mistaken
// for an unreachable store.
type BlockStore interface {
	Put(ctx context.Context, data []byte) (cid.Cid, error)
	Get(ctx context.Context, c cid.Cid) ([]byte, error)
}

type HeadStore interface {
	Read() (seal.HeadRef, error)
	Write(ref seal.HeadRef) error
}

type Publisher interface {
	Publish(ctx context.Context, ref seal.HeadRef) error
}

type Deps struct {
	Blocks  BlockStore
	Heads   HeadStore
	Publish Publisher
	Clock   func() seal.Now
	Sleep   func(ctx context.Context, d time.Duration) error
	Log     *slog.Logger
}

type Sealer struct {
	d      Deps
	key    crypto.PrivKey
	b      *seal.Batcher
	cursor map[string][]seal.Segment
}

// Cursor is where a collector resumes: the last segment for source in the head batch, which Open
// has already re-hashed and signature-checked. Nil for an empty chain or an unknown source.
func (s *Sealer) Cursor(source string) *seal.Segment {
	segs := s.cursor[source]
	if len(segs) == 0 {
		return nil
	}
	last := segs[len(segs)-1]
	return &last
}

func Open(ctx context.Context, cfg seal.Config, key crypto.PrivKey, d Deps) (*Sealer, error) {
	self, err := peer.IDFromPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("node id: %w", err)
	}
	s := &Sealer{d: d, key: key}
	ref, err := d.Heads.Read()
	if err != nil {
		return nil, err
	}
	var head *seal.Head
	if !ref.Empty() {
		data, err := retry(ctx, s, "fetch head block", func() ([]byte, error) { return d.Blocks.Get(ctx, ref.CID) },
			func(err error) bool { return errors.Is(err, verify.ErrMissingBlock) })
		if errors.Is(err, verify.ErrMissingBlock) {
			return nil, fmt.Errorf("%w: %s: %w", ErrHeadBlockMissing, ref.CID, err)
		}
		if err != nil {
			return nil, err
		}
		if head, err = checkHead(ref, data, self); err != nil {
			return nil, err
		}
		s.cursor = head.Cursor
		s.publish(ctx, ref)
	}
	if s.b, err = seal.NewBatcher(cfg, head, d.Clock()); err != nil {
		return nil, err
	}
	return s, nil
}

// No lines are read while a batch is being stored: the collector blocks and unread lines wait
// in the log file, so nothing is buffered in memory.
func (s *Sealer) Run(ctx context.Context, lines <-chan seal.Line, ticks <-chan time.Time) error {
	for {
		var batch *seal.Batch
		var err error
		select {
		case <-ctx.Done():
			return ctx.Err()
		case l, ok := <-lines:
			if !ok {
				return nil
			}
			batch, err = s.b.Add(l, s.d.Clock())
			if seal.IsRejectable(err) {
				s.d.Log.Warn("sealing rejected line", "source", l.Source, "from", l.From, "reason", err)
				batch, err = s.b.AddRejected(l, err.Error(), s.d.Clock())
			}
		case <-ticks:
			batch, err = s.b.Tick(s.d.Clock())
		}
		if err != nil {
			return fmt.Errorf("sealer: %w", err)
		}
		if batch != nil {
			if err := s.commit(ctx, *batch); err != nil {
				return err
			}
		}
	}
}

// The head file write is the commit point: a crash before it leaves only an unreferenced block.
func (s *Sealer) commit(ctx context.Context, b seal.Batch) error {
	signed, err := seal.Sign(b, s.key)
	if err != nil {
		return fmt.Errorf("sealer: %w", err)
	}
	data, err := seal.Encode(signed)
	if err != nil {
		return fmt.Errorf("sealer: %w", err)
	}
	want, err := seal.CID(data)
	if err != nil {
		return fmt.Errorf("sealer: %w", err)
	}
	got, err := retry(ctx, s, "store batch", func() (cid.Cid, error) { return s.d.Blocks.Put(ctx, data) }, nil)
	if err != nil {
		return err
	}
	if !got.Equals(want) {
		return fmt.Errorf("%w: stored batch %d as %s, want %s", ErrStoreMismatch, b.Seq, got, want)
	}
	ref := seal.HeadRef{Seq: b.Seq, CID: got}
	if _, err := retry(ctx, s, "write head file", func() (struct{}, error) { return struct{}{}, s.d.Heads.Write(ref) }, nil); err != nil {
		return err
	}
	if err := s.b.Commit(got); err != nil {
		return fmt.Errorf("sealer: %w", err)
	}
	s.publish(ctx, ref)
	return nil
}

func (s *Sealer) publish(ctx context.Context, ref seal.HeadRef) {
	if err := s.d.Publish.Publish(ctx, ref); err != nil {
		s.d.Log.Warn("publishing head failed; retrying on the next commit", "seq", ref.Seq, "err", err)
	}
}

func retry[T any](ctx context.Context, s *Sealer, what string, f func() (T, error), permanent func(error) bool) (T, error) {
	for attempt := 0; ; attempt++ {
		v, err := f()
		if err == nil {
			return v, nil
		}
		if ctx.Err() != nil {
			return v, ctx.Err()
		}
		if permanent != nil && permanent(err) {
			return v, err
		}
		delay := backoff(attempt)
		s.d.Log.Warn("retrying", "op", what, "attempt", attempt+1, "delay", delay, "err", err)
		if err := s.d.Sleep(ctx, delay); err != nil {
			return v, err
		}
	}
}

type FileHeads struct{ Dir string }

func (h FileHeads) Read() (seal.HeadRef, error)  { return seal.ReadHeadFile(h.Dir) }
func (h FileHeads) Write(ref seal.HeadRef) error { return seal.WriteHeadFile(h.Dir, ref) }

func Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
