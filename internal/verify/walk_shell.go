package verify

import (
	"context"
	"errors"
	"fmt"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/peer"
)

var (
	ErrMissingBlock = errors.New("missing block")
	ErrStore        = errors.New("block store error")
)

// A Fetch must wrap ErrMissingBlock for an absent block, so a hole in the chain is never
// mistaken for an unreachable store.
type Fetch func(ctx context.Context, c cid.Cid) ([]byte, error)

func Walk(ctx context.Context, fetch Fetch, head cid.Cid, expected peer.ID, checkpoints []Checkpoint) (Summary, error) {
	s := Start(expected, checkpoints)
	next, linkedFrom := head, "the head"
	for {
		if err := ctx.Err(); err != nil {
			return Summary{}, fmt.Errorf("verify: %w", err)
		}
		data, err := fetch(ctx, next)
		switch {
		case errors.Is(err, ErrMissingBlock):
			return Summary{}, fmt.Errorf("block %s, linked from %s: %w", next, linkedFrom, err)
		case err != nil:
			return Summary{}, fmt.Errorf("block %s, linked from %s: %w: %w", next, linkedFrom, ErrStore, err)
		}
		var done bool
		if s, next, done, err = Step(s, next, data); err != nil {
			return Summary{}, err
		}
		if done {
			return s.Summary(), nil
		}
		linkedFrom = fmt.Sprintf("seq %d", s.lastSeq)
	}
}
