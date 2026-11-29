package sealer

import (
	"errors"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/verify"
)

var (
	ErrHeadMismatch     = errors.New("head file does not match the stored head batch")
	ErrHeadBlockMissing = errors.New("head block missing from the store")
	ErrStoreMismatch    = errors.New("store returned a different CID than the block's")
	ErrLocked           = errors.New("state directory is locked by another sealer")
)

const (
	firstBackoff = time.Second
	maxBackoff   = 30 * time.Second
)

// The store is never trusted: the head block is re-hashed against the head file's CID.
func checkHead(ref seal.HeadRef, data []byte, self peer.ID) (*seal.Head, error) {
	got, err := seal.CID(data)
	if err != nil {
		return nil, err
	}
	if !got.Equals(ref.CID) {
		return nil, fmt.Errorf("%w: block hashes to %s, head file says %s", ErrHeadMismatch, got, ref.CID)
	}
	b, err := seal.Decode(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHeadMismatch, err)
	}
	if b.Seq != ref.Seq {
		return nil, fmt.Errorf("%w: block is seq %d, head file says %d", ErrHeadMismatch, b.Seq, ref.Seq)
	}
	if err := verify.CheckSig(b, self); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHeadMismatch, err)
	}
	return &seal.Head{Seq: b.Seq, CID: ref.CID, Cursor: b.Cursor}, nil
}

func backoff(attempt int) time.Duration {
	if attempt >= 5 {
		return maxBackoff
	}
	return min(firstBackoff<<attempt, maxBackoff)
}
