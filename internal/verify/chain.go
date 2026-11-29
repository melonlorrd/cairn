package verify

import (
	"errors"
	"fmt"
	"slices"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/seal"
)

var (
	ErrCIDMismatch  = errors.New("block does not match its CID")
	ErrSeqGap       = errors.New("seq gap")
	ErrHeadMismatch = errors.New("chain does not match checkpoint")
)

type Checkpoint struct {
	Seq int64
	CID cid.Cid
}

type State struct {
	expected    peer.ID
	checkpoints []Checkpoint
	lastSeq     int64
	summary     Summary
}

type Summary struct {
	Head    cid.Cid
	HeadSeq int64
	Genesis cid.Cid
	Count   int
	NodeID  string
}

func Start(expected peer.ID, checkpoints []Checkpoint) State {
	return State{expected: expected, checkpoints: slices.Clone(checkpoints)}
}

func (s State) Summary() Summary { return s.summary }

// Step checks one block, walking from the head towards genesis. The first call's want is the head.
// The hash is always recomputed with seal's fixed CID prefix: the store's word is never trusted, and a
// want made with any other hash function or codec can't match.
func Step(s State, want cid.Cid, data []byte) (State, cid.Cid, bool, error) {
	fail := func(err error) (State, cid.Cid, bool, error) {
		return s, cid.Undef, false, fmt.Errorf("block %s: %w", want, err)
	}

	got, err := seal.CID(data)
	if err != nil {
		return fail(err)
	}
	if !got.Equals(want) {
		return fail(fmt.Errorf("%w: bytes hash to %s", ErrCIDMismatch, got))
	}
	b, err := seal.Decode(data)
	if err != nil {
		return fail(err)
	}
	if err := CheckSig(b, s.expected); err != nil {
		return fail(err)
	}

	sum := s.summary
	if sum.Count == 0 {
		for _, cp := range s.checkpoints {
			if cp.Seq > b.Seq {
				return fail(fmt.Errorf("%w: chain ends at seq %d, checkpoint expects seq %d", ErrHeadMismatch, b.Seq, cp.Seq))
			}
		}
		sum.Head, sum.HeadSeq, sum.NodeID = want, b.Seq, b.NodeID
	} else if b.Seq != s.lastSeq-1 {
		return fail(fmt.Errorf("%w: batch %d links to seq %d, want %d", ErrSeqGap, s.lastSeq, b.Seq, s.lastSeq-1))
	}
	for _, cp := range s.checkpoints {
		if cp.Seq == b.Seq && !cp.CID.Equals(want) {
			return fail(fmt.Errorf("%w: seq %d is %s, checkpoint says %s", ErrHeadMismatch, b.Seq, want, cp.CID))
		}
	}
	sum.Count++

	s.summary = sum
	s.lastSeq = b.Seq
	if b.Seq == 0 {
		s.summary.Genesis = want
		return s, cid.Undef, true, nil
	}
	return s, b.Prev, false, nil
}
