package verify

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multihash"

	"melonlorrd/cairn/internal/event"
	"melonlorrd/cairn/internal/seal"
)

type block struct {
	cid  cid.Cid
	data []byte
}

type chainHooks struct {
	afterSign   func(i int, b *seal.Batch)
	afterEncode func(i int, data []byte) []byte
}

// buildChain seals one batch per entry in seqs, in order, each linked to the block before it.
// The hooks let a case tamper with a batch while every later batch still links to it properly.
func buildChain(t *testing.T, key crypto.PrivKey, seqs []int64, h chainHooks) []block {
	t.Helper()
	var blocks []block
	prev := cid.Undef
	for i, seq := range seqs {
		start := time.Date(2026, 11, 25, 17, 0, 0, 0, time.UTC).Add(time.Duration(seq) * 10 * time.Second)
		b, err := seal.Sign(seal.Batch{
			V:       seal.Version,
			Seq:     seq,
			Prev:    prev,
			TSStart: start,
			TSEnd:   start.Add(10 * time.Second),
			Events: []event.Event{{
				TS:     start.Add(time.Second),
				Host:   "web-1",
				Source: "auth",
				Action: "ssh_fail",
				Raw:    fmt.Sprintf("Failed password for root, batch %d", seq),
			}},
		}, key)
		if err != nil {
			t.Fatalf("sign batch %d: %v", seq, err)
		}
		if h.afterSign != nil {
			h.afterSign(i, &b)
		}
		data, err := seal.Encode(b)
		if err != nil {
			t.Fatalf("encode batch %d: %v", seq, err)
		}
		if h.afterEncode != nil {
			data = h.afterEncode(i, data)
		}
		c, err := seal.CID(data)
		if err != nil {
			t.Fatal(err)
		}
		blocks = append(blocks, block{cid: c, data: data})
		prev = c
	}
	return blocks
}

func store(blocks []block) map[cid.Cid][]byte {
	m := make(map[cid.Cid][]byte, len(blocks))
	for _, b := range blocks {
		m[b.cid] = b.data
	}
	return m
}

func head(blocks []block) cid.Cid { return blocks[len(blocks)-1].cid }

var errNotInStore = errors.New("test store: block not found")

func walk(t *testing.T, blocks map[cid.Cid][]byte, from cid.Cid, expected peer.ID, cps []Checkpoint) (Summary, error) {
	t.Helper()
	s := Start(expected, cps)
	next := from
	for range 1000 {
		data, ok := blocks[next]
		if !ok {
			return Summary{}, errNotInStore
		}
		var done bool
		var err error
		if s, next, done, err = Step(s, next, data); err != nil {
			return Summary{}, err
		}
		if done {
			return s.Summary(), nil
		}
	}
	t.Fatal("walk did not reach genesis")
	return Summary{}, nil
}

func TestWalkAcceptsValidChain(t *testing.T) {
	key, id := testKey(t, 1)
	tests := []struct {
		name string
		seqs []int64
		cps  func([]block) []Checkpoint
	}{
		{name: "five batches", seqs: []int64{0, 1, 2, 3, 4}},
		{name: "genesis only", seqs: []int64{0}},
		{name: "matching checkpoints", seqs: []int64{0, 1, 2, 3, 4}, cps: func(bs []block) []Checkpoint {
			return []Checkpoint{{Seq: 2, CID: bs[2].cid}, {Seq: 4, CID: bs[4].cid}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blocks := buildChain(t, key, tt.seqs, chainHooks{})
			var cps []Checkpoint
			if tt.cps != nil {
				cps = tt.cps(blocks)
			}
			got, err := walk(t, store(blocks), head(blocks), id, cps)
			if err != nil {
				t.Fatalf("walk: %v", err)
			}
			want := Summary{
				Head:    head(blocks),
				HeadSeq: tt.seqs[len(tt.seqs)-1],
				Genesis: blocks[0].cid,
				Count:   len(tt.seqs),
				NodeID:  id.String(),
			}
			if got != want {
				t.Errorf("summary = %+v, want %+v", got, want)
			}
		})
	}
}

func TestWalkRejects(t *testing.T) {
	keyA, idA := testKey(t, 1)
	keyB, _ := testKey(t, 2)
	linear := []int64{0, 1, 2, 3, 4}

	tests := []struct {
		name  string
		setup func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint)
		want  error
	}{
		{name: "edit: flipped byte, CID kept", want: ErrCIDMismatch, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyA, linear, chainHooks{})
			m := store(blocks)
			m[blocks[2].cid] = bytes.Replace(blocks[2].data, []byte("batch 2"), []byte("batch X"), 1)
			return m, head(blocks), nil
		}},
		{name: "edit: re-signed with real key, CID kept", want: ErrCIDMismatch, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyA, linear, chainHooks{})
			b, err := seal.Decode(blocks[2].data)
			if err != nil {
				t.Fatal(err)
			}
			b.Events[0].Raw = "nothing happened"
			if b, err = seal.Sign(b, keyA); err != nil {
				t.Fatal(err)
			}
			data, err := seal.Encode(b)
			if err != nil {
				t.Fatal(err)
			}
			m := store(blocks)
			m[blocks[2].cid] = data
			return m, head(blocks), nil
		}},
		{name: "head CID uses another hash function", want: ErrCIDMismatch, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyA, linear, chainHooks{})
			weak, err := cid.Prefix{Version: 1, Codec: cid.DagJSON, MhType: multihash.SHA1, MhLength: -1}.Sum(blocks[4].data)
			if err != nil {
				t.Fatal(err)
			}
			m := store(blocks)
			m[weak] = blocks[4].data
			return m, weak, nil
		}},
		{name: "seq gap", want: ErrSeqGap, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyA, []int64{0, 1, 2, 4, 5}, chainHooks{})
			return store(blocks), head(blocks), nil
		}},
		{name: "seq regression", want: ErrSeqGap, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyA, []int64{0, 1, 2, 3, 3}, chainHooks{})
			return store(blocks), head(blocks), nil
		}},
		{name: "reorder: batches 2 and 3 swapped, re-signed and relinked", want: ErrSeqGap, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyA, []int64{0, 1, 3, 2, 4}, chainHooks{})
			return store(blocks), head(blocks), nil
		}},
		{name: "bad signature in a middle batch", want: ErrBadSig, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyA, linear, chainHooks{afterSign: func(i int, b *seal.Batch) {
				if i == 2 {
					b.Sig[0] ^= 0x01
				}
			}})
			return store(blocks), head(blocks), nil
		}},
		{name: "forged chain signed by another key", want: ErrUnexpectedNode, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyB, linear, chainHooks{})
			return store(blocks), head(blocks), nil
		}},
		{name: "non-canonical encoding", want: seal.ErrNonCanonical, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyA, linear, chainHooks{afterEncode: func(i int, data []byte) []byte {
				if i == 2 {
					return append(data, ' ')
				}
				return data
			}})
			return store(blocks), head(blocks), nil
		}},
		{name: "checkpoint CID differs", want: ErrHeadMismatch, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyA, linear, chainHooks{})
			return store(blocks), head(blocks), []Checkpoint{{Seq: 2, CID: someCID(t, "a different batch 2")}}
		}},
		{name: "truncated: checkpoint beyond head", want: ErrHeadMismatch, setup: func(t *testing.T) (map[cid.Cid][]byte, cid.Cid, []Checkpoint) {
			blocks := buildChain(t, keyA, linear, chainHooks{})
			return store(blocks), head(blocks), []Checkpoint{{Seq: 5, CID: someCID(t, "batch 5")}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, from, cps := tt.setup(t)
			if _, err := walk(t, m, from, idA, cps); !errors.Is(err, tt.want) {
				t.Errorf("walk error = %v, want %v", err, tt.want)
			}
		})
	}
}
