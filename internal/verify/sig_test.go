package verify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multihash"

	"melonlorrd/cairn/internal/event"
	"melonlorrd/cairn/internal/seal"
)

// A real RSA peer ID (an IPFS bootstrap node): a sha2-256 hash, so no public key can be extracted.
const rsaPeerID = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"

func testSeed(b byte) []byte { return bytes.Repeat([]byte{b}, ed25519.SeedSize) }

func testKey(t *testing.T, seedByte byte) (crypto.PrivKey, peer.ID) {
	t.Helper()
	k, err := crypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(testSeed(seedByte)))
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, id
}

func someCID(t *testing.T, s string) cid.Cid {
	t.Helper()
	c, err := cid.Prefix{Version: 1, Codec: cid.DagJSON, MhType: multihash.SHA2_256, MhLength: -1}.Sum([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func signedBatch(t *testing.T, key crypto.PrivKey) seal.Batch {
	t.Helper()
	b, err := seal.Sign(seal.Batch{
		V:       seal.Version,
		Seq:     5,
		Prev:    someCID(t, "batch 4"),
		TSStart: time.Date(2026, 11, 25, 17, 40, 0, 0, time.UTC),
		TSEnd:   time.Date(2026, 11, 25, 17, 40, 10, 0, time.UTC),
		Events: []event.Event{{
			TS:     time.Date(2026, 11, 25, 17, 40, 1, 0, time.UTC),
			Host:   "web-1",
			Source: "auth",
			Action: "ssh_fail",
			Raw:    "Failed password for root from 203.0.113.7",
		}},
	}, key)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return b
}

func TestCheckSigAcceptsValid(t *testing.T) {
	key, id := testKey(t, 1)
	if err := CheckSig(signedBatch(t, key), id); err != nil {
		t.Errorf("CheckSig = %v, want nil", err)
	}
}

func TestCheckSigRejects(t *testing.T) {
	keyA, idA := testKey(t, 1)
	keyB, idB := testKey(t, 2)

	secpKey, _, err := crypto.GenerateSecp256k1Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secpID, err := peer.IDFromPrivateKey(secpKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaID, err := peer.Decode(rsaPeerID)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		batch    func() seal.Batch
		expected peer.ID
		want     error
	}{
		{name: "missing sig", expected: idA, want: ErrBadSig, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			b.Sig = nil
			return b
		}},
		{name: "63-byte sig", expected: idA, want: ErrBadSig, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			b.Sig = b.Sig[:63]
			return b
		}},
		{name: "65-byte sig", expected: idA, want: ErrBadSig, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			b.Sig = append(b.Sig, 0)
			return b
		}},
		{name: "flipped bit in sig", expected: idA, want: ErrBadSig, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			b.Sig[10] ^= 0x01
			return b
		}},
		{name: "event raw edited", expected: idA, want: ErrBadSig, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			b.Events[0].Raw = "Accepted password for root from 203.0.113.7"
			return b
		}},
		{name: "seq edited", expected: idA, want: ErrBadSig, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			b.Seq = 6
			return b
		}},
		{name: "prev edited", expected: idA, want: ErrBadSig, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			b.Prev = someCID(t, "another batch 4")
			return b
		}},
		{name: "signed by B, names A", expected: idA, want: ErrBadSig, batch: func() seal.Batch {
			b := signedBatch(t, keyB)
			b.NodeID = idA.String()
			return b
		}},
		{name: "sig over bare CID", expected: idA, want: ErrBadSig, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			unsigned, err := seal.EncodeUnsigned(b)
			if err != nil {
				t.Fatal(err)
			}
			c, err := seal.CID(unsigned)
			if err != nil {
				t.Fatal(err)
			}
			b.Sig = ed25519.Sign(ed25519.NewKeyFromSeed(testSeed(1)), c.Bytes())
			return b
		}},
		{name: "unexpected node", expected: idB, want: ErrUnexpectedNode, batch: func() seal.Batch {
			return signedBatch(t, keyA)
		}},
		{name: "garbage node_id", expected: idA, want: ErrBadNodeID, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			b.NodeID = "not-a-peer-id"
			return b
		}},
		{name: "rsa node_id", expected: rsaID, want: ErrBadNodeID, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			b.NodeID = rsaPeerID
			return b
		}},
		{name: "secp256k1 node_id", expected: secpID, want: ErrBadNodeID, batch: func() seal.Batch {
			b := signedBatch(t, keyA)
			b.NodeID = secpID.String()
			return b
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := CheckSig(tt.batch(), tt.expected); !errors.Is(err, tt.want) {
				t.Errorf("CheckSig = %v, want %v", err, tt.want)
			}
		})
	}
}
