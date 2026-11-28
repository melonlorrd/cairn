package seal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func testSeed(b byte) []byte { return bytes.Repeat([]byte{b}, ed25519.SeedSize) }

func testKey(t *testing.T, seedByte byte) crypto.PrivKey {
	t.Helper()
	k, err := crypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(testSeed(seedByte)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSigningPayloadMatchesStdlib(t *testing.T) {
	signed, err := Sign(goldenBatch(t), testKey(t, 1))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	unsigned, err := EncodeUnsigned(signed)
	if err != nil {
		t.Fatal(err)
	}
	c, err := CID(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte("cairn-batch-v1:"), c.Bytes()...)

	payload, err := SigningPayload(signed)
	if err != nil {
		t.Fatalf("SigningPayload: %v", err)
	}
	if !bytes.Equal(payload, want) {
		t.Errorf("payload = %x, want %x", payload, want)
	}
	if stdSig := ed25519.Sign(ed25519.NewKeyFromSeed(testSeed(1)), want); !bytes.Equal(signed.Sig, stdSig) {
		t.Errorf("sig = %x, want stdlib ed25519 sig %x", signed.Sig, stdSig)
	}
}

func TestSignSetsNodeIDFromKey(t *testing.T) {
	key := testKey(t, 1)
	b := goldenBatch(t)
	b.NodeID = "12D3KooWSomebodyElse"
	signed, err := Sign(b, key)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if signed.NodeID != id.String() {
		t.Errorf("NodeID = %q, want %q", signed.NodeID, id)
	}
	if b.NodeID != "12D3KooWSomebodyElse" {
		t.Errorf("Sign modified its input: NodeID = %q", b.NodeID)
	}
}

func TestSignRejectsNonEd25519Key(t *testing.T) {
	key, _, err := crypto.GenerateSecp256k1Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(goldenBatch(t), key); err == nil {
		t.Error("Sign with secp256k1 key succeeded, want error")
	}
}
