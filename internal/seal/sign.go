package seal

import (
	"fmt"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// Domain-separates batch signatures from libp2p pubsub signatures made with the same key.
const sigPrefix = "cairn-batch-v1:"

func SigningPayload(b Batch) ([]byte, error) {
	unsigned, err := EncodeUnsigned(b)
	if err != nil {
		return nil, err
	}
	c, err := CID(unsigned)
	if err != nil {
		return nil, err
	}
	return append([]byte(sigPrefix), c.Bytes()...), nil
}

func Sign(b Batch, key crypto.PrivKey) (Batch, error) {
	if key.Type() != crypto.Ed25519 {
		return Batch{}, fmt.Errorf("sign batch %d: key type %s, want Ed25519", b.Seq, key.Type())
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		return Batch{}, fmt.Errorf("sign batch %d: %w", b.Seq, err)
	}
	b.NodeID = id.String()
	payload, err := SigningPayload(b)
	if err != nil {
		return Batch{}, fmt.Errorf("sign batch %d: %w", b.Seq, err)
	}
	if b.Sig, err = key.Sign(payload); err != nil {
		return Batch{}, fmt.Errorf("sign batch %d: %w", b.Seq, err)
	}
	return b, nil
}
