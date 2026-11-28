package verify

import (
	"errors"
	"fmt"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/seal"
)

var (
	ErrBadNodeID      = errors.New("node_id is not a valid ed25519 peer ID")
	ErrUnexpectedNode = errors.New("batch is from an unexpected node")
	ErrBadSig         = errors.New("bad signature")
)

func CheckSig(b seal.Batch, expected peer.ID) error {
	id, err := peer.Decode(b.NodeID)
	if err != nil {
		return fmt.Errorf("batch %d: %w: %w", b.Seq, ErrBadNodeID, err)
	}
	if id != expected {
		return fmt.Errorf("batch %d: %w: got %s, want %s", b.Seq, ErrUnexpectedNode, id, expected)
	}
	pub, err := id.ExtractPublicKey()
	if err != nil {
		return fmt.Errorf("batch %d: %w: %w", b.Seq, ErrBadNodeID, err)
	}
	if pub.Type() != crypto.Ed25519 {
		return fmt.Errorf("batch %d: %w: key type %s", b.Seq, ErrBadNodeID, pub.Type())
	}
	payload, err := seal.SigningPayload(b)
	if err != nil {
		return fmt.Errorf("batch %d: %w", b.Seq, err)
	}
	ok, err := pub.Verify(payload, b.Sig)
	if err != nil {
		return fmt.Errorf("batch %d: %w: %w", b.Seq, ErrBadSig, err)
	}
	if !ok {
		return fmt.Errorf("batch %d: %w", b.Seq, ErrBadSig)
	}
	return nil
}
