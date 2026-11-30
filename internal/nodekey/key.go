package nodekey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/libp2p/go-libp2p/core/crypto"
)

var ErrBadKey = errors.New("invalid node key")

const pemType = "PRIVATE KEY"

// PKCS#8 PEM so the key is readable by openssl, the Go standard library and Kubo's key import;
// it becomes a libp2p key only in memory.
func Encode(k ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("encode node key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}), nil
}

func Decode(data []byte) (crypto.PrivKey, error) {
	block, rest := pem.Decode(data)
	switch {
	case block == nil:
		return nil, fmt.Errorf("%w: no PEM block", ErrBadKey)
	case block.Type != pemType:
		return nil, fmt.Errorf("%w: PEM type %q, want %q", ErrBadKey, block.Type, pemType)
	case len(bytes.TrimSpace(rest)) != 0:
		return nil, fmt.Errorf("%w: data after the key", ErrBadKey)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadKey, err)
	}
	ed, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: %T, want an ed25519 key", ErrBadKey, parsed)
	}
	k, err := crypto.UnmarshalEd25519PrivateKey(ed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadKey, err)
	}
	return k, nil
}
