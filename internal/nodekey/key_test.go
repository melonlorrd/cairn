package nodekey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
)

func seedKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	priv := seedKey()
	data, err := Encode(priv)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("not a single PKCS#8 PEM block:\n%s", data)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("the standard library can't parse it: %v", err)
	}
	if !priv.Equal(parsed) {
		t.Error("PKCS#8 content is not the key")
	}

	k, err := Decode(data)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	raw, err := k.Raw()
	if err != nil || !bytes.Equal(raw, priv) {
		t.Errorf("decoded key differs from the original")
	}
	got, err := peer.IDFromPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.IDFromPublicKey(mustPub(t, k))
	if err != nil || got != want {
		t.Errorf("node id %s, want %s", got, want)
	}
}

func TestDecodeRejects(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	good, err := Encode(seedKey())
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(seedKey())
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string][]byte{
		"rsa key":                          pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER}),
		"valid key under another pem type": pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: edDER}),
		"garbage":                          []byte("not a key"),
		"empty":                            nil,
		"two pem blocks":                   append(bytes.Clone(good), good...),
		"corrupt pkcs8":                    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x30, 0x01}}),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(data); !errors.Is(err, ErrBadKey) {
				t.Errorf("Decode = %v, want %v", err, ErrBadKey)
			}
		})
	}
}
