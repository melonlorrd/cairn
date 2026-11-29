// Command export writes a small sealed chain, as stored and read back by the store, one file per
// block, so checks.store-interop can prove stock kubo reads exactly what Cairn stores.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/crypto"

	"melonlorrd/cairn/internal/event"
	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/store"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: export <out dir>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "export:", err)
		os.Exit(1)
	}
}

func run(out string) error {
	ctx := context.Background()
	key, err := crypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)))
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "cairn-export-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	s, err := store.Open(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}

	t0 := time.Date(2026, 11, 25, 17, 0, 0, 0, time.UTC)
	prev := cid.Undef
	for seq := range 5 {
		b, err := seal.Sign(seal.Batch{
			V: seal.Version, Seq: int64(seq), Prev: prev,
			TSStart: t0.Add(time.Duration(seq) * 10 * time.Second), TSEnd: t0.Add(time.Duration(seq+1) * 10 * time.Second),
			Events: []event.Event{{TS: t0, Host: "web-1", Source: "auth", Action: "unparsed", Raw: fmt.Sprint("line ", seq)}},
		}, key)
		if err != nil {
			return err
		}
		data, err := seal.Encode(b)
		if err != nil {
			return err
		}
		if prev, err = s.Put(ctx, data); err != nil {
			return err
		}
		stored, err := s.Get(ctx, prev)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, prev.String()+".dag-json"), stored, 0o644); err != nil {
			return err
		}
	}
	fmt.Println(prev)
	return s.Close()
}
