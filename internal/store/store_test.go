package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/event"
	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/verify"
)

var ctx = context.Background()

func open(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustPut(t *testing.T, s *Store, data []byte) cid.Cid {
	t.Helper()
	c, err := s.Put(ctx, data)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return c
}

func TestPutGet(t *testing.T) {
	s := open(t, t.TempDir())
	data := []byte(`{"hello":"world"}`)
	c := mustPut(t, s, data)
	want, err := seal.CID(data)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Equals(want) {
		t.Errorf("Put returned %s, want %s", c, want)
	}
	got, err := s.Get(ctx, c)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("Get = %q, want %q", got, data)
	}
	if again := mustPut(t, s, data); !again.Equals(c) {
		t.Errorf("second Put returned %s, want %s", again, c)
	}
}

func TestGetMissing(t *testing.T) {
	s := open(t, t.TempDir())
	c, err := seal.CID([]byte("never stored"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, c); !errors.Is(err, verify.ErrMissingBlock) {
		t.Errorf("Get = %v, want %v", err, verify.ErrMissingBlock)
	}
}

func TestReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := mustPut(t, s, []byte("kept"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir)
	if got, err := s.Get(ctx, c); err != nil || string(got) != "kept" {
		t.Errorf("after reopen Get = %q, %v", got, err)
	}
	if pinned, err := s.Pinned(ctx, c); err != nil || !pinned {
		t.Errorf("after reopen Pinned = %v, %v", pinned, err)
	}
}

func TestPins(t *testing.T) {
	s := open(t, t.TempDir())
	c := mustPut(t, s, []byte("pinned"))
	if pinned, err := s.Pinned(ctx, c); err != nil || !pinned {
		t.Fatalf("Pinned after Put = %v, %v; want true", pinned, err)
	}
	if err := s.Unpin(ctx, c); err != nil {
		t.Fatal(err)
	}
	if pinned, err := s.Pinned(ctx, c); err != nil || pinned {
		t.Errorf("Pinned after Unpin = %v, %v; want false", pinned, err)
	}
	if _, err := s.Get(ctx, c); err != nil {
		t.Errorf("unpinned block no longer readable: %v", err)
	}
}

func TestBlockKey(t *testing.T) {
	seen := map[string]cid.Cid{}
	for i := range 200 {
		c, err := seal.CID([]byte(fmt.Sprint("block ", i)))
		if err != nil {
			t.Fatal(err)
		}
		k := blockKey(c)
		if k == "" || strings.Trim(k, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
			t.Fatalf("key %q is not plain base32, so not a safe file name", k)
		}
		if other, ok := seen[k]; ok {
			t.Fatalf("%s and %s share key %s", other, c, k)
		}
		seen[k] = c
	}

	dagJSON, err := seal.CID([]byte("same bytes"))
	if err != nil {
		t.Fatal(err)
	}
	raw := cid.NewCidV1(cid.Raw, dagJSON.Hash())
	if blockKey(dagJSON) == blockKey(raw) {
		t.Error("same hash under another codec maps to the same key")
	}
}

func chain(t *testing.T, s *Store, n int) (cid.Cid, []cid.Cid, peer.ID) {
	t.Helper()
	key, err := crypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var cids []cid.Cid
	prev := cid.Undef
	t0 := time.Date(2026, 11, 25, 17, 0, 0, 0, time.UTC)
	for seq := range n {
		b, err := seal.Sign(seal.Batch{
			V: seal.Version, Seq: int64(seq), Prev: prev, TSStart: t0, TSEnd: t0,
			Events: []event.Event{{TS: t0, Host: "web-1", Source: "auth", Action: "unparsed", Raw: fmt.Sprint("line ", seq)}},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		data, err := seal.Encode(b)
		if err != nil {
			t.Fatal(err)
		}
		prev = mustPut(t, s, data)
		cids = append(cids, prev)
	}
	return prev, cids, id
}

func blockFile(t *testing.T, dir string, c cid.Cid) string {
	t.Helper()
	name := blockKey(c)
	var found string
	err := filepath.WalkDir(filepath.Join(dir, "blocks"), func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == name {
			found = path
		}
		return err
	})
	if err != nil || found == "" {
		t.Fatalf("no file for %s in %s (%v)", c, dir, err)
	}
	return found
}

func TestStoreAsVerifyFetch(t *testing.T) {
	t.Run("intact chain verifies", func(t *testing.T) {
		s := open(t, t.TempDir())
		head, _, id := chain(t, s, 3)
		if sum, err := verify.Walk(ctx, s.Get, head, id, nil); err != nil || sum.Count != 3 {
			t.Errorf("Walk = %+v, %v; want 3 batches", sum, err)
		}
	})
	t.Run("block file deleted on disk", func(t *testing.T) {
		dir := t.TempDir()
		s := open(t, dir)
		head, cids, id := chain(t, s, 3)
		if err := os.Remove(blockFile(t, dir, cids[1])); err != nil {
			t.Fatal(err)
		}
		if _, err := verify.Walk(ctx, s.Get, head, id, nil); !errors.Is(err, verify.ErrMissingBlock) {
			t.Errorf("Walk = %v, want %v", err, verify.ErrMissingBlock)
		}
	})
	t.Run("block file edited in place", func(t *testing.T) {
		dir := t.TempDir()
		s := open(t, dir)
		head, cids, id := chain(t, s, 3)
		path := blockFile(t, dir, cids[1])
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, bytes.Replace(data, []byte("line 1"), []byte("line X"), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := verify.Walk(ctx, s.Get, head, id, nil); !errors.Is(err, verify.ErrCIDMismatch) {
			t.Errorf("Walk = %v, want %v", err, verify.ErrCIDMismatch)
		}
	})
}

func TestPutLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	for i := range 20 {
		mustPut(t, s, []byte(fmt.Sprint("block ", i)))
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), ".tmp-") {
			t.Errorf("temp file left behind: %s", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
