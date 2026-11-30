package nodekey

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/verify"
)

func mustPub(t *testing.T, k crypto.PrivKey) crypto.PubKey {
	t.Helper()
	return k.GetPublic()
}

func TestCreate(t *testing.T) {
	dir := t.TempDir()
	k, err := Create(dir)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	path := filepath.Join(dir, FileName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("mode %o, want 600", mode)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Create(dir); !errors.Is(err, ErrKeyExists) {
		t.Errorf("second Create = %v, want %v", err, ErrKeyExists)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("a refused Create changed the existing key")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("Create left extra files: %d entries", len(entries))
	}

	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !loaded.Equals(k) {
		t.Error("loaded key differs from the created one")
	}
	other, err := Create(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if other.Equals(k) {
		t.Error("two Creates made the same key")
	}
}

func TestLoadRefusesLooseKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := Create(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileName)
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		_, err := Load(dir)
		if !errors.Is(err, ErrKeyPermissions) || !strings.Contains(err.Error(), "chmod 600 "+path) {
			t.Errorf("mode %o: Load = %v, want %v with the chmod hint", mode, err, ErrKeyPermissions)
		}
	}
	if _, err := Load(t.TempDir()); !errors.Is(err, ErrNoKey) {
		t.Errorf("Load without a key = %v, want %v", err, ErrNoKey)
	}
}

func TestLoadedKeySignsVerifiableBatches(t *testing.T) {
	dir := t.TempDir()
	if _, err := Create(dir); err != nil {
		t.Fatal(err)
	}
	k, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	b, err := seal.Sign(seal.Batch{V: seal.Version, Seq: 0, TSStart: t0, TSEnd: t0}, k)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := verify.CheckSig(b, id); err != nil {
		t.Errorf("CheckSig against the key's node id: %v", err)
	}
}
