package nodekey

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/libp2p/go-libp2p/core/crypto"

	"melonlorrd/cairn/internal/atomicfile"
)

const FileName = "node.key"

var (
	ErrNoKey          = errors.New("no node key")
	ErrKeyExists      = errors.New("node key already exists")
	ErrKeyPermissions = errors.New("node key is readable by group or others")
)

// Linking the fully written temp file into place fails if a key exists, so an existing key is
// never overwritten and a crash never leaves a half-written one.
func Create(dir string) (crypto.PrivKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate node key: %w", err)
	}
	data, err := Encode(priv)
	if err != nil {
		return nil, err
	}
	tmp, err := atomicfile.WriteTemp(dir, data)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(tmp) }()
	path := filepath.Join(dir, FileName)
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("%w: %s", ErrKeyExists, path)
		}
		return nil, fmt.Errorf("create node key: %w", err)
	}
	if err := atomicfile.SyncDir(dir); err != nil {
		return nil, err
	}
	return Decode(data)
}

// Permissions are checked on the opened file, not the path, so the file read is the one checked.
func Load(dir string) (crypto.PrivKey, error) {
	path := filepath.Join(dir, FileName)
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s (run `cairn init`)", ErrNoKey, path)
	}
	if err != nil {
		return nil, fmt.Errorf("open node key: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat node key: %w", err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return nil, fmt.Errorf("%w: mode %o; run: chmod 600 %s", ErrKeyPermissions, mode, path)
	}
	data := make([]byte, info.Size())
	if _, err := f.ReadAt(data, 0); err != nil {
		return nil, fmt.Errorf("read node key: %w", err)
	}
	return Decode(data)
}
