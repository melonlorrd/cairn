package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ipfs/go-cid"

	"melonlorrd/cairn/internal/atomicfile"
	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/verify"
)

type Store struct {
	blocks string
	pins   string
}

func Open(dir string) (*Store, error) {
	s := &Store{blocks: filepath.Join(dir, "blocks"), pins: filepath.Join(dir, "pins")}
	for _, d := range []string{s.blocks, s.pins} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("open store: %w", err)
		}
	}
	return s, nil
}

func (s *Store) Close() error { return nil }

// The block is written before its pin: a crash in between leaves an unpinned orphan, never a
// pin without its block.
func (s *Store) Put(_ context.Context, data []byte) (cid.Cid, error) {
	c, err := seal.CID(data)
	if err != nil {
		return cid.Undef, err
	}
	if err := write(s.blocks, blockKey(c), data); err != nil {
		return cid.Undef, fmt.Errorf("store block %s: %w", c, err)
	}
	if err := write(s.pins, blockKey(c), nil); err != nil {
		return cid.Undef, fmt.Errorf("pin block %s: %w", c, err)
	}
	return c, nil
}

// Get doesn't re-hash: verify and the sealer's startup check do, by design.
func (s *Store) Get(_ context.Context, c cid.Cid) ([]byte, error) {
	data, err := os.ReadFile(path(s.blocks, blockKey(c)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", verify.ErrMissingBlock, c)
	}
	if err != nil {
		return nil, fmt.Errorf("read block %s: %w", c, err)
	}
	return data, nil
}

func (s *Store) Pinned(_ context.Context, c cid.Cid) (bool, error) {
	_, err := os.Stat(path(s.pins, blockKey(c)))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check pin %s: %w", c, err)
	}
	return true, nil
}

func (s *Store) Unpin(_ context.Context, c cid.Cid) error {
	key := blockKey(c)
	if err := os.Remove(path(s.pins, key)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("unpin %s: %w", c, err)
	}
	return atomicfile.SyncDir(filepath.Join(s.pins, shard(key)))
}

func path(root, key string) string { return filepath.Join(root, shard(key), key) }

// A new shard folder is only durable once its parent is fsynced too.
func write(root, key string, data []byte) error {
	dir := filepath.Join(root, shard(key))
	err := os.Mkdir(dir, 0o700)
	switch {
	case err == nil:
		if err := atomicfile.SyncDir(root); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrExist):
		return fmt.Errorf("create shard dir: %w", err)
	}
	return atomicfile.Replace(dir, key, data)
}
