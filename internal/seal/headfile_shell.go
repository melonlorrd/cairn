package seal

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

var (
	ErrNoHeadFile = errors.New("no head file")
	ErrHeadExists = errors.New("head file already exists")
)

const headFileName = "head"

func ReadHeadFile(dir string) (HeadRef, error) {
	path := filepath.Join(dir, headFileName)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return HeadRef{}, fmt.Errorf("%w: %s", ErrNoHeadFile, path)
	}
	if err != nil {
		return HeadRef{}, fmt.Errorf("read head file: %w", err)
	}
	return ParseHead(data)
}

// WriteHeadFile replaces the head file atomically: after a crash it holds either the old or the
// new head, never a mix. The directory fsync makes the rename itself durable.
func WriteHeadFile(dir string, ref HeadRef) error {
	data, err := FormatHead(ref)
	if err != nil {
		return err
	}
	tmp, err := writeTemp(dir, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, headFileName)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace head file: %w", err)
	}
	return syncDir(dir)
}

// InitHeadFile writes the empty-chain head, refusing if any head file exists. Hard-linking the
// temp file into place fails if the name is taken, so "create only if absent" is one atomic step.
func InitHeadFile(dir string) error {
	data, err := FormatHead(HeadRef{Seq: -1})
	if err != nil {
		return err
	}
	tmp, err := writeTemp(dir, data)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	if err := os.Link(tmp, filepath.Join(dir, headFileName)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%w in %s", ErrHeadExists, dir)
		}
		return fmt.Errorf("create head file: %w", err)
	}
	return syncDir(dir)
}

func writeTemp(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".head-*")
	if err != nil {
		return "", fmt.Errorf("create temp head file: %w", err)
	}
	name := f.Name()
	fail := func(err error) (string, error) {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(fmt.Errorf("chmod temp head file: %w", err))
	}
	if _, err := f.Write(data); err != nil {
		return fail(fmt.Errorf("write temp head file: %w", err))
	}
	if err := f.Sync(); err != nil {
		return fail(fmt.Errorf("sync temp head file: %w", err))
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", fmt.Errorf("close temp head file: %w", err)
	}
	return name, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open state dir: %w", err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync state dir: %w", err)
	}
	return nil
}
