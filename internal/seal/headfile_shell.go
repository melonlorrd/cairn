package seal

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"melonlorrd/cairn/internal/atomicfile"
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

func WriteHeadFile(dir string, ref HeadRef) error {
	data, err := FormatHead(ref)
	if err != nil {
		return err
	}
	if err := atomicfile.Replace(dir, headFileName, data); err != nil {
		return fmt.Errorf("write head file: %w", err)
	}
	return nil
}

// Linking fails if the name is taken, so "create only if absent" is one atomic step.
func InitHeadFile(dir string) error {
	data, err := FormatHead(HeadRef{Seq: -1})
	if err != nil {
		return err
	}
	tmp, err := atomicfile.WriteTemp(dir, data)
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
	return atomicfile.SyncDir(dir)
}
