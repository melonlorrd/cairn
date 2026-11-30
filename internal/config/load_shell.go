package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

const DefaultPath = "/etc/cairn/cairn.yaml"

// A missing file at the default path means the built-in defaults (so `cairn init` works right
// after install); a missing file the operator named explicitly is an error.
func Load(path string, explicit bool, env map[string]string) (cfg Config, usedDefaults bool, err error) {
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !explicit:
		cfg, err = Parse(nil, env)
		return cfg, true, err
	case err != nil:
		return Config{}, false, fmt.Errorf("read config: %w", err)
	}
	cfg, err = Parse(data, env)
	return cfg, false, err
}
