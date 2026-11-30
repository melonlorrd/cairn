package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"go.yaml.in/yaml/v3"
)

var ErrBadConfig = errors.New("invalid configuration")

type Source struct {
	Name    string   `yaml:"name"`
	Path    string   `yaml:"path"`
	Rotated []string `yaml:"rotated"`
}

type Config struct {
	StateDir string   `yaml:"state_dir"`
	Sources  []Source `yaml:"sources"`
}

func Default() Config {
	return Config{
		StateDir: "/var/lib/cairn",
		Sources:  []Source{{Name: "auth", Path: "/var/log/auth.log", Rotated: []string{"/var/log/auth.log.1"}}},
	}
}

// Pointer fields tell "absent" from "empty", so a file that sets only state_dir keeps the default
// sources while an explicit `sources: []` is still caught as an error.
type fileConfig struct {
	StateDir *string   `yaml:"state_dir"`
	Sources  *[]Source `yaml:"sources"`
}

// Parse applies, in order: the defaults, the YAML file (unknown keys are an error, so a typo
// fails at startup instead of being ignored), then CAIRN_* overrides from env.
func Parse(data []byte, env map[string]string) (Config, error) {
	cfg := Default()
	var file fileConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("%w: %w", ErrBadConfig, err)
	}
	if file.StateDir != nil {
		cfg.StateDir = *file.StateDir
	}
	if file.Sources != nil {
		cfg.Sources = *file.Sources
	}
	if v, ok := env["CAIRN_STATE_DIR"]; ok {
		cfg.StateDir = v
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	if !filepath.IsAbs(c.StateDir) {
		return fmt.Errorf("%w: state_dir %q must be an absolute path", ErrBadConfig, c.StateDir)
	}
	if len(c.Sources) == 0 {
		return fmt.Errorf("%w: no sources", ErrBadConfig)
	}
	seen := map[string]bool{}
	for i, s := range c.Sources {
		switch {
		case s.Name == "":
			return fmt.Errorf("%w: source %d has no name", ErrBadConfig, i)
		case seen[s.Name]:
			return fmt.Errorf("%w: source %q appears twice", ErrBadConfig, s.Name)
		case !filepath.IsAbs(s.Path):
			return fmt.Errorf("%w: source %q path %q must be an absolute path", ErrBadConfig, s.Name, s.Path)
		}
		seen[s.Name] = true
	}
	return nil
}
