package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	want := Config{StateDir: "/var/lib/cairn", Sources: []Source{{Name: "auth", Path: "/var/log/auth.log", Rotated: []string{"/var/log/auth.log.1"}}}}
	if got := Default(); !reflect.DeepEqual(got, want) {
		t.Errorf("Default() = %+v, want %+v", got, want)
	}
	for _, in := range []string{"", "# only a comment\n"} {
		got, err := Parse([]byte(in), nil)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("Parse(%q) = %+v, %v; want the defaults", in, got, err)
		}
	}
}

func TestParseFullFile(t *testing.T) {
	in := `
state_dir: /srv/cairn
sources:
  - name: auth
    path: /var/log/secure
    rotated: [/var/log/secure.1]
`
	got, err := Parse([]byte(in), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{StateDir: "/srv/cairn", Sources: []Source{{Name: "auth", Path: "/var/log/secure", Rotated: []string{"/var/log/secure.1"}}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Parse = %+v, want %+v", got, want)
	}
}

func TestParseKeepsDefaultSourcesWhenOnlyStateDirIsSet(t *testing.T) {
	got, err := Parse([]byte("state_dir: /srv/cairn\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.StateDir != "/srv/cairn" || !reflect.DeepEqual(got.Sources, Default().Sources) {
		t.Errorf("Parse = %+v, want /srv/cairn with the default sources", got)
	}
}

func TestParseRejectsUnknownKeys(t *testing.T) {
	for in, key := range map[string]string{
		"stat_dir: /srv/cairn\n":                  "stat_dir",
		"sources:\n  - name: auth\n    pth: /x\n": "pth",
	} {
		_, err := Parse([]byte(in), nil)
		if !errors.Is(err, ErrBadConfig) || !strings.Contains(err.Error(), key) {
			t.Errorf("Parse(%q) = %v, want %v naming %q", in, err, ErrBadConfig, key)
		}
	}
}

func TestEnvOverride(t *testing.T) {
	got, err := Parse([]byte("state_dir: /srv/cairn\n"), map[string]string{"CAIRN_STATE_DIR": "/tmp/cairn-test"})
	if err != nil {
		t.Fatal(err)
	}
	if got.StateDir != "/tmp/cairn-test" {
		t.Errorf("state dir %q, want the environment's /tmp/cairn-test", got.StateDir)
	}
}

func TestValidation(t *testing.T) {
	tests := map[string]string{
		"relative state dir":  "state_dir: var/lib/cairn\n",
		"source without path": "sources:\n  - name: auth\n",
		"relative log path":   "sources:\n  - name: auth\n    path: auth.log\n",
		"source without name": "sources:\n  - path: /var/log/auth.log\n",
		"duplicate source":    "sources:\n  - {name: auth, path: /a}\n  - {name: auth, path: /b}\n",
		"no sources":          "sources: []\n",
		"not yaml":            "state_dir: [unclosed\n",
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(in), nil); !errors.Is(err, ErrBadConfig) {
				t.Errorf("Parse = %v, want %v", err, ErrBadConfig)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	t.Run("missing default path gives defaults", func(t *testing.T) {
		cfg, defaults, err := Load(filepath.Join(dir, "absent.yaml"), false, nil)
		if err != nil || !defaults || !reflect.DeepEqual(cfg, Default()) {
			t.Errorf("Load = %+v, %v, %v; want the defaults", cfg, defaults, err)
		}
	})
	t.Run("missing explicit path is an error", func(t *testing.T) {
		if _, _, err := Load(filepath.Join(dir, "absent.yaml"), true, nil); err == nil {
			t.Error("Load of a missing --config file succeeded")
		}
	})
	t.Run("existing file is read", func(t *testing.T) {
		path := filepath.Join(dir, "cairn.yaml")
		if err := os.WriteFile(path, []byte("state_dir: /srv/cairn\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, defaults, err := Load(path, true, nil)
		if err != nil || defaults || cfg.StateDir != "/srv/cairn" {
			t.Errorf("Load = %+v, %v, %v; want /srv/cairn from the file", cfg, defaults, err)
		}
	})
}
