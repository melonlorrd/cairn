package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/nodekey"
	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/sealer"
)

func stateEnv(t *testing.T) (string, map[string]string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	return dir, map[string]string{"CAIRN_STATE_DIR": dir}
}

func absentConfig(t *testing.T) string { return filepath.Join(t.TempDir(), "absent.yaml") }

func TestInitFresh(t *testing.T) {
	dir, env := stateEnv(t)
	out := runInit(absentConfig(t), false, env)
	if out.code != 0 {
		t.Fatalf("init exit %d: %s", out.code, out.stderr)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("state dir %v, %v; want it created with mode 700", info, err)
	}
	key, err := nodekey.Load(dir)
	if err != nil {
		t.Fatalf("Load key: %v", err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.stdout, id.String()) || !strings.Contains(out.stdout, "--node") {
		t.Errorf("stdout %q, want the node id %s and the --node hint", out.stdout, id)
	}
	head, err := seal.ReadHeadFile(dir)
	if err != nil || !head.Empty() {
		t.Errorf("head %+v, %v; want the empty chain", head, err)
	}
}

func TestInitTwiceChangesNothing(t *testing.T) {
	dir, env := stateEnv(t)
	if out := runInit(absentConfig(t), false, env); out.code != 0 {
		t.Fatalf("first init: %s", out.stderr)
	}
	before := snapshot(t, dir)
	out := runInit(absentConfig(t), false, env)
	if out.code != 1 || !strings.Contains(out.stderr, "already") {
		t.Errorf("second init exit %d %q, want 1 saying it is already initialised", out.code, out.stderr)
	}
	if after := snapshot(t, dir); !bytes.Equal(before, after) {
		t.Error("a refused init changed the state directory")
	}
}

func TestInitRefusesHeadWithoutKey(t *testing.T) {
	dir, env := stateEnv(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := seal.InitHeadFile(dir); err != nil {
		t.Fatal(err)
	}
	if out := runInit(absentConfig(t), false, env); out.code != 1 {
		t.Errorf("init over an existing head exit %d, want 1", out.code)
	}
	if _, err := os.Stat(filepath.Join(dir, nodekey.FileName)); !os.IsNotExist(err) {
		t.Error("init created a key next to an existing chain")
	}
}

func TestInitLocked(t *testing.T) {
	dir, env := stateEnv(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	unlock, err := sealer.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unlock() }()
	out := runInit(absentConfig(t), false, env)
	if out.code != 1 || !strings.Contains(out.stderr, "locked") {
		t.Errorf("init on a locked dir exit %d %q, want 1 mentioning the lock", out.code, out.stderr)
	}
}

func TestInitBadConfig(t *testing.T) {
	_, env := stateEnv(t)
	path := filepath.Join(t.TempDir(), "cairn.yaml")
	if err := os.WriteFile(path, []byte("stat_dir: /x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := runInit(path, true, env); out.code != 2 || !strings.Contains(out.stderr, "stat_dir") {
		t.Errorf("exit %d %q, want 2 naming the unknown key", out.code, out.stderr)
	}
}

func snapshot(t *testing.T, dir string) []byte {
	t.Helper()
	var all []byte
	for _, name := range []string{nodekey.FileName, "head"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, data...)
	}
	return all
}

func TestInitRefusesLooseStateDir(t *testing.T) {
	dir, env := stateEnv(t)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	out := runInit(absentConfig(t), false, env)
	if out.code != 1 || !strings.Contains(out.stderr, "chmod 700 "+dir) {
		t.Errorf("exit %d %q, want 1 with the chmod hint", out.code, out.stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, nodekey.FileName)); !os.IsNotExist(err) {
		t.Error("init created a key in a loose state dir")
	}
}
