package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/config"
	"melonlorrd/cairn/internal/nodekey"
	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/sealer"
)

// init refuses if any part of a node already exists, key or chain, so it can never replace an
// identity or start a second history in the same state directory.
func runInit(configPath string, explicit bool, env map[string]string) outcome {
	fail := func(code int, err error) outcome {
		return outcome{stderr: fmt.Sprintf("cairn init: %v\n", err), code: code}
	}

	cfg, _, err := config.Load(configPath, explicit, env)
	if errors.Is(err, config.ErrBadConfig) {
		return fail(2, err)
	}
	if err != nil {
		return fail(1, err)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fail(1, err)
	}
	if info, err := os.Stat(cfg.StateDir); err != nil {
		return fail(1, err)
	} else if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return fail(1, fmt.Errorf("state dir %s is mode %o; run: chmod 700 %s", cfg.StateDir, mode, cfg.StateDir))
	}
	unlock, err := sealer.Lock(cfg.StateDir)
	if err != nil {
		return fail(1, err)
	}
	defer func() { _ = unlock() }()

	switch _, err := seal.ReadHeadFile(cfg.StateDir); {
	case err == nil:
		return fail(1, fmt.Errorf("%s is already initialised (a head file exists)", cfg.StateDir))
	case !errors.Is(err, seal.ErrNoHeadFile):
		return fail(1, err)
	}
	key, err := nodekey.Create(cfg.StateDir)
	if errors.Is(err, nodekey.ErrKeyExists) {
		return fail(1, fmt.Errorf("%s is already initialised: %w", cfg.StateDir, err))
	}
	if err != nil {
		return fail(1, err)
	}
	if err := seal.InitHeadFile(cfg.StateDir); err != nil {
		return fail(1, err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		return fail(1, err)
	}
	return outcome{stdout: fmt.Sprintf(`initialised %s
node id: %s

Record this node ID somewhere off this machine. Verifying with
  cairn verify --node %s
catches a chain re-signed with a replaced key, which the local key alone cannot.
`, cfg.StateDir, id, id)}
}
