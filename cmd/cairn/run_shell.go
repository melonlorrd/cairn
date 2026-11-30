package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"melonlorrd/cairn/internal/collect"
	"melonlorrd/cairn/internal/config"
	"melonlorrd/cairn/internal/nodekey"
	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/sealer"
	"melonlorrd/cairn/internal/store"
)

type timing struct {
	poll     time.Duration
	sealTick time.Duration
}

var defaultTiming = timing{poll: 250 * time.Millisecond, sealTick: time.Second}

func runCmd(p plan, env map[string]string) outcome {
	cfg, usedDefaults, err := config.Load(p.config, p.explicit, env)
	if errors.Is(err, config.ErrBadConfig) {
		return outcome{stderr: fmt.Sprintf("cairn run: %v\n", err), code: 2}
	}
	if err != nil {
		return runOutcome(err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if usedDefaults {
		log.Info("no config file; using built-in defaults", "path", p.config)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	return runOutcome(runDaemon(ctx, cfg, seal.DefaultConfig(), defaultTiming, log))
}

// The lock comes first so init and a second daemon are kept out before anything is read.
func runDaemon(ctx context.Context, cfg config.Config, sc seal.Config, tm timing, log *slog.Logger) error {
	if zone, _ := time.Now().Zone(); zone != "UTC" {
		log.Warn("host time zone is not UTC; traditional syslog timestamps are read as UTC", "zone", zone)
	}
	// Only at startup: a typo in a configured path would otherwise run silently, sealing nothing
	// from that source. A file missing later (mid-rotation) is waited for by the tailer.
	for _, src := range cfg.Sources {
		if _, err := os.Stat(src.Path); err != nil {
			return fmt.Errorf("source %q: %w", src.Name, err)
		}
	}
	unlock, err := sealer.Lock(cfg.StateDir)
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	key, err := nodekey.Load(cfg.StateDir)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.StateDir)
	if err != nil {
		return err
	}
	s, err := sealer.Open(ctx, sc, key, sealer.Deps{
		Blocks:  st,
		Heads:   sealer.FileHeads{Dir: cfg.StateDir},
		Publish: noPublish{},
		Clock:   sealer.NewClock(log),
		Sleep:   sealer.Sleep,
		Log:     log,
	})
	if err != nil {
		return err
	}

	lines := make(chan seal.Line)
	fns := []func(context.Context) error{func(ctx context.Context) error {
		t := time.NewTicker(tm.sealTick)
		defer t.Stop()
		return s.Run(ctx, lines, t.C)
	}}
	for _, src := range cfg.Sources {
		fns = append(fns, func(ctx context.Context) error {
			t := time.NewTicker(tm.poll)
			defer t.Stop()
			cs := collect.Source{Name: src.Name, Path: src.Path, Rotated: src.Rotated}
			return collect.Run(ctx, cs, s.Cursor(src.Name), lines, t.C, time.Now, log)
		})
	}
	log.Info("cairn running", "state_dir", cfg.StateDir, "sources", len(cfg.Sources))
	return runAll(ctx, fns...)
}

// M1 keeps the head on the node only; peers receive it from M3 (see docs/log.md).
type noPublish struct{}

func (noPublish) Publish(context.Context, seal.HeadRef) error { return nil }
