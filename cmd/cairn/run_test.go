package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"melonlorrd/cairn/internal/config"
	"melonlorrd/cairn/internal/nodekey"
	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/sealer"
	"melonlorrd/cairn/internal/store"
)

var fastTiming = timing{poll: 10 * time.Millisecond, sealTick: 10 * time.Millisecond}

func fastSeal() seal.Config {
	sc := seal.DefaultConfig()
	sc.Window, sc.Idle = 100*time.Millisecond, time.Second
	return sc
}

type node struct {
	dir string
	log string
	cfg config.Config
}

func initNode(t *testing.T) node {
	t.Helper()
	dir, env := stateEnv(t)
	if out := runInit(absentConfig(t), false, env); out.code != 0 {
		t.Fatalf("init: %s", out.stderr)
	}
	logPath := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return node{dir: dir, log: logPath, cfg: config.Config{StateDir: dir, Sources: []config.Source{{Name: "auth", Path: logPath, Rotated: []string{logPath + ".1"}}}}}
}

func (n node) appendLines(t *testing.T, lines []string) {
	t.Helper()
	f, err := os.OpenFile(n.log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			t.Fatal(err)
		}
	}
}

func authLines(from, n int) []string {
	var out []string
	for i := from; i < from+n; i++ {
		if i%2 == 0 {
			out = append(out, fmt.Sprintf("2026-11-30T12:00:%02dZ web-1 sshd-session[%d]: Failed password for root from 203.0.113.%d port 22 ssh2", i%60, 100+i, i))
		} else {
			out = append(out, fmt.Sprintf("2026-11-30T12:00:%02dZ web-1 sudo: alice : PWD=/home/alice ; USER=root ; COMMAND=/bin/echo %d", i%60, i))
		}
	}
	return out
}

func (n node) start(t *testing.T) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runDaemon(ctx, n.cfg, fastSeal(), fastTiming, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	return func() error { cancel(); return <-done }
}

func (n node) chainEvents(t *testing.T) []seal.Batch {
	t.Helper()
	ref, err := seal.ReadHeadFile(n.dir)
	if err != nil || ref.Empty() {
		return nil
	}
	st, err := store.Open(n.dir)
	if err != nil {
		t.Fatal(err)
	}
	var batches []seal.Batch
	for c := ref.CID; c.Defined(); {
		data, err := st.Get(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		b, err := seal.Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		batches = append(batches, b)
		c = b.Prev
	}
	slices.Reverse(batches)
	return batches
}

func (n node) raws(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, b := range n.chainEvents(t) {
		for _, e := range b.Events {
			out = append(out, e.Raw)
		}
	}
	return out
}

func (n node) waitFor(t *testing.T, count int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if len(n.raws(t)) >= count {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("chain has %d events after 10s, want %d", len(n.raws(t)), count)
}

func (n node) verifyOK(t *testing.T) {
	t.Helper()
	p := dispatch([]string{"verify"}, "dev")
	p.config = absentConfig(t)
	if out := runVerify(p, map[string]string{"CAIRN_STATE_DIR": n.dir}); out.code != 0 {
		t.Errorf("verify after the daemon ran: exit %d %s", out.code, out.stderr)
	}
}

func TestDaemonSealsEveryLineOnce(t *testing.T) {
	n := initNode(t)
	stop := n.start(t)
	lines := authLines(0, 20)
	for i := 0; i < 20; i += 5 {
		n.appendLines(t, lines[i:i+5])
		time.Sleep(30 * time.Millisecond)
	}
	n.waitFor(t, 20)
	if err := stop(); !errors.Is(err, context.Canceled) {
		t.Errorf("daemon stopped with %v, want cancellation", err)
	}
	if got := n.raws(t); !slices.Equal(got, lines) {
		t.Errorf("chain events\n %q\nwant exactly once, in order\n %q", got, lines)
	}
	for _, b := range n.chainEvents(t) {
		for _, e := range b.Events {
			if e.Action != "ssh_fail" && e.Action != "sudo_command" {
				t.Errorf("event %q not parsed: action %q", e.Raw, e.Action)
			}
		}
	}
	n.verifyOK(t)
}

func TestDaemonRestartKeepsExactlyOnce(t *testing.T) {
	n := initNode(t)
	lines := authLines(0, 20)
	stop := n.start(t)
	n.appendLines(t, lines[:10])
	n.waitFor(t, 10)
	_ = stop()

	n.appendLines(t, lines[10:])
	stop = n.start(t)
	n.waitFor(t, 20)
	_ = stop()

	if got := n.raws(t); !slices.Equal(got, lines) {
		t.Errorf("after a restart the chain holds\n %q\nwant\n %q", got, lines)
	}
	n.verifyOK(t)
}

func TestDaemonStopsWhenAPartFails(t *testing.T) {
	n := initNode(t)
	if err := os.Remove(n.log); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(n.log, 0o700); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- runDaemon(context.Background(), n.cfg, fastSeal(), fastTiming, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	select {
	case err := <-done:
		if err == nil || errors.Is(err, context.Canceled) {
			t.Errorf("runDaemon = %v, want the collector's error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon kept running with a failed collector")
	}
}

func TestDaemonRefuses(t *testing.T) {
	t.Run("locked", func(t *testing.T) {
		n := initNode(t)
		unlock, err := sealer.Lock(n.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unlock() }()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := runDaemon(ctx, n.cfg, fastSeal(), fastTiming, slog.New(slog.NewTextHandler(io.Discard, nil))); !errors.Is(err, sealer.ErrLocked) {
			t.Errorf("runDaemon = %v, want %v", err, sealer.ErrLocked)
		}
	})
	t.Run("configured log missing at startup", func(t *testing.T) {
		n := initNode(t)
		if err := os.Remove(n.log); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := runDaemon(ctx, n.cfg, fastSeal(), fastTiming, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil || errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), n.log) {
			t.Errorf("runDaemon = %v, want an error naming %s", err, n.log)
		}
	})
	t.Run("no key", func(t *testing.T) {
		n := initNode(t)
		if err := os.Remove(filepath.Join(n.dir, nodekey.FileName)); err != nil {
			t.Fatal(err)
		}
		if err := runDaemon(context.Background(), n.cfg, fastSeal(), fastTiming, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil || !strings.Contains(err.Error(), "cairn init") {
			t.Errorf("runDaemon = %v, want the cairn init hint", err)
		}
	})
}

func TestDaemonRunsEverySource(t *testing.T) {
	n := initNode(t)
	second := filepath.Join(t.TempDir(), "secure")
	if err := os.WriteFile(second, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	n.cfg.Sources = append(n.cfg.Sources, config.Source{Name: "secure", Path: second})
	stop := n.start(t)
	n.appendLines(t, authLines(0, 2))
	other := node{log: second}
	other.appendLines(t, authLines(2, 2))
	n.waitFor(t, 4)
	_ = stop()

	sources := map[string]int{}
	for _, b := range n.chainEvents(t) {
		for _, e := range b.Events {
			sources[e.Source]++
		}
	}
	if sources["auth"] != 2 || sources["secure"] != 2 {
		t.Errorf("events per source %v, want 2 from each", sources)
	}
}
