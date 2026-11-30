package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRunAll(t *testing.T) {
	t.Run("all succeed", func(t *testing.T) {
		ok := func(context.Context) error { return nil }
		if err := runAll(context.Background(), ok, ok, ok); err != nil {
			t.Errorf("runAll = %v, want nil", err)
		}
	})
	t.Run("first error cancels the others", func(t *testing.T) {
		boom := errors.New("collector: read failed")
		waited := make(chan error, 2)
		wait := func(ctx context.Context) error { <-ctx.Done(); waited <- ctx.Err(); return ctx.Err() }
		fail := func(context.Context) error { time.Sleep(10 * time.Millisecond); return boom }
		res := make(chan error, 1)
		go func() { res <- runAll(context.Background(), wait, fail, wait) }()
		select {
		case err := <-res:
			if !errors.Is(err, boom) {
				t.Errorf("runAll = %v, want %v", err, boom)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("runAll did not return: the error did not cancel the others")
		}
		for range 2 {
			select {
			case err := <-waited:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("a sibling stopped with %v, want cancellation", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("a sibling was never cancelled")
			}
		}
	})
	t.Run("parent cancellation stops all", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		wait := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		go func() { time.Sleep(10 * time.Millisecond); cancel() }()
		if err := runAll(ctx, wait, wait); !errors.Is(err, context.Canceled) {
			t.Errorf("runAll = %v, want cancellation", err)
		}
	})
}

func TestRunOutcome(t *testing.T) {
	if o := runOutcome(nil); o.code != 0 {
		t.Errorf("nil: exit %d", o.code)
	}
	if o := runOutcome(context.Canceled); o.code != 0 || o.stderr != "" {
		t.Errorf("stopped by a signal: exit %d %q, want a clean 0", o.code, o.stderr)
	}
	if o := runOutcome(errors.New("store mismatch")); o.code != 1 || !strings.Contains(o.stderr, "store mismatch") {
		t.Errorf("error: exit %d %q, want 1 with the error", o.code, o.stderr)
	}
}

func TestDispatchRun(t *testing.T) {
	if p := dispatch([]string{"run"}, "dev"); p.cmd != "run" || p.config != "/etc/cairn/cairn.yaml" || p.explicit {
		t.Errorf("run: %+v", p)
	}
	if p := dispatch([]string{"run", "--config", "/srv/c.yaml"}, "dev"); p.cmd != "run" || !p.explicit || p.config != "/srv/c.yaml" {
		t.Errorf("run --config: %+v", p)
	}
	if p := dispatch([]string{"run", "now"}, "dev"); p.cmd != "" || p.out.code != 2 {
		t.Errorf("run with a stray argument: %+v", p)
	}
}
