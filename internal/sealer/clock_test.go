package sealer

import (
	"io"
	"log/slog"
	"testing"
	"time"
)

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestClockIsMonotonic(t *testing.T) {
	now := NewClock(discardLog())
	first := now()
	prev := first
	for range 100 {
		n := now()
		if n.Elapsed < prev.Elapsed {
			t.Fatalf("elapsed went backwards: %d then %d", prev.Elapsed, n.Elapsed)
		}
		prev = n
	}
	time.Sleep(20 * time.Millisecond)
	later := now()
	if d := time.Duration(later.Elapsed - first.Elapsed); d < 20*time.Millisecond {
		t.Errorf("elapsed advanced %s across a 20ms sleep", d)
	}
	if skew := time.Since(later.Wall); skew < 0 || skew > time.Second {
		t.Errorf("wall clock %v is %s away from time.Now", later.Wall, skew)
	}
}
