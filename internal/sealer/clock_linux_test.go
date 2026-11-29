//go:build linux

package sealer

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClockReadsBootIDAndBootTime(t *testing.T) {
	want, err := os.ReadFile(bootIDPath)
	if err != nil {
		t.Skipf("no boot id on this system: %v", err)
	}
	n := NewClock(discardLog())()
	if n.BootID != strings.TrimSpace(string(want)) {
		t.Errorf("boot id %q, want %q", n.BootID, strings.TrimSpace(string(want)))
	}
	uptime, err := os.ReadFile("/proc/uptime")
	if err != nil {
		t.Skipf("no /proc/uptime: %v", err)
	}
	secs, err := strconv.ParseFloat(strings.Fields(string(uptime))[0], 64)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Duration(n.Elapsed) - time.Duration(secs*float64(time.Second)); d < -2*time.Second || d > 2*time.Second {
		t.Errorf("elapsed %s, kernel uptime %.1fs", time.Duration(n.Elapsed), secs)
	}
}

func TestClockFallsBackWhenBootIDUnreadable(t *testing.T) {
	saved := bootIDPath
	bootIDPath = filepath.Join(t.TempDir(), "missing")
	defer func() { bootIDPath = saved }()

	var logged bytes.Buffer
	now := NewClock(slog.New(slog.NewTextHandler(&logged, nil)))
	first := now()
	if first.BootID != "" {
		t.Errorf("boot id %q after a failed read, want none", first.BootID)
	}
	if !strings.Contains(logged.String(), "level=WARN") {
		t.Errorf("no warning logged: %q", logged.String())
	}
	time.Sleep(10 * time.Millisecond)
	if now().Elapsed <= first.Elapsed {
		t.Error("fallback clock does not advance")
	}
}
