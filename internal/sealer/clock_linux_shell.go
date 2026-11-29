//go:build linux

package sealer

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"melonlorrd/cairn/internal/seal"
)

var bootIDPath = "/proc/sys/kernel/random/boot_id"

// The boot clock is best-effort evidence: if it can't be read, batches are sealed without a
// clock rather than refusing to start (see docs/log.md).
func NewClock(log *slog.Logger) func() seal.Now {
	id, err := readBootID(bootIDPath)
	if err == nil {
		_, err = bootTime()
	}
	if err != nil {
		log.Warn("boot clock unavailable; sealing batches without a clock", "err", err)
		return monotonicClock()
	}
	var last int64
	return func() seal.Now {
		wall := time.Now()
		if e, err := bootTime(); err == nil {
			last = e
		} else {
			log.Error("reading CLOCK_BOOTTIME failed; reusing the last reading", "err", err)
		}
		return seal.Now{Wall: wall, Elapsed: last, BootID: id}
	}
}

func readBootID(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read boot id: %w", err)
	}
	id := strings.TrimSpace(string(data))
	if id == "" {
		return "", errors.New("read boot id: empty")
	}
	return id, nil
}

func bootTime() (int64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, fmt.Errorf("CLOCK_BOOTTIME: %w", err)
	}
	return ts.Nano(), nil
}
