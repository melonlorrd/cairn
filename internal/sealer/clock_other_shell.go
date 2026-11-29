//go:build !linux

package sealer

import (
	"log/slog"

	"melonlorrd/cairn/internal/seal"
)

func NewClock(*slog.Logger) func() seal.Now { return monotonicClock() }
