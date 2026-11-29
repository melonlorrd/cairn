package sealer

import (
	"time"

	"melonlorrd/cairn/internal/seal"
)

func monotonicClock() func() seal.Now {
	start := time.Now()
	return func() seal.Now {
		now := time.Now()
		return seal.Now{Wall: now, Elapsed: int64(now.Sub(start))}
	}
}
