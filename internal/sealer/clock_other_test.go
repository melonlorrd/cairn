//go:build !linux

package sealer

import "testing"

func TestClockHasNoBootIDOffLinux(t *testing.T) {
	if id := NewClock(discardLog())().BootID; id != "" {
		t.Errorf("boot id %q off Linux, want none", id)
	}
}
