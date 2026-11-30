package collect

import "melonlorrd/cairn/internal/seal"

// command and pwd are free text the user controls, but they're the evidence that matters, so
// command stays critical despite the guideline to mark attacker-controlled fields low.
func AuthPriority() map[string]seal.Priority {
	return map[string]seal.Priority{
		"user": seal.PriorityCritical, "src_ip": seal.PriorityCritical, "command": seal.PriorityCritical, "target_user": seal.PriorityCritical,
		"port": seal.PriorityNormal, "method": seal.PriorityNormal, "tty": seal.PriorityNormal, "pwd": seal.PriorityNormal,
		"program": seal.PriorityNormal, "attempts": seal.PriorityNormal, "invalid_user": seal.PriorityNormal,
		"pid": seal.PriorityLow,
	}
}
