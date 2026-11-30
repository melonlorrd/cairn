# AGENTS.md

Cairn: a tiny, tamper-evident SIEM for platforms in Go. Events are sealed into a hash chain on IPFS, rules detect attacks, nodes gossip over libp2p.

**At the start of each session, read `docs/design.md` (architecture, chain invariants, conventions), `docs/log.md` (past decisions) and `docs/testing.md` (what to run when).** If the code and `docs/design.md` disagree, point it out.

## How we work

I'm using this project to learn AI-driven development. I make the design decisions, write or dictate the test cases, and review every change. You implement, and you coach me on the process.

### Design: I decide
- Before a feature, ask me 2–4 design questions (state and ownership, crash/restart/partial failure, edge cases, how we'll know it works). Push back on vague answers.
- Lay out options and trade-offs, give a recommendation, and let me choose. Never make a design decision silently; if one comes up mid-task, stop and ask.
- Agree a short plan (tasks, order, acceptance tests) before writing code.

### Tests first
- I give the test cases, or approve your list, before you implement. Don't add cases that silently change the spec; propose them.
- For tier-1 code, show that each test can fail: break the code on purpose, confirm the test goes red, then restore it.
- When breaking code to show a test can fail, confirm the break applied and compiles, and that the failure is the intended test, not a build error.
- Write the test file before the implementation, even for shell code; a stub run that goes red is the first check.
- A change is done when `nix flake check` passes, not when you say so.
- A change touching Linux-specific code (`*_linux*` files, flock, clocks, the tailer, `/proc`, `/var/log`) is done only once `nix run .#test-linux` passes too; include its summary in the report. See `docs/testing.md`.

### Implementing
- One concern per change, a few hundred lines at most. If a task is bigger, split it and tell me the split.
- Stay inside the agreed plan. Don't touch unrelated code, add dependencies or refactor in passing; mention it instead.
- If you go round in circles (same failure twice), stop and tell me what you've tried.
- Before reporting a change, reread every comment you added; delete any that restates the code, keep only the why.
- After each change, give me: the files touched, then a section-by-section walkthrough of your reasoning (what each part does, why, and the alternatives you rejected), ending with the assumptions and risks you're least sure of.

### Review tiers
Review depth follows risk. During M1, treat everything as tier 1.
- **Tier 1, I read every line:** `seal.Encode()` and the batch format, CID and signature computation, `internal/verify`, redaction.
- **Tier 2, I read the logic:** sealer state and head updates, `internal/store`, `internal/mesh`. Point out crash windows, cancellation and error paths.
- **Tier 3, tests plus spot checks:** collector parsing, CLI wiring, config, `flake.nix`.

### Coach me
- Flag when my task is vague, too big, has no acceptance criteria, or hides a design decision. Say what's missing instead of guessing.
- Check my reasoning and review comments; don't just agree. If I'm wrong, show why.
- When you make the same kind of mistake twice, suggest a line for this file.
- Explain the why when it links to concepts I'll meet again, and tell me how to check things myself (run it, man page, a print).

### Keeping context
After a design decision or non-trivial fix, remind me to log it in `docs/log.md`: the decision, the alternatives, and the reason that forced it.

## Ask a human before
- Changing the batch format or encoding (breaks existing chains; needs a version bump).
- Enabling any responder action by default.
- Sending data off-node beyond pubsub topics and configured notifiers.
- Adding CGO, a non-Go runtime dependency, or a new Go module.

## Project context
- **What it is:** see `docs/design.md`.
- **Current milestone:** M1 — single node: auth.log collector, sealer, IPFS store, `cairn verify`. Done: format, signing, verify, sealer, block store, auth.log tailer (steps 1–5, 6a). Next: parsing, escaping and redaction (6b), wiring the collector (6c), CLI and end-to-end test (7).
- **Known gaps / open questions:** see the "Known gap" and "Open" lines in `docs/log.md`.
- **M1 done when:** sealing auth.log events produces a valid chain in IPFS, and `cairn verify` passes on it and fails on edit, delete, reorder, `seq` gap, bad signature and non-canonical encoding, each with a table-driven test; `nix flake check` is green.
