# Decision log

Newest first. One entry per design decision or non-trivial fix.

<!--
## YYYY-MM-DD: <title>
- **Decided:**
- **Alternatives:**
- **Why / what forced it:**
-->

## 2026-11-29: CLI fails when stdout can't be written
- **Decided:** Commands return their stdout, stderr and exit code as values; `main` writes them. A failed stdout write is reported on stderr and turns exit 0 into exit 1 (a non-zero code is kept). A failed stderr write is ignored explicitly (`_, _ =`).
- **Alternatives:** Ignore all output write errors (exit 0 even when nothing was printed). Exclude `fmt.Fprint*`/`WriteString` from errcheck globally: rejected, because it also hides unchecked writes in the sealer and store.
- **Why / what forced it:** errcheck flagged the unchecked writes. The exit code is the signal scripts trust: `cairn verify | …` must not report success when the "chain OK" output never arrived. There is nowhere left to report a broken stderr.

## 2026-11-29: Functional core, imperative shell
- **Decided:** Decisions (parsing, redaction, batching, encoding, CIDs, verification, rule evaluation) are pure functions over values: no I/O, clock, randomness or globals. The shell (files, IPFS, network, `time.Now`, signals) gathers inputs, calls the core and performs the effects it returns. Recorded in `docs/design.md` conventions.
- **Alternatives:** Inject interfaces (`io.Writer`, a block-fetcher, a clock) into otherwise mixed code and mock them in tests. That was the first `cmd/cairn` draft; it kept I/O inside the logic and the tests needed buffers.
- **Why / what forced it:** The tier-1 code (encoding, CIDs, verify) and the crash/restart cases must be testable deterministically with plain values. A clock passed in as `now` makes batch-window and restart tests run without sleeps or mocks.
- **Open:** How `verify` walks the chain without doing I/O in the core (a per-link step function driven by a shell loop, or all blocks passed in as a map). Decide in step 3.

## 2026-11-29: Peers pin a recent window of each other's batches
- **Decided:** Detection plus preservation for recent history. Each node's batches are pinned by k peers (default 2), chosen by rendezvous hashing: score = hash(owner.id ‖ peer.id) over the allowlisted peers, top k win. If a holder leaves, the next-ranked peer takes over and backfills. Holders pin batches individually (direct pins, not a recursive pin of the head). Retention is time-based: 24h by default, configurable. A storage cap per owner node (default 1 GiB, configurable; provisional, revisit with real batch sizes after M1) stops new pins and alerts when hit; it never evicts early. Per owner, not per holder total, so one flooding node can't crowd out backups of the others sharing a holder. Fixed bytes rather than % of disk (differs per box, shifts as disk fills) or a multiple of the owner's normal rate (a slow ramp raises "normal" with the flood). On a conflicting head from a node, holders freeze that node's pins (no expiry) until an operator clears it. If a gossiped batch can't be fetched within a timeout, holders alert.
- **Alternatives:** (A) Peers keep only heads: proves tampering but the events can be lost. (B) Every peer pins every full chain: unbounded and N×N storage. Count-based retention: rejected, because an attacker can flood batches to push incriminating ones out of the window. Consistent hashing (ring): rejected, because it needs virtual nodes for balance and dumps a failed holder's load on one neighbor; its O(log N) lookup advantage doesn't matter at Cairn's scale.
- **Why / what forced it:** With heads only, a root attacker who wipes a node's IPFS data leaves proof but no record. Attackers mostly want to erase recent activity, so a recent window keeps the part that matters at bounded cost. Freezing on conflict and alerting on unfetchable batches stop retention itself from being used to erase evidence.
- **Out of scope / known gap:** Allowlist enrollment is the root of trust. Neither hashing scheme resists peer-ID grinding, so an attacker who can enroll peers can grind a key into a node's holder set. Later improvement: seal allowlist changes into the chain so enrollments leave a trail.
- **Open for M3:** retention timeout for unfetchable batches, how operators clear a freeze, length-prefixing in the score hash.

## 2026-11-29: Verify rejects non-canonical batch bytes
- **Decided:** `cairn verify` re-encodes each decoded batch with `seal.Encode()` and fails unless the result equals the stored bytes exactly.
- **Alternatives:** Accept any block that decodes and has a valid signature (DAG-JSON decoders are lenient by spec).
- **Why / what forced it:** Malleability. The signature covers the CID of the canonical encoding without `sig`, so re-encoding an honest head batch with different key order gives a new CID whose signature still checks out. That allows two valid head CIDs for the same `seq`, which breaks peer head comparison (false or forged rewrite alerts). Strict re-encoding leaves exactly one valid CID per batch. Cost: if `seal.Encode()` ever changes its output, old batches fail, so encoder changes need a `v` bump.

## 2026-11-29: Batch encoding is canonical DAG-JSON; the codec owns key order
- **Decided:** Keep DAG-JSON for batches. Key order is whatever the codec produces (keys sorted by UTF-8 bytes, whitespace stripped), not struct field order. `seal.Encode()` stays the only way to produce batch bytes. `docs/design.md` previously said "field order is part of the format"; corrected.
- **Alternatives:** A custom encoding where Cairn controls field order. Rejected: more code to keep canonical, and it loses IPLD links, so `prev` would no longer be a native link IPFS can follow.
- **Why / what forced it:** The DAG-JSON spec (Strictness section) requires encoders to sort keys bytewise, so the documented order could never appear in the bytes. Anyone building bytes in the documented order (verifier, fixtures, other tools) would compute a different CID for an untouched batch.
