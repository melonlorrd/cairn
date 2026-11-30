# Cairn design

Cairn is a tiny, tamper-evident SIEM and response tool for platforms, written in Go and built on IPFS.

- An agent on each node **collects** security-relevant events (auth logs, sudo, journald, Kubernetes audit).
- Events are **sealed** into a hash chain stored in IPFS, so any edit or deletion of history is detectable.
- A rules engine **detects** suspicious patterns; the responder **captures evidence bundles** (one CID per incident) and posts alerts.
- Nodes **gossip** heartbeats, chain heads and alerts over libp2p pubsub, so detection works without a central server.

Why IPFS: content addressing gives integrity (CID = hash), free deduplication of repeated evidence, and "fetch and verify from any peer" with `ipfs get <cid>`. IPFS is **not** used for search; that's SQLite.

## Architecture

```mermaid
flowchart TD
    A1[auth.log] --> C
    A2[journald / sudo] --> C
    A3[k8s audit log] --> C
    C[Collector<br/>tail + normalize] --> S[Sealer<br/>batch + hash-chain]
    C --> D[Detector<br/>YAML rules]
    S --> I[(Block store<br/>IPFS-format blocks)]
    S --> X[(SQLite index)]
    S --> P{{libp2p pubsub}}
    D --> R[Responder<br/>evidence + actions]
    R --> I
    R --> N[Notifiers<br/>generic webhooks]
    R --> P
```

| Component | Package | Responsibility |
|---|---|---|
| Collector | `internal/collect` | One goroutine per source. Tails, parses, redacts, emits `event.Event`. |
| Sealer | `internal/seal` | Batches events, links each batch to the previous CID, writes to IPFS, updates the head. |
| Store | `internal/store` | IPFS-format blocks as plain files under the state dir (put, get, pin). Peer exchange comes with the mesh in M3. |
| Index | `internal/index` | SQLite. Events + batch CID for fast queries. Never the source of truth. |
| Detector | `internal/detect` | Loads YAML rules, evaluates sliding-window conditions. |
| Responder | `internal/respond` | Evidence bundles, actions, notifications. |
| Mesh | `internal/mesh` | libp2p pubsub: heartbeats, chain heads, alerts. |
| Verify | `internal/verify` | Chain verification. |
| CLI | `cmd/cairn` | One binary and the only interface (no web UI): `cairn init`, `cairn run` (the daemon), `cairn verify`; M2 adds `get`, `status`, `query`, `timeline`; later `reindex`. |

Other dirs: `internal/event` (shared Event type), `rules/` (built-in rules), `deploy/` (vfkit-nix VM definitions; later the systemd unit and the multi-node demo).

## Code layout

The code follows **functional core, imperative shell** (see conventions). **Core** code is pure: values in, values out, no I/O, clock, randomness or globals. **Shell** code does the effects and contains as little logic as possible. Every file is one or the other, never both:

- **Shell files are named `*_shell.go`.** Every other non-test `.go` file is core.
- **Lint enforces it** (`.golangci.yml`): `depguard` blocks `os`, `io/fs`, `net`, `syscall`, `log`, `math/rand` and `crypto/rand` in core files, and `forbidigo` blocks `time.Now` and the other clock and timer functions. Tests are exempt, since they read golden files.

```
cmd/cairn/
  dispatch.go      core   dispatch(args, version) → plan: a command with parsed flags, or a finished outcome
  main_shell.go    shell  main(): carries out the plan, writes stdout/stderr, exits
  init_shell.go    shell  runInit: config, state dir (0700), lock, refuse existing key or head, key, empty head
  verify_shell.go  shell  runVerify: expected node (--node or local key), head (--head or head file), Walk the store
  run_shell.go     shell  runCmd (config, signals), runDaemon: lock, key, store, sealer, one collector per source
  group.go         core   runAll (first error cancels the rest), runOutcome (signal stop = exit 0)
  main_test.go, init_test.go, verify_test.go  dispatch plans; init cases; verify on a real stored chain: intact, wrong node, checkpoints, edited and deleted blocks, empty chain, no key
  group_test.go, run_test.go  runAll, outcomes; the daemon in-process: every line once, restart, every source, failing part, lock, no key
internal/event/
  event.go         core   Event type
internal/seal/
  batch.go         core   Batch type, Version, sentinel errors
  encode.go        core   Encode, EncodeUnsigned, Decode, CID (canonical DAG-JSON)
  sign.go          core   SigningPayload, Sign (ed25519 is deterministic, so signing is pure)
  limits.go        core   Config and Validate; per-event limits, elision, tiered field budget, event size
  batcher.go       core   Batcher: when to seal and what goes in each batch (windows, size cap, idle, cursor)
  headfile.go      core   HeadRef, FormatHead, ParseHead (strict; seq -1 = empty chain)
  headfile_shell.go shell ReadHeadFile, WriteHeadFile (atomic replace), InitHeadFile (create only if absent)
  encode_test.go          table-driven tests over plain values
  sign_test.go            signing tests against a fixed-seed test key
  limits_test.go          config bounds, elision, field budget and priorities, worst case
  batcher_test.go         windows, size cap, commit order, cursor, idle, restart, clock jumps
  headfile_test.go        parse rules; write/read/init against a temp dir
  testdata/               golden batch bytes, CID and signature; checked against kubo by checks.interop
internal/sealer/
  core.go          core   checkHead (re-hash, decode, seq, signature of the head block), backoff
  sealer_shell.go  shell  Open (resume from head), Run (lines/ticks -> batches), commit order, retry; Cursor for the collector
  lock_shell.go    shell  Lock: flock on <state dir>/lock
  clock_linux_shell.go shell NewClock: CLOCK_BOOTTIME + boot_id; falls back (with a warning) if unreadable
  clock_other_shell.go shell NewClock off Linux: Go monotonic clock, no boot id
  clock_shell.go   shell  the monotonic clock both fall back to
  sealer_test.go          fake store/head/clock: startup refusals, order, retry, crash points
internal/collect/
  core.go          core   splitLines (offsets, held-back partial, forced split), fingerprint, resumeFrom
  core_test.go            line splitting edges; resume: same file, rotated, gone, reused inode, shrunk
  tailer_shell.go  shell  OpenTailer (resume from the cursor), Poll: read new lines, follow rename rotation and copytruncate
  tailer_test.go          real files in a temp dir: appends, partial lines, rotation, truncate, resume, late path
  parse.go         core   ParseLine: syslog header (RFC 3339 or traditional stamp), sshd and sudo patterns
  parse_test.go           timestamps, header, each pattern, injection, unparsed, hostile input
  escape.go        core   escapeLine: \xNN for invalid bytes and \\ for backslashes, only in invalid lines
  redact.go        core   redact: secret patterns in raw and every field (tier 1)
  schema.go        core   AuthPriority: the auth source's field priorities
  escape_test.go          valid lines untouched; escaping reversible over random bytes
  redact_test.go          one case per pattern, false positives, no hash of the unredacted line
  run_shell.go     shell  Run: on each tick poll (at most 1 MiB), parse in UTC, send to the sealer; blocks with it
  run_test.go             parsed lines, no reading while blocked, cancel, read errors, UTC stamps
  fixture_test.go         real Debian 13 lines (testdata/debian13-auth.log, captured by e2e) parse as expected
internal/store/
  core.go          core   blockKey (base32 of the full CID), shard (two characters before the last)
  store_shell.go   shell  Open, Put (block, then pin), Get (absent -> ErrMissingBlock), Pinned, Unpin
  export/main_shell.go    test tool: a sealed chain as stored, one file per block, for checks.store-interop
  store_test.go           real files in a temp dir: round trips, pins, reopen, deleted or edited blocks
internal/config/
  config.go        core   Default, Parse (strict YAML, then CAIRN_* overrides, then validation)
  load_shell.go    shell  Load: the file, or the defaults when the default path is missing
  config_test.go          defaults, full file, unknown keys, env override, validation, Load
internal/nodekey/
  key.go           core   Encode, Decode: PKCS#8 PEM ed25519 key, converted to a libp2p key in memory
  key_shell.go     shell  Create (random, create-only, 0600), Load (refuses group- or world-readable keys)
  genkey/main_shell.go    test tool for checks.key-interop: openssl must derive the same public key
  key_test.go, key_shell_test.go  round trip, rejected encodings, permissions, signing
internal/atomicfile/
  atomicfile_shell.go shell Replace (temp, fsync, rename, fsync dir), WriteTemp, SyncDir
internal/verify/
  sig.go           core   CheckSig(batch, expected node ID)
  chain.go         core   Start, Step (one block per call), Summary, Checkpoint
  walk_shell.go    shell  Walk: fetch the next block, call Step, repeat; ErrMissingBlock vs ErrStore; ctx
  sig_test.go             every way a signature or identity can be wrong
  chain_test.go           in-memory chains, one per tamper case, driven through Step
  walk_shell_test.go      Walk with a fake store: holes, outages, cancellation
deploy/
  vf.nix                  vfkit-nix project: the cairn-test Linux VM
  blueprints/go.nix       the official Go release for the VM, shared in read-only
  cairn.service           systemd unit: user cairn (+adm), StateDirectory, no capabilities, read-only fs, no network
  cairn.sysusers          declares the cairn system user and its adm membership for systemd-sysusers
  e2e.sh                  the M1 acceptance check, run in the cairn-e2e VM by `nix run .#e2e`
flake.nix                 dev shell, build, checks (test -race, lint, interop), apps.test-linux
.golangci.yml             standard linters + errorlint, gofmt, FCIS rules (depguard, forbidigo)
docs/                     design.md (this file), log.md (decisions)
```

**Reviewer check:** lint proves core files don't do I/O. What it can't prove is that shell files stay thin. A branch in a `*_shell.go` file that decides something (as opposed to handling an I/O error) belongs in the core.

## Hash chain

Each batch stores the CID of the previous batch. The newest batch CID is the **head**. In M1 it lives only in the local head file; from M3 it is published to peers (`cairn/heads` pubsub, and IPNS if M3's design keeps it).

Batch format (DAG-JSON). The codec sorts map keys by their UTF-8 bytes and strips whitespace, so struct field order never reaches the encoded bytes. The example below is shown in that encoded order:

```json
{
  "clock": { "boot": "c7a1e2b4-…", "boot_end": 822345678901, "boot_start": 812345678901 },
  "cursor": { "auth": [
    { "file": { "dev": 64769, "fingerprint": { "/": { "bytes": "…" } }, "ino": 1311 }, "from": 81920, "to": 84211 },
    { "file": { "dev": 64769, "ino": 1402 }, "from": 0, "to": 0 }
  ] },
  "events": [ {
    "action": "ssh_fail",
    "fields": { "port": "52144", "src_ip": "203.0.113.7", "user": "root" },
    "host": "web-1",
    "raw": "…",
    "source": "auth",
    "ts": "2026-11-25T17:40:01.123456789Z"
  } ],
  "node_id": "12D3KooW…",
  "prev": { "/": "bagu…" },
  "seq": 43,
  "sig": { "/": { "bytes": "<base64, no padding>" } },
  "ts_end": "2026-11-25T17:40:10.000000000Z",
  "ts_start": "2026-11-25T17:40:00.000000000Z",
  "v": 1
}
```

- **CID:** CIDv1, dag-json codec, sha2-256, over the batch encoded without `sig` (`seal.EncodeUnsigned`).
- **`sig`:** ed25519 with the node's libp2p key over `"cairn-batch-v1:" ‖ cid.Bytes()`. The prefix keeps batch signatures distinct from libp2p pubsub signatures made with the same key.
- **`node_id`** is the ed25519 libp2p peer ID of the signing key; `seal.Sign()` sets it from the key, so the two can't disagree. Only ed25519 is accepted: its peer ID embeds the public key, so verify needs no key lookup. One key per chain; there is no rotation in v1. A new key means a new chain (see `docs/log.md`).
- **The node key** is created only by an explicit `cairn init`; the daemon refuses to start without it, so a deleted key fails loudly instead of silently starting a new identity and genesis.
- **Events:** fixed core fields (`ts`, `host`, `source`, `action`, `raw`); source-specific values go in `fields` (string → string). Every line the collector reads is sealed; lines no parser recognises get `action: "unparsed"`.
- **Event limits** (configurable; validation requires the worst case to fit the batch cap):
  - `raw` over 16 KiB keeps its first and last 8 KiB around `…[cairn: N bytes elided]…`, plus `cairn.raw_len` and `cairn.raw_sha256` of the full line in `fields`.
  - At most 32 `fields`, each value at most 4 KiB, all values together at most 8 KiB.
  - Over budget, values are cut by priority tier (critical, normal, low) from a per-source schema each parser declares; fields not in the schema are normal. Within a tier, short values are never cut and the longest shrink equally. A tier the budget doesn't reach keeps only the marker.
  - `cairn.*` field names are reserved for the sealer.
  - **Parser guideline:** mark fields an attacker fully controls and that carry little meaning (user agent, free-form text) as low, so they can't squeeze out the fields rules and analysts need.
- **`cursor`:** for each source name, the byte ranges of each log file this batch covers: `{file, from, to}`, with `0 ≤ from ≤ to`, always ending on a line boundary. A rotation inside one window gives two segments (the example: the end of the old file, then the new one); an empty "still alive" batch has `from == to`. On restart the sealer resumes from the head batch's cursor.
- **`clock`:** the Linux `boot_id` and `CLOCK_BOOTTIME` nanoseconds at the window's start and end, read at the same moments as `ts_start`/`ts_end`. Information only; verify doesn't check it. Omitted off Linux, and on Linux when the boot clock can't be read (the sealer logs a warning and keeps running), so a Linux batch without `clock` is itself an anomaly worth investigating.
  - **What it shows:** a sealer restart as a jump in boot time between batches, a reboot as a new `boot`, and a wall-clock change (NTP step, VM resume, `date -s`) as wall and boot time moving by different amounts.
  - **What it doesn't stop:** it's evidence, not a guarantee. Nobody can *set* `CLOCK_BOOTTIME`, but root can bind-mount a fake `boot_id` or start the sealer in a time namespace with an offset boot clock, and root can replace the sealer binary anyway. It catches clock jumps and careless tampering, not a deliberate root attacker.
  - **How peers mitigate this (M3):** each node's heartbeats are timed by the *receiving* peers' clocks, so when a node goes silent, a quorum of peers records and alerts on it, from machines the attacker doesn't control. A forged local clock can hide downtime from the node's own chain, but not from its peers' records. Peers also hold its heads and recent batches, so a history rewritten after the fact conflicts with what they recorded. What peers still can't catch: a compromised node that keeps running a modified agent, heartbeating and sealing whatever it likes from then on. That's the limit of any agent-based design; what the attacker can't do is erase what was already sealed and replicated before they took over.
- **File identity:** `dev` and `ino` plus `fingerprint`, the sha2-256 of the file's first line (omitted until the file has one). The fingerprint catches inode reuse and copytruncate. `dev` and `ino` are Go `uint64` bit-cast into IPLD's signed integers, so values at or above 2^63 appear negative in the JSON but round-trip exactly.
- **Empty values are omitted** (empty strings, empty `fields`, empty `sig`). `prev` is always present: `null` only for genesis.
- **Timestamps** are UTC RFC 3339 with exactly 9 fractional digits, and never the zero time: `seal.Encode()` rejects an unset `ts`, `ts_start` or `ts_end`. A collector that can't parse a line's time uses its receive time; the original text stays in `raw`.
- **Signature rules live only in `internal/verify`**: missing, wrong-length and invalid `sig` all fail there. `seal.Decode()` checks structure only.
- **Strings must be valid UTF-8**; `seal.Encode()` rejects anything else (the codec would otherwise replace bad bytes lossily). The collector escapes invalid bytes as visible `\xNN` text before sealing.
- A golden batch lives in `internal/seal/testdata/`; `checks.interop` confirms stock kubo produces the same bytes and CID.

### Sealing

- **When a batch closes:** a window opens with the first line after the last seal and closes after 10s or when the next line wouldn't fit under the 512 KiB cap; that line opens the next window. After 60s with no seal, an empty batch spans the previous `ts_end` to now, with an empty range at each source's position. After a restart, windows start at the restart time, so downtime stays a visible gap.
- **Windows are timed by the monotonic clock** (`CLOCK_BOOTTIME` on Linux); the wall clock only labels `ts_start`/`ts_end`, and `ts_end` is clamped to `≥ ts_start`.
- **Size** is a running sum: each event is encoded once on arrival, the small header is encoded exactly, and fixed margins cover what signing adds. The exact `Encode` at seal time is a bug check.
- **One batch in flight:** the batcher returns an unsigned batch with `seq` and `prev` set and refuses to seal again until the shell commits its block CID (signed, stored, head saved), because the next `prev` is that CID. A failed store is retried with the same batch.

### Invariants

1. **Never mutate a written batch.** Append-only; corrections are new events.
2. **`prev` is mandatory** except genesis (`seq: 0`, `prev: null`).
3. **`seq` increases by exactly 1.** Gaps fail verification.
4. **Canonical encoding only** via `seal.Encode()`. Hand-marshalled JSON gives a different CID.
5. **The index is derived.** Everything in SQLite is rebuildable with `cairn reindex`.
6. **Head goes off-box** (from M3). Every head update is published to peers on `cairn/heads`; whether IPNS is used too is decided in M3. A single M1 node has no off-box copy (see `docs/log.md`).
7. **No secrets in events or bundles.** Redaction runs in `internal/collect/redact.go` before sealing.

### Verification

`cairn verify` walks head → genesis and fails on: CID mismatch (edit), non-canonical bytes (re-encoding the decoded batch with `seal.Encode()` must reproduce the stored bytes exactly), broken/missing `prev` (delete), `seq` gap or regression, bad signature, a `node_id` other than the expected node's (forged chain), local head differing from peer-reported heads (rewrite).

Verify is always given the **expected node ID** (from config, the allowlist or peers' recorded heads) and checks every batch against it (`verify.CheckSig`).

- **Two CIDs per batch.** The *block CID* is the hash of the stored bytes (with `sig`); `prev`, the head and checkpoints are always block CIDs, so IPFS can follow `prev` as a normal link. The *content CID* (without `sig`) exists only as the signing payload.
- **Never trust the store.** `verify.Step` re-hashes every block with seal's fixed prefix (CIDv1, dag-json, sha2-256) and compares it with the CID it asked for. Kubo doesn't re-hash local blocks by default, so without this an in-place edit re-signed with the real key would pass. A CID made with any other hash function or codec is a mismatch.
- **Checkpoints** (`cairn verify --expect seq=N,cid=…`) anchor the walk: the batch at `seq` N must have that CID, and a head below N means the chain was truncated. In M3, peer-reported heads become checkpoints.
- **Stop at the first failure**, reporting the block CID and the reason: everything past a broken link is unverified. On success, report head, head `seq`, genesis, batch count and `node_id`.
- **Core/shell:** `verify.Step` checks one block (pure); the shell loop fetches the next block and calls it again until genesis.

**What a single node can and can't prove.** Verify proves that nothing changed after a batch was sealed, and that the chain was signed by the expected node. It can't catch root on the box reading the node key and re-signing a rewritten history: the `node_id` matches and every signature is valid. Only heads held off-box (M3) catch that, as a conflict with a head peers already recorded.

## Alert flow

```mermaid
sequenceDiagram
    participant Col as Collector
    participant Det as Detector
    participant Res as Responder
    participant IPFS as IPFS
    participant Out as Webhooks / pubsub
    Col->>Det: event.Event
    Det->>Det: evaluate rules (sliding window)
    Det->>Res: Alert{rule, events}
    Res->>Res: capture logs, ps, ss, dmesg, meta
    Res->>IPFS: add -r bundle
    IPFS-->>Res: bundle CID
    Res->>Out: alert + bundle CID + chain head
    opt rule has actions
        Res->>Col: action event (gets sealed too)
    end
```

Evidence bundle (pinned locally, announced on `cairn/alerts` so peers pin it):

```
incident-<rfc3339>-<rule>/
  alert.json   # rule id, matched events, host, severity
  logs/        # tail of relevant sources (last 10m)
  ps.txt  ss.txt  dmesg.txt
  meta.json    # agent version, deploy SHA, chain head CID at capture
```

Rules are **Sigma** rules (in `rules/`; each rule needs a fixture in `internal/detect/testdata/`): the open, vendor-neutral detection format, so existing community rules can be reused and Cairn's rules work in other SIEMs. Cairn supports a subset, designed at the start of M2: which detection features, how Sigma's field names map to Cairn's events, how windowed thresholds such as SSH brute force are expressed (Sigma's correlation rules), and where Cairn's own evidence and action settings live.

### Review and export (M2)

The CLI is the interface; there is no web UI. `cairn query` and `cairn timeline` filter the sealed events (by time, host, source, action, field), `cairn get <cid>` writes out a batch or an evidence bundle, and `cairn status` shows health (head `seq`, last seal, collector lag, errors). Output is text for people, or **JSON lines** and **CSV** for other tools. Every exported row carries its batch CID and `seq`, so anything found elsewhere can be proven with `cairn verify --expect`. Dashboards, if wanted, are the receiver's choice of tool fed from the exports.

### Notifiers (M2)

One generic webhook type instead of per-service integrations (Slack, Discord, …). Each configured webhook has a URL, a method, headers and a Go template for the body, so it can target any service, or a local test server. Details (template package, escaping, secrets, retries) are decided when M2 starts; see `docs/log.md`.

## Mesh

| Topic | Payload | Purpose |
|---|---|---|
| `cairn/heartbeat` | `{node_id, ts, head}` every 5s | Detect silent/killed agents (quorum of 3 peers → alert) |
| `cairn/heads` | `{node_id, seq, head_cid, sig}` | Remember peers' heads to detect rewrites; holders fetch and pin new batches (see Retention) |
| `cairn/alerts` | `{alert, bundle_cid}` | Fan-out alerts; peers pin evidence |

All messages are signed with the node's libp2p key. Drop unsigned or unknown-peer messages. The peer allowlist is the root of trust: an attacker who can enroll peers can grind peer IDs into a node's holder set.

### Retention

Peers keep copies of each other's recent batches, so wiping a node's IPFS data doesn't erase what happened.

- **Holders:** each node's batches are pinned by k peers (default 2). Rendezvous hashing picks them: every peer P on the allowlist scores `hash(owner.id ‖ P.id)` and the top k win. Every node computes the same answer without coordination, and the owner can't choose its own holders. If a holder leaves, the next-ranked peer takes over and backfills the window.
- **Pinning:** holders pin each batch individually (direct pin). A recursive pin of the head would follow `prev` back to genesis.
- **Window:** time-based, 24h by default, configurable. Count-based expiry is not allowed: an attacker could flood batches to push incriminating ones out.
- **Storage cap:** per owner node, default 1 GiB, configurable (provisional; revisit with real batch sizes after M1). It bounds what a flooding node can make its holders store. When it's hit, the holder stops pinning that owner's new batches and alerts; it never evicts inside the window. Being per owner, one flooding node can't crowd out backups of the others sharing a holder.
- **Freeze on conflict:** when a holder sees a head that conflicts with one it recorded, it stops expiring that node's pins until an operator clears the freeze.
- **Unfetchable batches:** if a holder can't fetch a gossiped batch within a timeout, it alerts.

Open for M3: the fetch timeout, how operators clear a freeze, and length-prefixing in the score hash.

## Stack and conventions

- Go 1.27, module path `melonlorrd/cairn`. Blocks are stored with the stdlib (no Kubo, no boxo); go-libp2p (keys now, pubsub in M3), `modernc.org/sqlite` (no CGO), `go.yaml.in/yaml/v3`, `log/slog`. File tailing and the CLI use the stdlib only (own tailer; `flag`, no cobra). A journald source (M6) is undecided: go-systemd's `sdjournal` needs CGO, which the rules forbid, and journald cursors aren't file byte ranges, so the batch cursor may need a format change.
- Tooling lives in `flake.nix` (no Makefile). `nix develop` (or direnv) gives the dev shell; `nix build` builds; `nix flake check` runs the tests (`-race`), lint (also type-checked for Linux), the build and the kubo interop check; `nix run .#test-linux` runs the tests on Linux (a vfkit-nix VM on Apple Silicon, natively on a Linux host). A change is done when `nix flake check` passes, and `nix run .#test-linux` too if it touches Linux-specific code (see `docs/testing.md`). Planned: `nix run .#demo` and `nix run .#e2e` on multiple nodes, as vfkit-nix fleets on a Mac and docker compose on a Linux host, with the scenarios written once.
- **Functional core, imperative shell.** Decisions (parsing, redaction, batching, encoding, CIDs, verification, rule evaluation) are pure functions over values: no I/O, no clock, no randomness, no globals. The shell (files, IPFS, network, `time.Now`, signals) gathers inputs, calls the core and performs the effects the core asks for. Core code is tested with plain values, without mocks.
- No comments that restate the code. Names and structure carry the meaning; a comment is only for a *why* the code can't show (a non-obvious constraint, a spec reference, a rejected alternative).
- Errors wrapped with context (`fmt.Errorf("seal batch %d: %w", seq, err)`); no panics outside `main`.
- `context.Context` everywhere; every goroutine exits on cancel.
- `slog` structured fields; never log raw event payloads at info level.
- Table-driven tests. Sealer and verifier need a test per failure mode (edit, delete, reorder, gap, bad sig, non-canonical encoding).
- One config file `/etc/cairn/cairn.yaml`; env overrides use the `CAIRN_` prefix.
- Minimal dependencies.

## Roadmap

- [x] **M1** Single node: collector (auth.log), sealer, IPFS-format block store, `verify`, `cairn init`/`run`, systemd unit, end-to-end test (done 2026-11-30)
- [ ] **M2** Rules engine (Sigma subset), evidence bundles, generic templated webhook notifier; CLI `get`, `status`, `query`, `timeline` with JSON lines and CSV export
- [ ] **M3** Pubsub mesh: heartbeats, head sharing, evidence pinning, batch retention on k holders
- [ ] **M4** v1 hardening: local disk growth, upgrades and format version policy, key loss and recovery, release builds, a load test, an operator doc (threat model, alert runbook). Scope agreed before M4 starts. **v1 is M1–M4.**
- [ ] **M5** Responder actions with audit trail
- [ ] **M6** More sources: journald and the Kubernetes audit log
