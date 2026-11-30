# Decision log

Newest first. One entry per design decision or non-trivial fix.

<!--
## YYYY-MM-DD: <title>
- **Decided:**
- **Alternatives:**
- **Why / what forced it:**
-->

## 2026-11-30: No web UI; CLI with JSON/CSV export; Sigma rules
- **Decided:**
  - **No web UI.** The CLI is the only interface. M2 adds `cairn get` (a batch or evidence bundle), `cairn status` (head `seq`, last seal, collector lag, errors), `cairn query` and `cairn timeline` (filters on time, host, source, action and fields).
  - **Exports:** text for people, **JSON lines** and **CSV** for other tools. Every row carries its batch CID and `seq`, so anything found elsewhere can be proven against the chain with `verify --expect`. Dashboards, if anyone wants them, are the receiver's tool fed from the exports.
  - **Rules are Sigma,** a supported subset designed at the start of M2, replacing the custom YAML rule format the design described.
  - **Roadmap:** the old M4 (web UI) is removed; the old M5 (responder actions) becomes M4.
- **Alternatives:**
  - A web UI: a network listener and authentication on a security tool, attacker-controlled log text rendered in a browser (stored XSS risk), a second tech stack, and dashboards are what other tools already do well.
  - Loki, Prometheus and Grafana: covers review and health well, but too much to set up and maintain for this project.
  - A standard event schema (OCSF, or ECS for Kibana/OpenSearch): considered; not adopted for now. Adding one later is a mapping function behind another `--format`.
  - Cairn's own rule format: works, but can't reuse community rules or move rules between SIEMs.
- **Why / what forced it:** Cairn's unique value is integrity, not display. The CLI is natural for its users (platform engineers), adds no attack surface, and JSON/CSV compose with `jq`, spreadsheets and whatever SIEM someone already runs. Sigma makes detection rules a shared standard instead of a Cairn-only format.

## 2026-11-30: M1 complete
- **Decided:** M1 is done. On the final tree, `nix flake check` (test, lint with shellcheck, build, interop, store-interop, key-interop), `nix run .#test-linux -- --fresh` and `nix run .#e2e` all pass. The end-to-end test installs `cairn` as README.md describes, seals real sshd and sudo events under systemd, verifies with `--node`, stops cleanly, restarts without duplicates, and fails verification on edited, deleted and swapped blocks, a wrong node, and truncation checked with `--expect`.
- **What "done" turned out to mean:**
  - "A valid chain in IPFS" is IPFS-format blocks in our own store, not a running IPFS daemon (see "Block store"); stock kubo reading the stored chain block for block is a checked fact (`store-interop`).
  - The failure modes required by the done-line (edit, delete, reorder, `seq` gap, bad signature, non-canonical encoding) are table-driven tests in `internal/verify`; the end-to-end test adds real on-disk tampering.
- **Known gaps carried into M2 and later:**
  - On a single node, deleting the newest batches and rewriting the head file still verifies; only `--expect` checkpoints or peer-held heads (M3) catch it. The end-to-end test shows both.
  - Root on the box can read the key and re-sign a rewritten history; only peer-held heads (M3) catch it.
  - A password typed as an SSH username is sealed in the clear; redaction is a small pattern list, not a guarantee.
  - The boot clock is evidence, not a guarantee (root can fake what it reads).
  - A journald source is undecided: go-systemd's `sdjournal` needs CGO.
  - A source removed from the config stays in every batch's cursor.
  - `nix run .#e2e` runs only on Apple Silicon (vfkit); Linux hosts get it with the docker compose work.
- **Why / what forced it:** Recorded so M2 starts from what M1 actually guarantees, not from what its one-line goal suggested.

## 2026-11-30: CLI shape, configuration, verify defaults, end-to-end test
- **Decided:**
  - **One binary,** `cairn`, with subcommands (`init`, `run`, `verify`, `version`), instead of separate `cairnd` and `cairn`.
  - **Node key:** `<state dir>/node.key`, mode 0600, as PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`): readable by `openssl`, the Go standard library and Kubo's key import; converted to a libp2p key in code. Rejected: libp2p's protobuf format (opaque outside the libp2p/IPFS world) and a raw seed (a format of our own).
  - **Configuration:** YAML at `/etc/cairn/cairn.yaml` (`go.yaml.in/yaml/v3`, a new module, approved), parsed strictly (unknown keys are an error), with `CAIRN_*` environment overrides.
  - **No config file at the default path** means built-in defaults (state `/var/lib/cairn`, source `auth` at `/var/log/auth.log` with `auth.log.1` rotated), logged; a missing file given with `--config` is an error.
  - **`cairn init` refuses an existing state directory readable by group or others** (it creates new ones as 0700), with the `chmod 700` to run, rather than tightening it silently.
  - **A node key readable by group or others is refused,** as `ssh` refuses loose private keys, with the `chmod` to run.
  - **`cairn verify`** defaults to the local state (head from the head file, expected node ID from the local key), with `--node`, `--head` and repeatable `--expect seq=N,cid=…` overrides. Exit 0 on success, 1 on a verification failure, 2 on usage errors. Its help says that `--node` with an ID recorded at init time is the stronger check, since root on the box could replace key and chain together.
  - **The daemon** (`cairn run`) stops on SIGTERM/SIGINT with exit 0, logs with `slog` to stderr, and warns when the host's zone isn't UTC. It runs one collector per configured source plus the sealer; the first error from any of them cancels all and exits 1, and systemd's `Restart=on-failure` restarts it (the commit order makes a restart lossless). The error group is ~15 lines of standard library rather than `golang.org/x/sync`.
  - **A configured log path missing at startup refuses to start,** naming it; a typo would otherwise run silently and seal nothing from that source. A file missing later (mid-rotation) is still waited for by the tailer.
  - **Service user:** a dedicated `cairn` system user in the `adm` group, declared with `systemd-sysusers` (`deploy/cairn.sysusers`). The unit uses `StateDirectory=cairn` (mode 0700, owned by `cairn`), an empty capability set, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp` and `NoNewPrivileges`. `cairn init` is run as that user.
  - **Rejected for the service user:** root (simpler, but no separation even with capabilities dropped); `DynamicUser` (init can't run as a user that only exists while the service runs, and running init automatically before each start would silently re-create a deleted identity).
  - **End-to-end test:** `nix run .#e2e` cross-compiles `cairn` for Linux, runs it under systemd in the test VM against real ssh and sudo events, checks that verify passes, then tampers with stored blocks and checks that verify fails each time. The real lines it sees become parser fixtures. On a Linux host this comes with the docker compose work.
- **Alternatives:**
  - Flags and environment only in M1: no new module, but the design called for a config file.
  - JSON: standard library, but awkward to edit by hand.
  - Two binaries: two builds to keep in step.
  - `verify` always requiring `--node`: safer, more friction.
  - The end-to-end test inside `test-linux`: slower for every Linux test run.
- **Why / what forced it:** M1 is done only when a real chain, sealed from real auth.log events, verifies and fails on tampering; the end-to-end test is that proof.

## 2026-11-30: Collector loop, bounded polls, cursor handover, every source in every batch
- **Decided:**
  - **Loop:** the collector loop lives in `internal/collect` (a shell `Run` that polls every 250ms, parses each line and sends it to the sealer); the CLI only starts it.
  - **Bounded polls:** each `Poll` reads at most a fixed amount (1 MiB); the rest is read on the next poll. With the blocking send to the sealer, memory stays bounded however far behind the collector is.
  - **Cursor handover:** the starting cursor comes from the sealer, which has already re-hashed, decoded and signature-checked the head batch.
  - **Every batch carries every known source's position:** a source with no lines in a batch gets an empty range at its current position.
  - **Traditional timestamps are read as UTC** (reverses "the host's local zone" in the parsing entry). `cairnd` warns at startup when the host's zone isn't UTC.
- **Alternatives:**
  - The host's local zone: right on non-UTC hosts; identical on UTC hosts, which most servers are.
  - The loop in the CLI: logic in command wiring.
  - Reading to end of file per poll: after a long store outage, one poll could load hundreds of MB.
  - The collector reading the head itself: a second, unchecked path.
  - Cursors only for sources with lines in the batch: harmless with one source, but with two, a head batch holding only source B's lines has no position for A, so a restart would re-seal A's whole file. The batcher has the same blind spot.
- **Why / what forced it:** Resume must be exactly-once for every source, not only for the one that happened to be in the head batch; fixed before M2 adds a second source. Costs about 150 bytes per extra source per batch.

## 2026-11-30: Parsing, escaping and redaction of auth.log lines
- **Decided:**
  - **Timestamps:** RFC 3339 (Debian 13, Fedora) as is. The traditional `Nov 29 15:34:22` takes the host's local zone and the current year, minus one if that puts the line more than a day in the future. Unparseable means the arrival time, with the original text kept in `raw`.
  - **Header:** parsed on every line (host into `Event.Host`, program and PID into `fields`).
  - **Patterns in M1:** `ssh_fail`, `ssh_accept`, `ssh_invalid_user`, `sudo_command`, `sudo_fail`; everything else is `unparsed`.
  - **Escaping:** only lines with invalid UTF-8 are escaped: invalid bytes become `\xNN` and, in those lines only, `\` becomes `\\`, marked by `cairn.escaped`. Valid lines stay byte-exact; escaped lines are exactly reversible.
  - **Usernames** are kept as logged, including invalid ones, even though a password typed into the username prompt can't be told apart from a username.
  - **Secret patterns** in `raw` and every field (password flags and assignments, `Authorization` headers, AWS access key IDs, private-key blocks, passwords in URLs) become `[cairn: redacted <kind>]`, listed in `cairn.redacted`. No hash of the unredacted line is kept anywhere, because short secrets can be brute-forced from a hash.
  - **Priorities for `auth`:** critical `user`, `src_ip`, `command`, `target_user`; normal `port`, `method`, `tty`, `pwd`, `program`, `attempts`, `invalid_user`; low `pid`.
  - **Reserved field names by owner:** `seal` keeps `cairn.raw_len`, `cairn.raw_sha256` and `cairn.rejected` and still rejects them from collectors; collectors may set exactly `cairn.escaped` and `cairn.redacted`.
- **Alternatives:**
  - Plain names (`escaped`, `redacted`) for the collector's flags: could collide with a parser's own fields.
  - Always the arrival time: history read on first start would all be stamped "now".
  - Always escaping `\`: valid lines would no longer match the file.
  - Escaping only invalid bytes: escaped lines become ambiguous.
  - Hashing invalid usernames: protects a mistyped password but destroys attacker usernames as evidence.
  - No pattern redaction in M1.
- **Why / what forced it:** Design invariant 7 (no secrets in events) has to hold before sealing, since sealed batches can't be changed. The realistic leak in auth.log is secrets inside sudo commands. Attacker usernames (`admin`, `oracle`) are evidence worth more than the rare mistyped password.
- **Known gap:** a password typed as a username is sealed in the clear.

## 2026-11-29: Collector tails auth.log files; rotation and resume rules
- **Decided:**
  - **Source:** M1 reads `/var/log/auth.log`, which needs rsyslog. Debian 12+ and Fedora log authentication to journald only, so rsyslog is a stated requirement and the test VM installs it. A journald source comes later.
  - **Detecting new data:** poll every 250ms (stat, read new bytes).
  - **Rotation:** with rename-and-create, the old file is read to its end (its last partial line emitted), then the new file from 0. With copytruncate (same inode, smaller than our offset, or a changed fingerprint), restart at 0.
  - **Resume:** from the head batch's cursor. If the cursor's file is no longer at the path, search the configured rotated names (`auth.log.1`; `.gz` is skipped) by device, inode and fingerprint, finish it, then continue with the current file. If it's nowhere, warn and start the current file at 0: a visible gap in the cursor, never a silent one.
  - **New chain:** start at the beginning of the current file, sealing recent pre-install history.
  - **Lines:** held until `\n`; a line that reaches 64 KiB without one is emitted at that length so memory stays bounded.
- **Alternatives:**
  - journald now: native reading needs CGO; `journalctl -o json` uses journald cursors, not the file cursor we sealed.
  - inotify: Linux-only syscalls, unreliable on some filesystems, still needs polling as a fallback.
  - Jumping to the current file after a crash during rotation: loses the rest of the old file.
  - Starting a new chain at the end of the file: drops recent history.
- **Why / what forced it:** The file cursor design (device, inode, first-line fingerprint, byte ranges) is what makes skipped or truncated log ranges visible; the tailer has to follow it exactly.
- **Known gaps:** lines written between logrotate's copy and its truncate are lost (a race in copytruncate itself). A forced 64 KiB split is the only case where a cursor segment ends mid-line.

## 2026-11-29: Block store: our own files, no network and no IPNS in M1
- **Decided:**
  - **Backend:** `cairnd` keeps blocks itself, standard library only: one file per block under `<state dir>/blocks/<shard>/`, sharded like flatfs, each written atomically (temp file, fsync, rename, fsync dir; a new shard dir also fsyncs its parent). The atomic-write helpers moved from the head file code into `internal/atomicfile` and are shared. No IPFS daemon and no network in M1; M3 adds peer networking on the go-libp2p already in use.
  - **Keys:** base32 of the full CID bytes, so a block can never be found under another codec.
  - **Pin set:** at `<state dir>/pins`, built now even though nothing is ever garbage-collected in M1, so M3 retention has it.
  - **IPFS compatibility** is proven by exporting a stored chain and walking it with stock kubo, not by sharing kubo's on-disk layout.
  - **Publishing:** none in M1. The sealer's publisher does nothing, and the head file is the only head record. M3's design decides whether heads travel by IPNS, by `cairn/heads` pubsub, or both. Nothing is sent to the public IPFS DHT.
- **Alternatives:**
  - An external kubo daemon over its RPC API: a small dependency, but two processes to run.
  - Embedded Kubo: hundreds of modules.
  - `boxo/blockstore` on flatfs: about 19 new modules for caching layers M1 doesn't need.
  - flatfs directly (briefly chosen, then replaced): about 7 new modules, including IPFS's `go-log`/`zap` logging stack, which can't be routed into `slog`; our own version is about 70 lines, the same size as the wrapper flatfs needed.
  - Kubo-compatible keys: only useful if kubo opened our folder directly.
  - Local signed IPNS records now (briefly chosen, then reversed): speculative, because `cairn/heads` may make IPNS redundant in M3, and it would bring `boxo` in solely for that.
  - Publishing to the public DHT: announces which hosts run Cairn and when they are active.
- **Why / what forced it:** One process, no new modules (step 5 leaves `go.mod` unchanged), `slog` as the only logger, and nothing leaving the node.
- **Known gap:** an old head file restored from a backup still goes undetected on a single node (see "Sealer shell"); peer-held heads in M3 close it.

## 2026-11-29: The boot clock is best-effort evidence
- **Decided:** Keep the sealed `clock`, but treat it as evidence, not a guarantee. If the boot ID or `CLOCK_BOOTTIME` can't be read on Linux, the sealer logs a warning and runs without sealing a clock; a Linux batch without `clock` is then itself an anomaly. `nix flake check` also type-checks and lints the code for Linux, because Linux-only files are never compiled on the macOS dev machine.
- **Alternatives:**
  - Refuse to start when the clock can't be read: trades availability for a control a deliberate attacker can defeat anyway.
  - Drop the clock from the format and rely on M3 heartbeats: simpler, but loses cheap detection of clock jumps and careless tampering.
- **Why / what forced it:** The earlier entry claimed "a clock root can't set". Nobody can set `CLOCK_BOOTTIME`, but root can bind-mount a fake `boot_id` or run the sealer in a time namespace with an offset boot clock, and can replace the binary anyway. The clock still catches NTP steps, VM resumes and careless resets (`date -s` plus a restart), which is most of what happens in practice.
- **Mitigation for the deliberate attacker:** M3 peers. Heartbeats are timed by the receiving peers' clocks, so a node going silent is recorded by machines the attacker doesn't control, and peers' copies of heads and recent batches make a later rewrite conflict. Remaining limit: a node that keeps running a modified agent can seal whatever it likes from then on; it can't erase what was sealed and replicated before.

## 2026-11-29: Sealer package, startup checks, rejected lines, publishing
- **Decided:**
  - **Package:** the sealer loop lives in a new package, `internal/sealer`. It imports `seal` (format and batcher) and `verify` (signature check); `seal` stays free of `verify`.
  - **Startup:** take an exclusive `flock` on `<state dir>/lock` (refuse if held); read the head file; unless the chain is empty, fetch the head block, re-hash it against the file's CID, decode it, check its `seq` against the file and its signature against our node ID; re-publish the head; resume from its cursor. Any mismatch refuses to start. An unreachable store is retried with backoff, at startup as at runtime.
  - **Rejected lines:** content errors (too large, reserved or too many fields, invalid UTF-8, zero time) are sealed as an `action: "rejected"` event with `cairn.rejected` (the reason), `cairn.raw_len` and `cairn.raw_sha256`, built in the core by `Batcher.AddRejected`. Errors in the line itself (source name, byte range) mean a collector bug and stop the daemon.
  - **Publishing** never blocks sealing: a failure is logged, and the next commit and every startup publish again.
- **Alternatives:**
  - The startup signature check in the CLI: sealer logic in command wiring.
  - Duplicating the signature check in `seal`: breaks "verify owns every signature rule".
  - Failing fast when the store is unreachable at startup: breaks when kubo starts after `cairnd`.
  - No lock: two daemons on one state dir would fork the chain.
  - Retrying a publish until it succeeds: a stalled IPNS would stop sealing.
- **Why / what forced it:** `verify` imports `seal`, so the check can't live in `seal`. A broken line can't be covered honestly, while a bad event inside a good line can.

## 2026-11-29: Sealer shell: head file, commit order, failures, clocks
- **Decided:**
  - **Head file:** `<state dir>/head` (default `/var/lib/cairn/head`, mode 0600) holds `{"v":1,"seq":N,"cid":…}`, written atomically (temp file, fsync, rename, fsync dir). `cairn init` writes the key and an explicit empty-chain head `{"v":1,"seq":-1}`; a missing or corrupt head file always refuses to start. On start the sealer fetches the head block, checks its `seq` against the file and its signature against our key, and resumes from its cursor.
  - **Per-batch order:** sign, store, write the head file, `Commit`, publish. The head is re-published on every start, so a crash before publishing self-heals.
  - **Rejected lines:** sealed as a replacement event (`action: "rejected"`) with the reason and the original length and sha2-256, without the text, so cursor coverage stays honest.
  - **Bugs** (`ErrBatchTooLarge`, encoding or signing errors): the daemon stops with a clear error; a crash loop is accepted over silently skipping data.
  - **Store or head write down:** retry the same batch forever with backoff (1s up to 30s). The batcher refuses lines meanwhile, so the collector stops reading and unread lines wait in the log file; nothing is buffered in memory.
  - **Clocks:** Linux only (`CLOCK_BOOTTIME`, `boot_id`); other systems use Go's monotonic clock and seal no clock. Per-OS files use `//go:build` and keep the `*_shell.go` name.
- **Alternatives:**
  - `cairn init` sealing genesis: needs IPFS at init time.
  - Dropping rejected lines: the cursor would cover bytes the chain says nothing about.
  - Skipping a batch that hits a bug: silently loses data.
  - An in-memory queue while the store is down: needs a size limit and loses its contents on crash; the log file already holds the lines.
  - OS file-name suffixes (`_linux.go`): would break the `*_shell.go` lint exemption.
- **Why / what forced it:** Every crash point must leave a chain with no `seq` gap and every line sealed exactly once. Unread lines are safest where they already are.
- **Known gaps:** restoring an older valid head file makes the sealer fork its own history; peer-held heads (M3) catch it. A log file rotated away during a long store outage loses its unread lines; the cursor's fingerprint makes that visible.

## 2026-11-29: Batcher timing and commit order
- **Decided:**
  - Windows and the idle timer are measured on the monotonic clock; the wall clock only labels batches.
  - The batcher hands out one unsigned batch at a time (`seq` and `prev` filled) and waits for `Commit(blockCID)` before sealing again; `Add`/`Tick` in between fail with `ErrUncommitted`.
  - The batcher updates itself in place (pointer methods) instead of returning a new value per call. It stays a pure core: no I/O or clock, same inputs give the same outputs, and a rejected line changes nothing.
- **Alternatives:**
  - Wall-clock windows: an NTP step back keeps a window open for as long as the step; a step forward closes every window at once.
  - Preparing batch N+1 before N is committed: impossible, because `prev` is N's block CID, which exists only after signing.
  - Value methods returning a copy: copying the pending events and cursor on every line is quadratic work under flood, the problem the running size sum avoids.
  - Moving the last event to the next batch when the final size check fails: the estimate is an upper bound (exact header, fixed margins for signing and clock digits), so that path can only be reached by a bug, and it fails with `ErrBatchTooLarge` instead.
- **Why / what forced it:** Clock jumps must not change batching, and the chain must have exactly one `prev` per `seq`.

## 2026-11-29: Event field limits and priorities
- **Decided:**
  - Each event has at most 32 `fields`; each value at most 4 KiB; all values together at most 8 KiB. All configurable.
  - When over budget, the budget goes by priority tier (critical, then normal, then low), from a per-source field schema in the batcher config that each parser declares. Fields not in the schema are normal.
  - Within a tier the budget is shared fairly (water-filling): short values are never cut, the longest shrink to the same length. Once a tier has to be cut, later tiers get only the marker. No guaranteed minimum for critical fields.
  - Cut values keep head and tail around an elision marker.
  - `cairn.*` field names are reserved; events that already carry them are rejected.
  - Config validation requires the worst-case event (every byte encoding as 6, a control byte becoming `\u0001`) plus 16 KiB headroom to fit the batch cap; an event that still doesn't fit (only possible if a parser breaks the 64-byte name or 256-byte host/source/action assumption) fails with `ErrEventTooLarge`.
  - Events are validated (UTF-8, non-zero time) on arrival, so one bad event can't poison a pending batch.
  - Parser guideline: fields an attacker fully controls and that carry little meaning (user agent, free-form text) are low.
- **Alternatives:**
  - 256 bytes per value: cuts sudo commands, paths and Kubernetes URIs, the values M2 rules match on.
  - 1 KiB per value without a total budget: simpler, but a larger worst case and long single values still cut.
  - Fair sharing alone (P2) with tiers added later: the sharing rule isn't part of the format, so it could be added without a `v` bump.
  - Alphabetical cutting: arbitrary priority.
  - "A quarter of the cap" as the raw limit: wrong, because escaping can grow a string 6×.
- **Why / what forced it:** Product view: a SIEM should keep the fields analysts and rules care about by design, not because the budget happened to suffice, and an attacker chooses when the budget is tight. Truncation never loses evidence outright: `raw` keeps the full line (or its head, tail and hash).

## 2026-11-29: Batches carry a clock root can't set
- **Corrected** by "The boot clock is best-effort evidence": root can't set the clock, but can fake what the sealer reads.
- **Decided:** Every batch records the Linux `boot_id` and `CLOCK_BOOTTIME` (nanoseconds since boot, counts through suspend, not settable) at the window's start and end, next to the wall-clock `ts_start`/`ts_end`. Absent on non-Linux. Information only, like the wall clock: verify doesn't check it. `golang.org/x/sys/unix` becomes a direct dependency, read only from a shell file.
- **Alternatives:** Wall clock only. An explicit "restarted" flag on the first batch after a start (shows restarts but not wall-clock jumps within a run).
- **Why / what forced it:** An attacker who kills the agent, acts, sets the wall clock back and restarts can make the downtime vanish from the chain's timeline. The sealed lines aren't lost (the cursor resumes), but the gap is. With a boot-time clock, a process restart shows as a jump between batches, a reboot as a new `boot_id`, and a wall-clock jump as wall time and boot time moving by different amounts.
- **Limit:** root can replace the agent binary and fake these fields too. And bytes past the cursor can be edited while the agent is down; truncation and file replacement are detected via the cursor, quiet edits of not-yet-sealed lines aren't. Only a running agent and peers (M3) close that window.

## 2026-11-29: Batcher sizing, huge events, every line sealed, windows
- **Decided:**
  - **Size:** each event is encoded once on arrival and the batch size is a running sum (fixed part + cursor + event sizes + separators); the real `Encode` at seal time is the final check, and an event that doesn't fit moves to the next batch.
  - **Limits:** 512 KiB cap (configurable, hard ceiling 1 MiB, kubo's default block limit); per-event `raw` limit 16 KiB. (Corrected in "Event field limits and priorities": the bound is a 6× worst case, not a quarter of the cap.)
  - **Huge events:** `raw` over the per-event limit keeps its first and last 8 KiB around a marker; the full line's length and sha2-256 go in `fields` (`cairn.raw_len`, `cairn.raw_sha256`).
  - **Every line read is sealed;** unrecognised lines get `action: "unparsed"`.
  - **Windows:** a window opens with the first line after the last seal and closes after 10s or at the cap. An idle batch after 60s spans the previous `ts_end` to now. After a restart, windows start at the restart time, never claiming the downtime. `ts_end = max(now, ts_start)`.
- **Alternatives:**
  - Re-encoding the whole batch per event: quadratic work, a CPU-amplification target during a flood.
  - Keeping only the head of an oversized line: padding first hides the payload.
  - Dropping oversized events: less information.
  - Oversized batches: unfetchable by holders, so an attacker could make their own activity unreplicable.
  - Sealing only recognised events: an unrecognised exploit probe would be covered by the cursor but missing from the chain, and new rules couldn't be run over history.
- **Why / what forced it:** Every batch must stay fetchable and the sealer must keep up under flood. Sealing every line makes the chain the full record for its byte ranges, which is what `cairn reindex` and future rules need.

## 2026-11-29: Collector cursors are sealed in every batch
- **Decided:** Each batch carries `cursor`: per source name, a list of segments `{file, from, to}` giving the exact byte range of each file the batch covers. A file is identified by device, inode and the sha2-256 of its first line. A rotation inside one window gives two segments; an empty batch has `from == to`. Offsets always end on a line boundary. On restart the sealer resumes from the head batch's cursor; the only local state is a head file (head CID and `seq`). Checking that cursors join up across batches is deferred to M2 or later; the data is sealed from the first batch.
- **Alternatives:**
  - A local state file holding the head and the offsets, written atomically: no format change, but a second source of truth (a restored old state file makes the sealer fork its own chain), and root can move an offset forward to skip lines without leaving a trace.
  - Only the end offset per source: a batch's own range would depend on the previous batch, and a rotation inside one window can't be expressed.
  - Identify files by device and inode only: inode numbers are reused after logrotate deletes an old file, so a restart can resume in the wrong file and silently skip its first bytes. The first-line hash catches that, and copytruncate too.
  - Identify files by path: rotation renames them.
- **Why / what forced it:** Sealing offsets with the events commits both in one step, so a crash can't lose or duplicate lines. It also makes the chain evidence of log coverage: a skipped byte range becomes visible. It's cheap only before the format freezes at the end of M1.
- **Known gap:** a source whose file has no complete first line yet has no fingerprint and must not be resumed by identity alone (collector, step 6).

## 2026-11-29: Sealer batching, empty windows, time and missing state
- **Decided:**
  - A batch closes at the end of its time window (default 10s) or when its encoded size reaches a cap (default 512 KiB), whichever comes first.
  - Empty windows are skipped, but after an idle time (default 60s) an empty batch is sealed as proof the agent is alive.
  - `ts_start`/`ts_end` are the sealer's clock and are information only in M1: verify checks no time ordering; the sealer clamps so `ts_start ≤ ts_end` if the clock jumps back. Event `ts` is unconstrained.
  - If the head file is missing or corrupt, the daemon refuses to start.
- **Alternatives:**
  - Time-only windows: a flood of failed logins could produce a batch above kubo's ~1 MiB block limit, which seals fine but can't be fetched by holders.
  - Count-only batches.
  - Sealing every empty window: about 8,640 batches a day.
  - Skipping empty windows entirely: "agent killed" and "nothing happened" look the same.
  - Verify requiring continuous, forward-moving windows: a clock jump or a restart would look like tampering.
  - Starting a new genesis when state is missing: a wiped node would look like a fresh one.
- **Why / what forced it:** The size cap keeps every batch fetchable by peers. The idle batch bounds the "was it down or quiet?" ambiguity to 60s at most 1,440 extra batches a day. Live silence detection comes from M3 heartbeats.

## 2026-11-29: M2 notifier is a generic templated webhook, not Slack
- **Decided:** M2 ships one configurable webhook notifier (URL, method, headers, a Go template for the body) instead of a Slack integration. It's tested against a local webhook server.
- **Alternatives:** Built-in Slack (and later Discord) notifiers: one integration per service, each with its own payload format and test setup.
- **Why / what forced it:** Any service, including a local test server, can be targeted by configuration alone, and testing needs no outside account.
- **Open for M2:**
  - Template package: `text/template` (stdlib) rather than `html/template`, which escapes for HTML and corrupts JSON bodies.
  - Escaping: alert fields carry attacker-controlled text (an SSH username), so values placed into a JSON body must go through a JSON-encoding template function, or a crafted username can inject fields or break the payload.
  - Secrets in URLs and headers (tokens): kept out of logs and of anything sealed or gossiped.
  - Delivery: timeout, retries with backoff, and what happens when a webhook stays down (the alert is still sealed and gossiped; delivery failure is logged, not fatal).

## 2026-11-29: How verify walks the chain
- **Decided:**
  - **A step function in the core, a loop in the shell:** `verify.Step(state, cid, bytes)` checks one block and returns the next CID. The shell fetches the next block and calls it again until genesis.
  - **`prev`, head and checkpoints are block CIDs** (the hash of the stored bytes with `sig`). The content CID (without `sig`) is only the signing payload.
  - **Every block is re-hashed in the core** with seal's fixed prefix and compared to the requested CID; the store is never trusted.
  - **Optional checkpoints** (`--expect seq=N,cid=…`): the batch at that `seq` must match, and a head below it means truncation.
  - **Stop at the first failure.** Resolves the open question from "Functional core, imperative shell".
- **Alternatives:**
  - The shell hands the core a map of all blocks: the shell would have to decode `prev` to know what to fetch, which moves verification logic into the shell.
  - The core takes a `fetch` function: the inject-the-I/O style rejected earlier.
  - `prev` as a content CID: IPFS couldn't follow it, so we'd need a separate index.
  - Trust kubo's hash checks (`Datastore.HashOnRead`): off by default, and it's a config setting on the box the attacker controls.
  - Re-hash with the requested CID's own hash function: an outside head or checkpoint could name a weak or identity hash.
  - Collect every error: errors after the first broken link come from unverified data.
- **Why / what forced it:**
  - A hash chain only catches deleting the *newest* batches if the head is anchored from outside; checkpoints give M1 that anchor and become peer heads in M3.
  - Re-hashing is the only check that catches root editing a block in place and re-signing it with the real key: decode, signature and `seq` all still pass.

## 2026-11-29: Batch signing identity
- **Decided:**
  - **Expected identity:** verify takes the key from the ed25519 peer ID in `node_id` and *also* requires `node_id` to equal an expected node ID passed in by the caller (`verify.CheckSig(batch, expected)`). `seal.Sign()` sets `node_id` from the signing key.
  - **Ed25519 only:** RSA and secp256k1 node IDs are rejected.
  - **One key per chain, no rotation in v1:** a new key means a new chain, and an operator decides about the old one.
  - **The key is created only by `cairn init`:** the daemon refuses to start without one (implemented with the CLI/sealer).
- **Alternatives:**
  - Self-certifying only (trust whatever key `node_id` names): an attacker can generate a new key and write a complete, internally valid replacement chain under it.
  - In-chain rotation (a batch signed by the old key naming the new one). Considered and deferred: it doesn't recover from a compromised key (the attacker can sign a rotation too), it makes the expected signer depend on earlier batches, and since the batch key *is* the libp2p identity, rotating it changes the peer ID, the allowlist and the rendezvous holder set. Revisit in M3 or later with a `v: 2` bump.
  - Any libp2p key type: RSA peer IDs are hashes, so verify would need a key lookup.
  - Generating the key on first start: a deleted key would silently become a new identity and a new genesis, which looks like a fresh node instead of an attack.
- **Why / what forced it:** The expected-identity check is the only thing that catches a forged chain. Known limit: root on the box can read the real key and re-sign a rewritten history; only peer-held heads (M3) catch that.

## 2026-11-29: Encode rejects zero timestamps
- **Decided:** `seal.Encode()` fails with `ErrZeroTime` if `ts_start`, `ts_end` or any event `ts` is Go's zero time (`0001-01-01T00:00:00Z`). When the collector can't parse a line's time it uses the receive time and keeps the original text in `raw`.
- **Alternatives:** Allow the zero time to mean "unknown". Rejected: "unknown" and "parser bug" become indistinguishable.
- **Why / what forced it:** Traditional auth.log lines have no year or time zone, so the collector will sometimes fail to parse. A silently unset time would be sealed permanently (batches are immutable), would fall outside every detection window (a brute force could slip under the threshold), and would still verify. Rejecting it makes the bug fail loudly at seal time.
- **Deferred to step 4:** whether `ts_start ≤ ts_end` and "event `ts` within the window" are enforced. Not in `Encode`: clock jumps and the receive-time fallback can put real events outside the window, and rejecting them would drop evidence.

## 2026-11-29: Verify owns every signature rule
- **Decided:** `seal.Decode()` checks structure only and accepts a `sig` of any length (or none). `internal/verify` rejects missing, wrong-length and invalid signatures (`ErrBadSig`).
- **Alternatives:** Decode rejects a `sig` that isn't 64 bytes. Gives an earlier, clearer error, but splits the signature rules across two layers, and verify must still handle a missing `sig`.
- **Why / what forced it:** The outcome is the same either way (the batch is rejected); only the layer differs. One place for all signature rules is easier to review as tier 1 and can't drift into a gap where one layer was fixed and the other wasn't.

## 2026-11-29: Lint enforces the functional core / imperative shell split
- **Decided:** Shell files are named `*_shell.go`; every other non-test file is core. golangci-lint `depguard` blocks `os`, `io/fs`, `net`, `syscall`, `log`, `math/rand`, `crypto/rand` in core files; `forbidigo` blocks `time.Now` and the other clock/timer functions. `cmd/cairn/main.go` split into `dispatch.go` (core) and `main_shell.go` so the rule has no exceptions.
- **Alternatives:** Separate core and shell packages (e.g. `seal` and `sealer`): clear boundaries but twice the packages. Document the rule and rely on review: nothing stops drift.
- **Why / what forced it:** The reviewer asked for the structure to be obvious. A lint rule makes "core does no I/O" a property `nix flake check` proves on every change. What lint can't check, shell files staying thin and no mutable globals, stays a review item.

## 2026-11-29: Batch strings must be valid UTF-8
- **Decided:** `seal.Encode()` rejects any string (batch or event field, `fields` key or value) that isn't valid UTF-8. `raw` stays a string. The collector (step 6) escapes invalid bytes as visible `\xNN` text before sealing.
- **Alternatives:** Let the codec handle it. Replace bad bytes with U+FFFD in the collector: loses the attacker's actual bytes. Store `raw` as DAG-JSON bytes: lossless but unreadable, about a third larger.
- **Why / what forced it:** go-ipld-prime's dagjson encoder silently replaces invalid UTF-8 with an escaped `�`; decoding and re-encoding then writes U+FFFD as raw UTF-8, so the bytes differ. With strict canonical verification, an attacker logging in with a username containing `0xff` would make an honest batch fail `cairn verify`: cheap false tamper alarms, and the evidence altered. Found by probing the codec before writing 2a.
- **Open for step 6:** `\xNN` escaping makes a literal backslash in a log line ambiguous unless backslashes are escaped too.

## 2026-11-29: Batch format v1 details
- **Decided:**
  - CID is CIDv1, dag-json codec, sha2-256, over the batch encoded without `sig`.
  - `sig` is ed25519 with the node's libp2p key over `"cairn-batch-v1:" ‖ cid.Bytes()`, stored as DAG-JSON bytes (`{"/":{"bytes":…}}`).
  - Events have fixed core fields (`ts`, `host`, `source`, `action`, `raw`) plus `fields` (string → string) for source-specific values.
  - Empty values are omitted; `prev` is always present, `null` only for genesis.
  - Timestamps are UTC RFC 3339 with exactly 9 fractional digits. `seq` is `int64`, negative values rejected.
  - A golden batch in `internal/seal/testdata/` is checked against stock kubo (`checks.interop`).
- **Alternatives:** blake3 (weaker IPFS tooling support, speed irrelevant at this size). Stdlib ed25519 now, libp2p key in M3 (forces a `node_id` and key format change later). Signing the bare CID (the same key signs pubsub messages, so signatures could be confused across contexts). One flat Event struct (grows with every source). `sig` as a base64 string (meaning lives only in convention; padding variants). Genesis without a `prev` key (verify can't tell "genesis" from "lost its prev"). `uint64` seq (IPLD ints are signed; one more conversion).
- **Why / what forced it:** Each of these changes every CID, so they had to be fixed before the first chain exists. Kubo interop makes "our CID is the standard one" a checked fact instead of an assumption.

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
