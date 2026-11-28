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
    S --> I[(IPFS node<br/>embedded Kubo)]
    S --> X[(SQLite index)]
    S --> P{{libp2p pubsub}}
    D --> R[Responder<br/>evidence + actions]
    R --> I
    R --> N[Notifiers<br/>Slack / Discord]
    R --> P
```

| Component | Package | Responsibility |
|---|---|---|
| Collector | `internal/collect` | One goroutine per source. Tails, parses, redacts, emits `event.Event`. |
| Sealer | `internal/seal` | Batches events, links each batch to the previous CID, writes to IPFS, updates the head. |
| Store | `internal/store` | Thin wrapper over embedded IPFS (add, get, pin, IPNS publish). |
| Index | `internal/index` | SQLite. Events + batch CID for fast queries. Never the source of truth. |
| Detector | `internal/detect` | Loads YAML rules, evaluates sliding-window conditions. |
| Responder | `internal/respond` | Evidence bundles, actions, notifications. |
| Mesh | `internal/mesh` | libp2p pubsub: heartbeats, chain heads, alerts. |
| Verify | `internal/verify` | Chain verification. |
| CLI | `cmd/cairn` | `cairnd` daemon and `cairn` (verify, get, query, rules, reindex). |

Other dirs: `internal/event` (shared Event type), `rules/` (built-in rules), `deploy/` (systemd unit, 3-node docker-compose demo).

## Hash chain

Each batch stores the CID of the previous batch. The newest batch CID is the **head**, published via IPNS and pubsub.

Batch format (DAG-JSON). The codec sorts map keys by their UTF-8 bytes and strips whitespace, so struct field order never reaches the encoded bytes. The example below is shown in that encoded order:

```json
{
  "events": [ { "action": "ssh_fail", "host": "…", "raw": "…", "source": "auth", "ts": "…", "user": "…" } ],
  "node_id": "12D3KooW…",
  "prev": { "/": "bafy…c3" },
  "seq": 43,
  "sig": "base64(ed25519(node_key, cid_of_batch_without_sig))",
  "ts_end": "2026-11-25T17:40:10Z",
  "ts_start": "2026-11-25T17:40:00Z",
  "v": 1
}
```

### Invariants

1. **Never mutate a written batch.** Append-only; corrections are new events.
2. **`prev` is mandatory** except genesis (`seq: 0`, `prev: null`).
3. **`seq` increases by exactly 1.** Gaps fail verification.
4. **Canonical encoding only** via `seal.Encode()`. Hand-marshalled JSON gives a different CID.
5. **The index is derived.** Everything in SQLite is rebuildable with `cairn reindex`.
6. **Head goes off-box.** Every head update is published to IPNS and `cairn/heads`.
7. **No secrets in events or bundles.** Redaction runs in `internal/collect/redact.go` before sealing.

### Verification

`cairn verify` walks head → genesis and fails on: CID mismatch (edit), non-canonical bytes (re-encoding the decoded batch with `seal.Encode()` must reproduce the stored bytes exactly), broken/missing `prev` (delete), `seq` gap or regression, bad signature, local head differing from peer-reported heads (rewrite).

## Alert flow

```mermaid
sequenceDiagram
    participant Col as Collector
    participant Det as Detector
    participant Res as Responder
    participant IPFS as IPFS
    participant Out as Slack / pubsub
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

Rule format (in `rules/`; each rule needs a fixture in `internal/detect/testdata/`):

```yaml
id: ssh_bruteforce
description: Repeated failed SSH logins from one IP
severity: high
match: { source: auth, action: ssh_fail }
window: 60s
group_by: [src_ip]
threshold: 5
evidence: [auth_tail, ps, ss]
actions:
  - block_ip: { field: src_ip, ttl: 1h }   # optional, off by default
```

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

- Go 1.27, module path `melonlorrd/cairn`. Embedded Kubo/boxo, go-libp2p-pubsub, go-systemd sdjournal, `modernc.org/sqlite` (no CGO), `go.yaml.in/yaml/v3`, `log/slog`. File tailing and the CLI use the stdlib only (own tailer; `flag`, no cobra).
- Tooling lives in `flake.nix` (no Makefile). `nix develop` (or direnv) gives the dev shell; `nix build` builds; `nix flake check` runs the tests (`-race`) and lint; `nix run .#demo` runs the demo. A change is done when `nix flake check` passes.
- **Functional core, imperative shell.** Decisions (parsing, redaction, batching, encoding, CIDs, verification, rule evaluation) are pure functions over values: no I/O, no clock, no randomness, no globals. The shell (files, IPFS, network, `time.Now`, signals) gathers inputs, calls the core and performs the effects the core asks for. Core code is tested with plain values, without mocks.
- No comments that restate the code. Names and structure carry the meaning; a comment is only for a *why* the code can't show (a non-obvious constraint, a spec reference, a rejected alternative).
- Errors wrapped with context (`fmt.Errorf("seal batch %d: %w", seq, err)`); no panics outside `main`.
- `context.Context` everywhere; every goroutine exits on cancel.
- `slog` structured fields; never log raw event payloads at info level.
- Table-driven tests. Sealer and verifier need a test per failure mode (edit, delete, reorder, gap, bad sig, non-canonical encoding).
- One config file `/etc/cairn/cairn.yaml`; env overrides use the `CAIRN_` prefix.
- Minimal dependencies.

## Roadmap

- [ ] **M1** Single node: collector (auth.log), sealer, IPFS store, `verify`
- [ ] **M2** Rules engine, evidence bundles, Slack webhook
- [ ] **M3** Pubsub mesh: heartbeats, head sharing, evidence pinning, batch retention on k holders
- [ ] **M4** Web UI: timeline, verify button, evidence browser
- [ ] **M5** Responder actions with audit trail
