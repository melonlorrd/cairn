# Cairn

A tiny, tamper-evident SIEM for platforms, written in Go.

An agent on each node collects security-relevant events (auth logs first), seals them into a signed
hash chain stored on IPFS, and detects attacks with simple rules. Nodes gossip heartbeats and chain
heads over libp2p, and keep copies of each other's recent history, so wiping or rewriting a node's
logs is detectable from its peers. IPFS gives content addressing (a CID is a hash) and "fetch and
verify from any peer"; search uses SQLite.

## Status

Early development, milestone **M1** (single node). Not usable as a SIEM yet.

| Done | Not yet |
|---|---|
| Canonical batch format, signing, kubo interop check | `cairn run`, the daemon (step 7) |
| `verify`: catches edits, deletions, reordering, `seq` gaps, bad signatures, non-canonical encoding, forged chains, truncation against checkpoints | End-to-end test in the Linux VM (step 7) |
| Sealer: batching, size and field limits, head file, crash-safe commit order, boot clock | |
| Block store (IPFS-format blocks as files, pins; read by stock kubo in a check) | |
| auth.log tailer: rotation, copytruncate, resume from the sealed cursor | |
| auth.log collector: sshd and sudo parsing, reversible escaping, secret redaction, wired to the sealer | |
| `cairn init`: node key (PKCS#8 PEM, checked with openssl), empty chain, YAML config | |
| `cairn verify`: local or `--node` identity, `--head`, `--expect` checkpoints, exit 0/1/2 | |

The full roadmap (M1–M5) is in [`docs/design.md`](docs/design.md#roadmap).

## Running Cairn

Not possible yet: the daemon and CLI arrive at the end of M1. This section will cover installing
`cairn init`, `cairn run`, the systemd unit in `deploy/`, configuration (`/etc/cairn/cairn.yaml`,
`CAIRN_*` environment overrides) and `cairn verify`.

## Development

Requirements: [Nix](https://nixos.org/download/) with flakes. For the Linux tests, an Apple Silicon
Mac (they run in a [vfkit-nix](https://github.com/melonlorrd/vfkit-nix) VM) or a Linux host.

```sh
nix develop               # dev shell: Go 1.27, gopls, golangci-lint, and vf on Apple Silicon
nix flake check           # tests with -race, lint (also for Linux), build, kubo interop
nix run .#test-linux      # the test suite on Linux; add -- --fresh for a clean VM
nix build                 # ./result/bin/cairn
```

What to run when, and how the Linux VM works: [`docs/testing.md`](docs/testing.md).

## Repository layout

| Path | |
|---|---|
| `cmd/cairn` | CLI (currently only `cairn version`) |
| `internal/event` | The shared `Event` type |
| `internal/seal` | Batch format, signing, size limits, the batcher, the head file |
| `internal/sealer` | The sealing loop: startup checks, commit order, retries, lock, clocks |
| `internal/verify` | Chain verification |
| `internal/store` | Block store and pin set |
| `internal/collect` | The auth.log collector: tailer, parser, escaping, redaction, the loop |
| `internal/atomicfile` | Crash-safe file replacement, shared by the head file and the store |
| `deploy/` | vfkit-nix VM definitions (later: the systemd unit and the multi-node demo) |
| `docs/` | Design, decisions, testing |

The code follows *functional core, imperative shell*: files ending in `_shell.go` do I/O, every
other file is pure, and lint enforces it. File-by-file detail:
[`docs/design.md`](docs/design.md#code-layout).

## Documentation

- [`docs/design.md`](docs/design.md): architecture, batch format, chain invariants, conventions
- [`docs/log.md`](docs/log.md): design decisions, with the alternatives and the reasons
- [`docs/testing.md`](docs/testing.md): test commands, when each is required, troubleshooting
- [`AGENTS.md`](AGENTS.md): how changes are made in this repository (AI-assisted, human-decided)

## License

MIT, see [`LICENSE`](LICENSE).
