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
| Canonical batch format, signing, kubo interop check | |
| `verify`: catches edits, deletions, reordering, `seq` gaps, bad signatures, non-canonical encoding, forged chains, truncation against checkpoints | |
| Sealer: batching, size and field limits, head file, crash-safe commit order, boot clock | |
| Block store (IPFS-format blocks as files, pins; read by stock kubo in a check) | |
| auth.log tailer: rotation, copytruncate, resume from the sealed cursor | |
| auth.log collector: sshd and sudo parsing, reversible escaping, secret redaction, wired to the sealer | |
| `cairn init`: node key (PKCS#8 PEM, checked with openssl), empty chain, YAML config | |
| `cairn verify`: local or `--node` identity, `--head`, `--expect` checkpoints, exit 0/1/2 | |
| `cairn run` under systemd: dedicated user, no capabilities, read-only filesystem; every line sealed exactly once across restarts | |
| End-to-end test (`nix run .#e2e`): real install, real logins, verify, tampering | |

The full roadmap (M1–M5) is in [`docs/design.md`](docs/design.md#roadmap).

## Running Cairn

Requirements: Linux with systemd, and rsyslog writing `/var/log/auth.log`. Debian 12+ and Fedora
log authentication to journald only, so install it first (`apt install rsyslog`).

1. **Build and install the binary.** From a checkout, with Go 1.27 or `nix develop`:

   ```sh
   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o cairn ./cmd/cairn   # or GOARCH=amd64
   sudo install -m 0755 cairn /usr/local/bin/cairn
   ```

2. **Create the service user** `cairn` (a system user in the `adm` group, so it can read
   `auth.log`):

   ```sh
   sudo install -m 0644 deploy/cairn.sysusers /usr/lib/sysusers.d/cairn.conf
   sudo systemd-sysusers
   ```

3. **Initialise the node as that user.** This creates the node key and an empty chain; `cairn run`
   refuses to start without them.

   ```sh
   sudo install -d -o cairn -g cairn -m 0700 /var/lib/cairn
   sudo -u cairn cairn init
   ```

   **Record the printed node ID somewhere off this machine.** `cairn verify --node <id>` with that
   ID catches a chain re-signed with a replaced key, which the local key alone cannot.

4. **Install and start the service:**

   ```sh
   sudo install -m 0644 deploy/cairn.service /etc/systemd/system/cairn.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now cairn
   ```

5. **Check it:**

   ```sh
   systemctl status cairn
   journalctl -u cairn
   sudo -u cairn cairn verify --node <id>
   ```

**Configuration** is optional. Without `/etc/cairn/cairn.yaml`, the defaults apply (state in
`/var/lib/cairn`, `/var/log/auth.log` with `auth.log.1` as its rotated name). Unknown keys are an
error. `CAIRN_STATE_DIR` overrides the state directory.

```yaml
state_dir: /var/lib/cairn
sources:
  - name: auth
    path: /var/log/auth.log
    rotated: [/var/log/auth.log.1]
```

Notes:

- Traditional syslog timestamps (`Nov 29 15:34:22`) are read as UTC; `cairn run` warns if the host's
  zone isn't UTC.
- The node key is PKCS#8 PEM: `sudo openssl pkey -in /var/lib/cairn/node.key -noout -text` (OpenSSL
  3; macOS's built-in LibreSSL can't read ed25519 keys).
- The unit runs without capabilities, with a read-only filesystem except `/var/lib/cairn`, and no
  network (M1 keeps the chain on the node; see `docs/design.md`).

## Development

Requirements: [Nix](https://nixos.org/download/) with flakes. For the Linux tests, an Apple Silicon
Mac (they run in a [vfkit-nix](https://github.com/melonlorrd/vfkit-nix) VM) or a Linux host.

```sh
nix develop               # dev shell: Go 1.27, gopls, golangci-lint, and vf on Apple Silicon
nix flake check           # tests with -race, lint (also for Linux), build, kubo interop
nix run .#test-linux      # the test suite on Linux; add -- --fresh for a clean VM
nix run .#e2e             # M1 acceptance: install, seal real logins, verify, tamper (fresh VM)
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
| `deploy/` | The systemd unit and sysusers file; vfkit-nix VM definitions (later: the multi-node demo) |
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
