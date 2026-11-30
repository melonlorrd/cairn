# Testing

Every test entry point is a plain Nix command; none needs an AI agent.

| Command | What it runs | Where | Time |
|---|---|---|---|
| `nix flake check` | `go test -race ./...`, golangci-lint (also type-checked and linted for Linux), the build, and two kubo checks: the golden batch re-encodes identically, and a chain exported from our store is accepted block for block and walked from head to genesis | Nix sandbox on the host, no network, no VM | about 1 min |
| `nix run .#test-linux` | `go test -race -count=1 ./...` on Linux, so `//go:build linux` code actually runs | Apple Silicon Mac: the `cairn-test` vfkit VM. Linux host: natively | warm about 10 s, first run or `--fresh` about 1–2 min |
| `nix run .#e2e` | The M1 acceptance check: installs `cairn` as README.md describes (sysusers, `cairn init` as user `cairn`, the systemd unit), seals real sshd and sudo events, checks `verify --node`, a clean stop and a lossless restart, then tampers with copies of the chain (edited, deleted and swapped blocks, wrong node, truncation with and without `--expect`). Also refreshes the parser fixture from the real lines. | Apple Silicon Mac: a fresh `cairn-e2e` VM, destroyed afterwards (`-- --keep` keeps it). Linux hosts: comes with the docker compose work | about 70 s |

## When each is required

- **Every change:** `nix flake check` passes.
- **A change touching Linux-specific code** also needs `nix run .#test-linux` to pass. Linux-specific means `*_linux*` files, `flock`, the clocks, the log tailer, anything reading `/proc` or `/var/log`, and anything that behaves differently under systemd. On a Mac, `nix flake check` only *type-checks* that code; it never runs it.
- **A change to `deploy/`, the daemon (`cmd/cairn` `run`), the parser or `verify`** also needs `nix run .#e2e`. If it rewrote `internal/collect/testdata/debian13-auth.log`, review and commit the new lines.
- **Before closing a milestone:** `nix run .#test-linux -- --fresh` and `nix run .#e2e`, so the result doesn't depend on leftover VM state.

## The Linux test VM (macOS)

Defined in [`deploy/vf.nix`](../deploy/vf.nix) with [vfkit-nix](https://github.com/melonlorrd/vfkit-nix): Debian 13, 2 CPUs, 4 GB RAM.

- The repository is shared live at `/mnt/project`, so the VM tests your working tree, including uncommitted changes.
- Go is the official release matching the dev shell's `go_1_27`, fetched once on the Mac and shared read-only at `/opt/vf/go` ([`deploy/blueprints/go.nix`](../deploy/blueprints/go.nix)). `build-essential` provides the C compiler `-race` needs.
- Go's build and module caches live on the VM's `/data` disk, which survives `--fresh`.
- The VM is left running after a run, so the next one starts in seconds. Stop it with `vf cairn-test stop` (from `nix develop`), or remove it with `vf cairn-test destroy --data`.

Useful commands from `nix develop`:

```sh
vf cairn-test ssh                         # a shell in the VM
vf cairn-test ssh -- 'cd /mnt/project && PATH=/opt/vf/go/bin:$PATH go test -v -run Clock ./internal/sealer/'
vf cairn-test console                     # boot log
vf list                                   # every VM, its state and disk usage
```

### Bumping Go

`goLinuxHash` in `flake.nix` pins the Linux tarball for the current `go_1_27` version. When nixpkgs moves to a new Go patch release, `nix run .#test-linux` fails with a hash mismatch. Set `goLinuxHash = "";`, run it once, paste the `got:` hash, and check it against the sha256 go.dev publishes for `go<version>.linux-arm64.tar.gz`. The fetched hash covers the unpacked tree, so compare by downloading the tarball:

```sh
nix-prefetch-url --type sha256 https://go.dev/dl/go<version>.linux-arm64.tar.gz \
  | xargs nix hash convert --hash-algo sha256 --to base16
```

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Hangs at `waiting for ssh` | The terminal lacks the macOS **Local Network** permission: System Settings → Privacy & Security → Local Network. |
| `hash mismatch` for `go…linux-arm64` | Go was bumped in nixpkgs; see [Bumping Go](#bumping-go). |
| `test-linux needs an Apple Silicon Mac (vfkit) or a Linux host` | Intel Macs can't run the aarch64 guests. Use a Linux machine. |
| New files missing in the VM or in `nix flake check` | Flakes only see files git knows about: `git add -N <file>`. |
| Anything else about the VM | `vf cairn-test console`, then vfkit-nix's [troubleshooting table](https://github.com/melonlorrd/vfkit-nix#troubleshooting). |

## Planned

- **Multi-node demo and end-to-end tests** (`nix run .#demo`, `nix run .#e2e`): vfkit-nix fleets on a Mac, docker compose on a Linux host, with the scenarios written once and the two backends only providing the nodes.
