{
  description = "Cairn: a tiny, tamper-evident SIEM";

  # Not bare `nixpkgs`: on Determinate Nix that resolves to a weekly FlakeHub channel.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
  # Keeps its own nixpkgs pin: it only runs `vf` on the Mac, so ours need not match.
  inputs.vfkit-nix.url = "github:melonlorrd/vfkit-nix";

  outputs = { self, nixpkgs, vfkit-nix }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "aarch64-linux" "x86_64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # nixos-26.05 defaults to Go 1.26.
      goFor = pkgs: pkgs.go_1_27;
      buildGoModuleFor = pkgs: pkgs.buildGoModule.override { go = goFor pkgs; };

      version = self.shortRev or self.dirtyShortRev or "dev";

      # The Linux test VM gets the same Go as the dev shell; bump goLinuxHash with go_1_27.
      mac = nixpkgs.legacyPackages.aarch64-darwin;
      goLinuxHash = "sha256-h59dv1xVtAIM1SJ+iXy1MU0CoJ/Ag41WJZy46l4T+Fk=";
      lab = vfkit-nix.lib.mkProject (import ./deploy/vf.nix {
        goVersion = mac.go_1_27.version;
        goHash = goLinuxHash;
      });
      vf = vfkit-nix.packages.aarch64-darwin.vf;

      cairnFor = pkgs: (buildGoModuleFor pkgs) {
        pname = "cairn";
        inherit version;
        src = self;
        vendorHash = "sha256-duPtJexVuOmmOewIbSgvu0pmabzqPAqaovny7uc//Oc=";
        subPackages = [ "cmd/cairn" ];
        env.CGO_ENABLED = "0";
        ldflags = [ "-s" "-w" "-X main.version=${version}" ];
        # Tests run in checks.test (with -race); keep the package build fast.
        doCheck = false;
      };
    in
    {
      packages = forAllSystems (pkgs: {
        default = cairnFor pkgs;
      });

      checks = forAllSystems (pkgs:
        let
          cairn = cairnFor pkgs;
          goCheck = name: nativeBuildInputs: script:
            pkgs.stdenv.mkDerivation {
              name = "cairn-${name}";
              src = self;
              nativeBuildInputs = [ (goFor pkgs) ] ++ nativeBuildInputs;
              dontConfigure = true;
              dontInstall = true;
              buildPhase = ''
                export HOME=$TMPDIR
                export GOCACHE=$TMPDIR/go-cache
                export GOPATH=$TMPDIR/go
                export GOPROXY=off
                export GOFLAGS=-mod=vendor
                cp -r --no-preserve=mode ${cairn.goModules} vendor
                ${script}
                touch $out
              '';
            };
        in
        {
          build = cairn;

          # -race needs CGO and a C compiler (stdenv provides one). Only tests use it;
          # the shipped binary stays CGO_ENABLED=0.
          test = goCheck "test" [ ] ''
            export CGO_ENABLED=1
            go test -race ./...
          '';

          lint = goCheck "lint" [ pkgs.golangci-lint pkgs.shellcheck ] ''
            shellcheck deploy/e2e.sh
            export GOLANGCI_LINT_CACHE=$TMPDIR/golangci-cache
            golangci-lint run ./...
            # Linux-only files never compile on a macOS dev machine; type-check and lint them too.
            CGO_ENABLED=0 GOOS=linux go vet ./...
            CGO_ENABLED=0 GOOS=linux golangci-lint run ./...
          '';

          # kubo re-encodes the input, so a match also proves our bytes are what stock IPFS produces.
          interop = pkgs.runCommand "cairn-interop" { nativeBuildInputs = [ pkgs.kubo ]; } ''
            export IPFS_PATH=$TMPDIR/ipfs
            ipfs init --empty-repo >/dev/null
            golden=${self}/internal/seal/testdata
            got=$(ipfs dag put --input-codec dag-json --store-codec dag-json --hash sha2-256 < $golden/golden-unsigned.dag-json)
            want=$(cat $golden/golden.cid)
            [ "$got" = "$want" ] || { echo "kubo CID $got != golden $want"; exit 1; }
            ipfs block get "$got" | cmp - $golden/golden-unsigned.dag-json
            touch $out
          '';

          store-interop = goCheck "store-interop" [ pkgs.kubo ] ''
            go run ./internal/store/export blocks > head
            export IPFS_PATH=$TMPDIR/ipfs
            ipfs init --empty-repo >/dev/null
            for f in blocks/*.dag-json; do
              want=$(basename "$f" .dag-json)
              got=$(ipfs block put --cid-codec dag-json --mhtype sha2-256 < "$f")
              [ "$got" = "$want" ] || { echo "kubo stored $f as $got"; exit 1; }
            done
            c=$(cat head) n=0
            while [ -n "$c" ]; do
              n=$((n + 1))
              c=$(ipfs dag get --output-codec dag-json "$c" | sed -n 's|.*"prev":{"/":"\([a-z0-9]*\)"}.*|\1|p')
            done
            [ "$n" -eq 5 ] || { echo "kubo walked $n batches from the head, want 5"; exit 1; }
          '';

          # openssl derives the public key from our file; it must equal the one Go derived.
          key-interop = goCheck "key-interop" [ pkgs.openssl ] ''
            mkdir keys
            want=$(go run ./internal/nodekey/genkey keys)
            got=$(openssl pkey -in keys/node.key -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d " \n")
            [ "$got" = "$want" ] || { echo "openssl public key $got != ours $want"; exit 1; }
            openssl pkey -in keys/node.key -noout -text | grep -q 'ED25519 Private-Key'
          '';
        });

      legacyPackages.aarch64-darwin = lab.legacyPackages.aarch64-darwin;

      apps = forAllSystems (pkgs:
        let
          inherit (pkgs.stdenv.hostPlatform) system isLinux;
          app = script: { type = "app"; program = "${script}/bin/${script.name}"; };
          inVM = pkgs.writeShellApplication {
            name = "test-linux";
            runtimeInputs = [ vf pkgs.git ];
            text = ''
              root=$(git rev-parse --show-toplevel)
              cd "$root"
              export VF_FLAKE="$root"
              if [ "''${1:-}" = "--fresh" ]; then vf cairn-test rebuild; else vf cairn-test up; fi
              # shellcheck disable=SC2016 # $PATH must expand inside the VM, not on the Mac
              vf cairn-test ssh -- 'cd /mnt/project &&
                export PATH=/opt/vf/go/bin:$PATH GOCACHE=/data/go-cache GOMODCACHE=/data/go-mod &&
                go version && go test -race -count=1 ./...'
            '';
          };
          native = pkgs.writeShellApplication {
            name = "test-linux";
            runtimeInputs = [ (goFor pkgs) pkgs.gcc pkgs.git ];
            text = ''
              cd "$(git rev-parse --show-toplevel)"
              go version && go test -race -count=1 ./...
            '';
          };
          unsupported = pkgs.writeShellApplication {
            name = "test-linux";
            text = ''echo "test-linux needs an Apple Silicon Mac (vfkit) or a Linux host" >&2; exit 1'';
          };
          e2eInVM = pkgs.writeShellApplication {
            name = "e2e";
            runtimeInputs = [ vf pkgs.git (goFor pkgs) ];
            text = ''
              root=$(git rev-parse --show-toplevel)
              cd "$root"
              export VF_FLAKE="$root"
              mkdir -p .e2e
              CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o .e2e/cairn ./cmd/cairn
              vf cairn-e2e destroy --data >/dev/null 2>&1 || true
              vf cairn-e2e up
              status=0
              vf cairn-e2e ssh -- bash /mnt/project/deploy/e2e.sh || status=$?
              if [ "''${1:-}" != "--keep" ]; then vf cairn-e2e destroy --data; fi
              exit "$status"
            '';
          };
          e2eUnsupported = pkgs.writeShellApplication {
            name = "e2e";
            text = ''echo "e2e needs an Apple Silicon Mac (vfkit); on Linux hosts it comes with the docker compose work" >&2; exit 1'';
          };
        in
        {
          test-linux = app (if isLinux then native else if system == "aarch64-darwin" then inVM else unsupported);
          e2e = app (if system == "aarch64-darwin" then e2eInVM else e2eUnsupported);
        });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            (goFor pkgs)
            pkgs.gopls
            pkgs.golangci-lint
            pkgs.git
          ] ++ nixpkgs.lib.optional (pkgs.stdenv.hostPlatform.system == "aarch64-darwin") vf;
        };
      });
    };
}
