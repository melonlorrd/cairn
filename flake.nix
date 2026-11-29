{
  description = "Cairn: a tiny, tamper-evident SIEM";

  # Not bare `nixpkgs`: on Determinate Nix that resolves to a weekly FlakeHub channel.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs = { self, nixpkgs }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "aarch64-linux" "x86_64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # nixos-26.05 defaults to Go 1.26.
      goFor = pkgs: pkgs.go_1_27;
      buildGoModuleFor = pkgs: pkgs.buildGoModule.override { go = goFor pkgs; };

      version = self.shortRev or self.dirtyShortRev or "dev";

      cairnFor = pkgs: (buildGoModuleFor pkgs) {
        pname = "cairn";
        inherit version;
        src = self;
        vendorHash = "sha256-kgyCbixP+PRMp8qQkJ1nHfFmf83GxrrKBAAZ+8nqXzU=";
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

          lint = goCheck "lint" [ pkgs.golangci-lint ] ''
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
        });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            (goFor pkgs)
            pkgs.gopls
            pkgs.golangci-lint
            pkgs.git
          ];
        };
      });
    };
}
