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
        vendorHash = null;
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
