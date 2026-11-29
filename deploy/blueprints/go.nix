# The Debian guest's Go is too old; the official release matching the dev shell is fetched once
# on the Mac and shared in read-only. build-essential gives -race the C compiler it needs.
{
  settings = {
    version = "";
    hash = "";
  };
  config = { pkgs, settings, ... }: {
    artifacts.go = pkgs.fetchzip {
      url = "https://go.dev/dl/go${settings.version}.linux-arm64.tar.gz";
      inherit (settings) hash;
    };
    packages = [ "build-essential" ];
    ready = "/opt/vf/go/bin/go version";
  };
}
