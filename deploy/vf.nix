{ goVersion, goHash }:
{
  blueprints.go = import ./blueprints/go.nix;

  vms.cairn-test = {
    os = "debian";
    cpus = 2;
    memory = 4096;
    disk = 20;
    data.size = 10; # Go build and module caches, kept across --fresh
    mounts = [{ tag = "project"; source = "."; target = "/mnt/project"; }];
    blueprints = [ "go" ];
    go = { version = goVersion; hash = goHash; };
  };
}
