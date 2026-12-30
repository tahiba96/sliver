# Sliver's implant toolchains (go, zig, garble) and the codename wordlists, packed by
# Sliver's own packer: this derivation runs `go run ./util/cmd/assets` from the source
# tree, so the archive layout cannot drift from what the server's unpacker
# (server/assets/assets-helpers.go) expects at unpack time.
#
# The packer takes the 24 files it packs from nix/artifacts.nix (--offline), each
# pinned there by hash, so this build is pure: no network, no outputHash. The
# wordlists (fs/*.txt) it starts from are committed in the source tree. To move a
# toolchain, change its constant in util/assets/constants.go and refresh
# nix/artifacts.nix.
{
  lib,
  stdenv,
  go,
  artifacts,
}:

stdenv.mkDerivation {
  name = "sliver-assets";
  src = lib.cleanSource ../.;

  # The packer writes into server/assets/fs of ITS OWN checkout, and its
  # findRepoRoot() walks up from cwd looking for go.mod — so run in place.
  # (No dontBuild: the work happens in buildPhase.)
  unpackPhase = ''
    cp -r "$src" ./src
    chmod -R u+w ./src
    cd ./src
  '';

  nativeBuildInputs = [ go ];

  # The only ELF files here are garble's static binaries: there is no RPATH to
  # shrink and no interpreter to patch.
  dontPatchELF = true;

  buildPhase = ''
    export GOCACHE="$PWD/.gocache"
    export GOPATH="$PWD/.gopath"
    export HOME="$PWD/.home"
    export GOFLAGS=-mod=vendor
    export CGO_ENABLED=0
    mkdir -p "$HOME"
    go run ./util/cmd/assets --quiet --offline "${artifacts}"
    mkdir -p "$out"
    cp -r server/assets/fs/* "$out/"
  '';

  installPhase = "true";

  meta = {
    description = "Sliver server embedded implant toolchains, packed by Sliver's own packer";
  };
}
