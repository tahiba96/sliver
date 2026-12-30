# The 24 files Sliver's asset packer downloads (util/assets): six Go toolchains, six
# Zig packages with their minisign signatures, and six garble binaries. Each is a
# fetchurl pinned by hash, so nix/assets.nix builds with no network, and a changed
# upstream fails at its own file, by name.
#
# The versions are the packer's own, read from util/assets/constants.go. To move one,
# change it there, then refresh the hashes below, one line per file:
#
#   nix store prefetch-file --hash-type sha256 --json <url>
{
  lib,
  fetchurl,
  linkFarm,
}:

let
  # Read `name = "value"` out of the packer's constants, so they have one home.
  packerConst =
    name:
    let
      lines = lib.splitString "\n" (builtins.readFile ../util/assets/constants.go);
      line = lib.findFirst (l: builtins.match "[ \t]*${name}[ \t]*=.*" l != null) (
        throw "nix/artifacts.nix: no ${name} in util/assets/constants.go"
      ) lines;
      value = builtins.match "[^\"]*\"([^\"]+)\"" line;
    in
    if value == null then
      throw "nix/artifacts.nix: ${name} in util/assets/constants.go is not a string"
    else
      builtins.head value;

  goVersion = packerConst "goVersion";
  zigVersion = packerConst "zigVersion";
  garbleVersion = packerConst "garbleVersion";

  # Where fetchurl may download a Zig package from, in order: the packer's own
  # list of mirrors is defaultZigMirrors in util/assets/constants.go, which the
  # build does not read because --offline finds every file by name; these two are
  # enough to fall back on, and the hash pins the bytes whichever answers.
  zigMirrors = [
    "https://pkg.machengine.org/zig/${zigVersion}"
    "https://zig.linus.dev/zig/${zigVersion}"
  ];

  pinned =
    hash: urls:
    let
      name = baseNameOf (builtins.head urls);
    in
    {
      inherit name;
      path = fetchurl {
        inherit hash name urls;
      };
    };

  go =
    os: arch: ext: hash:
    pinned hash [ "https://dl.google.com/go/go${goVersion}.${os}-${arch}.${ext}" ];
  zig =
    file: hash:
    pinned hash (
      [ "https://ziglang.org/download/${zigVersion}/${file}" ]
      ++ map (mirror: "${mirror}/${file}") zigMirrors
    );
  garble =
    file: hash:
    pinned hash [ "https://github.com/moloch--/garble/releases/download/v${garbleVersion}/${file}" ];
in
linkFarm "sliver-assets-artifacts" [
  (go "darwin" "amd64" "tar.gz" "sha256-tvjpMeSrSX/N5tqK5EmaWPnSWOVcioCCSlFurllQp1A=")
  (go "darwin" "arm64" "tar.gz" "sha256-3TkIzyCVnXmMHgbr5bciE/BQXOATc7QM4xEJdabNmcI=")
  (go "linux" "amd64" "tar.gz" "sha256-Ze+8gP3B+izSYxytW0gXd6aOhyXzTon1D8ascU43m0A=")
  (go "linux" "arm64" "tar.gz" "sha256-oG6ZMJ28vcoajM0igsPuFG5VkwiG4mtPEZMmlYcWX0k=")
  (go "windows" "amd64" "zip" "sha256-8mCB9Dgxl1f4obRtfQssXsdYPUA45IXgqnJc/eeIX/8=")
  (go "windows" "arm64" "zip" "sha256-xQeHL/IfinzTwcIXsFnG9ycaSp2OaSgQ753T4fYBGXw=")

  (zig "zig-x86_64-macos-${zigVersion}.tar.xz" "sha256-N1tpCfwUldFvwsfblTj3B0Vr/DNzsU7oP90+IrPUP38=")
  (zig "zig-x86_64-macos-${zigVersion}.tar.xz.minisig" "sha256-xlwM80mqAniW6TEe+KoHuuFyY9QuQ0JBciSNB/z3548=")
  (zig "zig-aarch64-macos-${zigVersion}.tar.xz" "sha256-PMK6s2fhhc37J1AcSzCxsGU8KNn3PfjckUiOZuzl+ms=")
  (zig "zig-aarch64-macos-${zigVersion}.tar.xz.minisig" "sha256-iTKguEI4qfnAcpxLfVWMHRNSDCmm5xWzgNCIiu1OtEw=")
  (zig "zig-x86_64-linux-${zigVersion}.tar.xz" "sha256-AqonDxg9onbltZILHaxEpj8aSeVQUOveOuzJ64L5Mjk=")
  (zig "zig-x86_64-linux-${zigVersion}.tar.xz.minisig" "sha256-uhG5LQsWujkA7ZyMOjrShVKMaX7NVm4UeaASndBhmeY=")
  (zig "zig-aarch64-linux-${zigVersion}.tar.xz" "sha256-lY7X0eANDqdlkNJ2Zu+/epMigbPXugxrAbD/JkmPZn8=")
  (zig "zig-aarch64-linux-${zigVersion}.tar.xz.minisig" "sha256-9WhQ6sdGJ6XGNBibHVOdLxweTSAgoR0Kn5jkt/MMbKM=")
  (zig "zig-x86_64-windows-${zigVersion}.zip" "sha256-Og7R6HmaL4zipuYpCp/yLmkG+CJ4ZZEft93tw8wUyww=")
  (zig "zig-x86_64-windows-${zigVersion}.zip.minisig" "sha256-Aq6MUU3qreGhyJ5VDBP+Fky8gpu/FKhZP2GiVQUlHBY=")
  (zig "zig-aarch64-windows-${zigVersion}.zip" "sha256-uSZGX4hyv5g0IiV82ewki7KycJlvvo1XhyzKE7Vvw3A=")
  (zig "zig-aarch64-windows-${zigVersion}.zip.minisig" "sha256-neKkJJ2IT3Z76AWmX36CCBm9Ujh2Vi8gNncA/tq/SX0=")

  (garble "garble_linux-amd64" "sha256-5WJWB4WFwgRSUhWEphsgXeOEa8HjlxEmDV3aB3LXPFo=")
  (garble "garble_linux-arm64" "sha256-uzKa/9cB1FlKo2mnWgJZzjeR7hBCzR2JDDzZds8V2qY=")
  (garble "garble_windows-amd64.exe" "sha256-pAwydwXQ9bCb8LRTmRiJy1YQLD7FtgrrE+hthjKBG+U=")
  (garble "garble_windows-arm64.exe" "sha256-VzXa0c1L0BlKtnI2H5Hoq49v9BUvfZO7sm+n/XTM7EE=")
  (garble "garble_darwin-amd64" "sha256-I8x3qJhTyQ+XBW9xwwtPh9PDyhQ4p/K9WaGN0/Omaps=")
  (garble "garble_darwin-arm64" "sha256-7dK8bq2W40E0BWHHuT7s3oKEy2XJkvA++snSIGkZ6Jk=")
]
