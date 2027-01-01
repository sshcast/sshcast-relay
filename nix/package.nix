{
  lib,
  rustPlatform,
  aws-lc,
  pkg-config,
  src,
  sshcastProtoSrc ? null,
}:

let
  cargoToml = builtins.fromTOML (builtins.readFile "${src}/Cargo.toml");
in
rustPlatform.buildRustPackage {
  pname = "sshcast-relay";
  inherit (cargoToml.package) version;
  inherit src;

  cargoLock.lockFile = "${src}/Cargo.lock";

  nativeBuildInputs = [
    pkg-config
  ];

  # Link against nixpkgs' system aws-lc (required by cargo-setup-hook's
  # AWS_LC_SYS_USE_SYSTEM=1 in newer nixpkgs).
  buildInputs = [
    aws-lc
  ];

  env.AWS_LC_SYS_USE_SYSTEM = "1";

  postUnpack = lib.optionalString (!builtins.pathExists "${src}/sshcast-proto/Cargo.toml") (
    assert lib.assertMsg (sshcastProtoSrc != null)
      "sshcast-proto submodule is missing from src; pass ?submodules=1 or sshcastProtoSrc";
    ''
      rm -rf "$sourceRoot/sshcast-proto"
      cp -r ${sshcastProtoSrc} "$sourceRoot/sshcast-proto"
      chmod -R u+w "$sourceRoot/sshcast-proto"
    ''
  );

  doCheck = true;

  meta = {
    description = "Roaming SSH agent target host relay daemon (systemd socket-activated)";
    homepage = "https://github.com/sshcast/sshcast-relay";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "sshcast-relay";
    platforms = lib.platforms.linux;
  };
}
