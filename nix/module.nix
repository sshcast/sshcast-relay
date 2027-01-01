{ self, sshcastProtoSrc }:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.sshcast-relay;

  defaultPackage =
    pkgs.sshcast-relay or (pkgs.callPackage ./package.nix {
      src = self;
      inherit sshcastProtoSrc;
    });

  servicePath = lib.makeBinPath (
    [ config.systemd.package ] ++ lib.optional (cfg.zellijPackage != null) cfg.zellijPackage
  );

  # Install units via systemd.packages instead of systemd.user.{sockets,services}
  # so /etc/systemd/user/ preserves [Install] sections without creating global
  # .wants/ symlinks. Each user opts in imperatively with `sshcast-relay init`
  # and toggles Zellij Web with `sshcast-relay zellij enable|disable`.
  systemdUnits = pkgs.runCommand "sshcast-relay-systemd-units" { } ''
    mkdir -p "$out/lib/systemd/user"

    cat > "$out/lib/systemd/user/sshcast-relay.socket" <<'EOF'
    [Unit]
    Description=Sshcast Roaming SSH Agent Relay Socket
    Documentation=https://github.com/sshcast/sshcast-relay

    [Socket]
    ListenStream=%t/sshcast.sock
    FileDescriptorName=sshcast.sock
    SocketMode=0600
    DirectoryMode=0700

    [Install]
    WantedBy=sockets.target
    EOF

    cat > "$out/lib/systemd/user/sshcast-relay.service" <<'EOF'
    [Unit]
    Description=Sshcast Roaming SSH Agent Relay Daemon
    Documentation=https://github.com/sshcast/sshcast-relay
    Requires=sshcast-relay.socket
    After=sshcast-relay.socket network-online.target

    [Service]
    Type=simple
    Environment=TERM=xterm-256color
    Environment="PATH=${servicePath}:/run/current-system/sw/bin:/etc/profiles/per-user/%u/bin"
    ExecStart=${lib.getExe cfg.package} run
    Restart=no
    NoNewPrivileges=yes
    KillMode=process

    [Install]
    Also=sshcast-relay.socket
    EOF

    ${lib.optionalString (cfg.zellijPackage != null) ''
      cat > "$out/lib/systemd/user/sshcast-zellij-web.service" <<'EOF'
      [Unit]
      Description=Sshcast Zellij Web Local Server
      Documentation=https://github.com/sshcast/sshcast-relay
      After=network.target

      [Service]
      Type=simple
      Environment=TERM=xterm-256color
      ExecStart=${lib.getExe cfg.zellijPackage} web --ip 127.0.0.1 --port 8082
      Restart=on-failure
      RestartSec=2
      KillMode=process

      [Install]
      WantedBy=default.target
      EOF
    ''}
  '';
in
{
  options.services.sshcast-relay = {
    enable = lib.mkEnableOption "sshcast-relay roaming SSH agent target host relay";

    package = lib.mkOption {
      type = lib.types.package;
      default = defaultPackage;
      defaultText = lib.literalExpression "pkgs.sshcast-relay";
      description = "The sshcast-relay package to install.";
    };

    zellijPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = pkgs.zellij;
      defaultText = lib.literalExpression "pkgs.zellij";
      description = ''
        Zellij package used for the optional per-user `sshcast-zellij-web.service`
        unit and added to `sshcast-relay.service`'s `PATH`. Set to `null` to omit
        Zellij Web unit support.
      '';
    };

    setSshAuthSock = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Export `SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/sshcast.sock"` in user shells when
        `$HOME/.config/sshcast/relay.toml` exists.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    systemd.packages = [ systemdUnits ];

    environment.shellInit = lib.mkIf cfg.setSshAuthSock ''
      if [ -n "''${XDG_RUNTIME_DIR:-}" ] && [ -f "$HOME/.config/sshcast/relay.toml" ]; then
        export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/sshcast.sock"
      fi
    '';
  };
}
