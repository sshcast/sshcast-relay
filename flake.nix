{
  description = "sshcast-relay roaming SSH agent target host relay daemon";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # Fallback for evaluations without `?submodules=1` (e.g. `github:sshcast/sshcast-relay`).
    sshcast-proto = {
      url = "github:sshcast/sshcast-proto/v0.3.0";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      sshcast-proto,
    }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
      overlay = final: _prev: {
        sshcast-relay = final.callPackage ./nix/package.nix {
          src = self;
          sshcastProtoSrc = sshcast-proto;
        };
      };
      nixosModule = import ./nix/module.nix {
        inherit self;
        sshcastProtoSrc = sshcast-proto;
      };
    in
    {
      overlays.default = overlay;

      nixosModules = {
        sshcast-relay = nixosModule;
        default = nixosModule;
      };

      packages = forAllSystems (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ overlay ];
          };
        in
        {
          inherit (pkgs) sshcast-relay;
          default = pkgs.sshcast-relay;
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ overlay ];
          };
        in
        {
          default = pkgs.mkShell {
            inputsFrom = [ pkgs.sshcast-relay ];
            packages = with pkgs; [
              clippy
              rustfmt
            ];
          };
        }
      );

      checks = forAllSystems (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ overlay ];
          };
          evalModule =
            extraConfig:
            nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                nixosModule
                {
                  nixpkgs.overlays = [ overlay ];
                  system.stateVersion = nixpkgs.lib.trivial.release;
                }
                extraConfig
              ];
            };
          fullNixos = evalModule {
            services.sshcast-relay.enable = true;
          };
          noZellijNixos = evalModule {
            services.sshcast-relay = {
              enable = true;
              zellijPackage = null;
            };
          };
          fullUnits = fullNixos.config.environment.etc."systemd/user".source;
          noZellijUnits = noZellijNixos.config.environment.etc."systemd/user".source;
        in
        {
          package = pkgs.sshcast-relay;

          nixos-module = pkgs.runCommand "check-sshcast-relay-nixos-module" { } ''
            for unit in sshcast-relay.socket sshcast-relay.service sshcast-zellij-web.service; do
              test -e "${fullUnits}/$unit"
              test ! -e "${fullUnits}/sockets.target.wants/$unit"
              test ! -e "${fullUnits}/default.target.wants/$unit"
            done

            grep -qx 'WantedBy=sockets.target' "${fullUnits}/sshcast-relay.socket"
            grep -qx 'Also=sshcast-relay.socket' "${fullUnits}/sshcast-relay.service"
            grep -qx 'WantedBy=default.target' "${fullUnits}/sshcast-zellij-web.service"

            grep -q '^ExecStart=/nix/store/' "${fullUnits}/sshcast-relay.service"
            grep -q '^ExecStart=/nix/store/' "${fullUnits}/sshcast-zellij-web.service"
            ! grep -q '/usr/bin' "${fullUnits}/sshcast-relay.service"
            ! grep -q '/usr/bin' "${fullUnits}/sshcast-zellij-web.service"

            shell_init=${pkgs.lib.escapeShellArg fullNixos.config.environment.shellInit}
            printf '%s\n' "$shell_init" | grep -q 'SSH_AUTH_SOCK'
            printf '%s\n' "$shell_init" | grep -q 'relay.toml'

            touch "$out"
          '';

          nixos-module-no-zellij = pkgs.runCommand "check-sshcast-relay-nixos-module-no-zellij" { } ''
            test -e "${noZellijUnits}/sshcast-relay.socket"
            test -e "${noZellijUnits}/sshcast-relay.service"
            test ! -e "${noZellijUnits}/sshcast-zellij-web.service"
            touch "$out"
          '';
        }
      );
    };
}
