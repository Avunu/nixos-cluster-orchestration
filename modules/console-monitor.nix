# modules/console-monitor.nix — btop on tty1 instead of a login prompt.
#
# No account on a node has a password (SSH keys only, and only on br-wan), so a login
# prompt on the console is a door nobody can open: the IPMI console shows it and nothing
# else. This puts the console to use as a read-only monitor, the way Avunu/nixos-dev-host
# does: btop, as a service that owns tty1 the way a display manager would, not a program
# started from a login shell, so there is no login to get past and nothing to log out of.
#
# Two things keep tty1 for it. getty.target wants autovt@tty1, so that unit is disabled
# (as nixpkgs' greetd module does: a switch would otherwise start it and take the console
# back). And the service conflicts with getty@tty1, so starting one by hand
# (`systemctl start getty@tty1`) swaps tty1 to a login prompt until the next boot rather
# than two programs sharing a terminal. tty2 to tty6 are untouched.
#
# Unprivileged, on purpose: a console that asks for no password can look, not signal or
# renice anything. btop lists every process; it cannot read their I/O counters. Neither
# the initrd (its unlock prompt and emergency shell are the initrd's own) nor SSH changes.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.cluster.console;
in
{
  options.cluster.console.monitor = lib.mkOption {
    type = lib.types.bool;
    default = true;
    description = "btop on tty1 instead of a login prompt (modules/console-monitor.nix).";
  };

  config.systemd.services = lib.mkIf cfg.monitor {
    "autovt@tty1".enable = false;

    btop-console = {
      description = "btop on the tty1 console";
      wantedBy = [ "multi-user.target" ];
      after = [ "systemd-user-sessions.service" ];
      conflicts = [ "getty@tty1.service" ];
      # A bare service inherits no TERM or locale, which agetty and login would have set.
      # HOME is where btop keeps btop.conf: StateDirectory, so a setting changed at the
      # console survives a reboot.
      environment = {
        TERM = "linux";
        LANG = config.i18n.defaultLocale;
        HOME = "/var/lib/btop-console";
      };
      serviceConfig = {
        # A kernel virtual console: 16 colours and no braille, so the ANSI-safe symbols.
        ExecStart = "${lib.getExe pkgs.btop} --tty";
        # systemd opens the tty before it drops privileges.
        DynamicUser = true;
        StateDirectory = "btop-console";
        # Quitting btop would otherwise leave a dead screen.
        Restart = "always";
        RestartSec = 1;
        StandardInput = "tty-force";
        StandardOutput = "tty";
        # btop's errors would be painted over its own display.
        StandardError = "journal";
        TTYPath = "/dev/tty1";
        TTYReset = true;
        TTYVHangup = true;
        TTYVTDisallocate = true;
        # After the rest of boot, so its output is not drawn under btop.
        Type = "idle";
      };
    };
  };
}
