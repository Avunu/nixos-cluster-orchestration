# modules/console-monitor.nix — btop on tty1 instead of a login prompt.
#
# No account on a node has a password (SSH keys only, and only on br-wan), so a login
# prompt on the console is a door nobody can open: the IPMI console shows it and nothing
# else. nixos-common's console module puts btop there, unprivileged: a console that asks
# for no password can look, not signal or renice anything. tty2 to tty6 are untouched, as
# are the initrd (its unlock prompt and emergency shell are its own) and SSH.
{ config, lib, ... }:
{
  options.cluster.console.monitor = lib.mkOption {
    type = lib.types.bool;
    default = true;
    description = "btop on tty1 instead of a login prompt (modules/console-monitor.nix).";
  };

  config.nixosCommon.console.monitor = config.cluster.console.monitor;
}
