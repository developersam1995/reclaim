# NixOS module: installs Reclaim and Claude Code. The steps are in the README,
# under "NixOS".
#
# Start Claude Code under Reclaim's supervision with:
#   reclaim run --quiet -- claude
# Typing only  claude  starts it WITHOUT Reclaim.
{ pkgs, ... }:

{
  environment.systemPackages = [
    (pkgs.callPackage ./package.nix { })
    pkgs.claude-code
    pkgs.git
    pkgs.vim
  ];

  # Claude Code is not open-source software ("unfree"), and NixOS installs such
  # programs only when you allow them. This allows Claude Code and nothing else.
  nixpkgs.config.allowUnfreePackages = [ "claude-code" ];
}
