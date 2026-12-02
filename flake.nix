# buccaneer — sandboxed tooling + HackerOne MCP — reproducible dev environment via Nix flake.
#
# BLOCKED (package build): no Cargo.lock is tracked anywhere in this repo, so crane cannot vendor from a tracked lock inside the sandbox (same class as bloch). DevShell lands now; package build unblocks when the repo tracks its lock.
# What this flake does provide today: a pinned devShell with the
# toolchain and native inputs the build needs, and a flake check that
# builds that shell. `nix flake check` is the gate; cargo on the host
# remains the build path until the blocker clears.
#
# Estate pins: nixpkgs pinned to the same revision across the estate
# (proven by phlow's flake.lock, 2026-12-02).
{
  description = "buccaneer — sandboxed tooling + HackerOne MCP";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/7a0f122f5090cf4c2ade2a13a0e229d4e19ba71f";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};

      devShell = pkgs.mkShell {
        nativeBuildInputs = with pkgs; [
          pkg-config
          perl
          cargo
          rustc
          rustfmt
          clippy
        ];
        buildInputs = with pkgs; [ ];
      };
    in
    {
      devShells.${system}.default = devShell;

      checks.${system}.devShell = devShell;
    };
}
