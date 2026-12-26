# What the two bundled engines are built from, as nixpkgs describes them.
#
# The store paths of the engines are the same bytes `nix build` realises, so a caller can hold the
# description to the binary it embeds. The components are the libraries each engine names as a
# build input, followed to the end: what a static link can draw from. nixpkgs does not record which
# of them the linker kept. With them goes the program an engine holds a copy of, which is no input.
{ rev }:
let
  nixpkgs = builtins.getFlake "github:NixOS/nixpkgs/${rev}";
  pkgs = nixpkgs.legacyPackages.${builtins.currentSystem}.pkgsStatic;
  inherit (pkgs) lib;

  plain = builtins.unsafeDiscardStringContext;
  inputs =
    p:
    lib.filter lib.isDerivation (
      lib.flatten ((p.buildInputs or [ ]) ++ (p.propagatedBuildInputs or [ ]))
    );

  # `nix-store` copies this program into itself, to give a build sandbox its shell, and a flag of its
  # build is all that names it. Where the flag names another, none is listed, and the check that
  # looks for programs in the binary finds one too many.
  shell = pkgs.busybox-sandbox-shell;
  copied = p: lib.optional (lib.elem "-Dsandbox-shell=${shell}/bin/busybox" (p.mesonFlags or [ ])) shell;

  describe = p: {
    drv = plain p.drvPath;
    name = p.pname or (lib.getName p);
    version = if (p.version or "") != "" then p.version else lib.getVersion p;
    licenses = map (l: {
      spdx = l.spdxId or null;
      name = l.fullName or l.shortName or "unknown";
    }) (lib.filter lib.isAttrs (lib.toList (p.meta.license or [ ])));
    homepage = p.meta.homepage or null;
    sources = lib.filter lib.isString (
      if p ? src && lib.isAttrs p.src then p.src.urls or (lib.toList (p.src.url or [ ])) else [ ]
    );
    inputs = map (i: plain i.drvPath) (inputs p ++ copied p);
  };

  engine =
    p:
    let
      needs = q: inputs q ++ copied q;
      packages = map (n: n.package) (
        builtins.genericClosure {
          startSet = [ { key = plain p.drvPath; package = p; } ];
          operator = n: map (i: { key = plain i.drvPath; package = i; }) (needs n.package);
        }
      );
    in
    {
      out = plain p.outPath;
      root = plain p.drvPath;
      components = map describe packages;
      copied = map (i: plain i.drvPath) (lib.concatMap copied packages);
      # Neither is a build input: the standard environment provides both to every link.
      libc = describe p.stdenv.cc.libc;
      compiler = describe p.stdenv.cc.cc;
    };
in
{
  # `pkgs.nix` only gathers links; the program is the `nix-cli` component's.
  nix = engine pkgs.nix.nix-cli;
  bwrap = engine pkgs.bubblewrap;
}
