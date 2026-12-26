# How to build Reclaim from the source code in this repository.
# default.nix (the file next to this one) uses it.
{
  lib,
  buildGoModule,
  makeWrapper,
  libnotify,
  zenity,
  python3,
}:

buildGoModule {
  pname = "reclaim";
  version = "0.1.0";

  # Only the Go code, so editing the docs doesn't cause a rebuild.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../cmd
      ../internal
    ];
  };

  # Checksum of the Go libraries listed in go.mod. If those ever change,
  # put lib.fakeHash here, rebuild, and copy the "got: sha256-..." value from
  # the error message.
  vendorHash = "sha256-mjSWec9meVsCHxJQHHU/puu1q5AWoXYt82d5bQgA6lw=";

  # Build only the `reclaim` command, without any C code.
  subPackages = [ "cmd/reclaim" ];
  env.CGO_ENABLED = 0;

  # Run the unit tests of every internal package before installing.
  # One of them starts a small Python helper, hence python3. TestResolve is
  # left out because it expects the folder /usr/lib, which NixOS doesn't have.
  nativeCheckInputs = [ python3 ];
  checkPhase = ''
    runHook preCheck
    go test -skip '^TestResolve$' ./internal/...
    runHook postCheck
  '';

  # Reclaim asks its questions with notify-send and zenity, which it looks for
  # on PATH. This small start script puts these exact versions first on PATH and
  # then starts the real program, bin/.reclaim-wrapped. Reclaim starts its
  # helpers from that real program and never lets a supervised agent run it.
  nativeBuildInputs = [ makeWrapper ];
  postInstall = ''
    wrapProgram $out/bin/reclaim \
      --prefix PATH : ${lib.makeBinPath [ libnotify zenity ]}
  '';

  meta = {
    description = "Asks you before an AI coding agent enters sensitive parts of the system";
    mainProgram = "reclaim";
    platforms = lib.platforms.linux;
  };
}
