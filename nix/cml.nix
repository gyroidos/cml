{
  lib,
  stdenv,
  pkgsStatic,
  protobuf,
  protobufc,
  protobuf-c-text,
  openssl,
  systemdLibs,
  tpm2-tss,
}:

let
  version = "1.1";
  src = ../.;

  serviceStatic = pkgsStatic.stdenv.mkDerivation {
    pname = "cml-service-static";
    inherit version src;

    strictDeps = true;
    enableParallelBuilding = true;

    nativeBuildInputs = [ protobuf pkgsStatic.buildPackages.protobufc ];
    buildInputs = [ pkgsStatic.protobufc pkgsStatic.protobuf-c-text ];

    buildPhase = ''
      runHook preBuild
      make -C service -f Makefile_lsb -j"$NIX_BUILD_CORES" service-static
      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      install -Dm755 service/cml-service-container-static -t "$out/bin"
      runHook postInstall
    '';
  };
in
stdenv.mkDerivation {
  pname = "cml";
  inherit version src;

  strictDeps = true;
  enableParallelBuilding = true;

  postPatch = ''
    substituteInPlace daemon/unit.c --replace-fail \
        'static char *unit_bin_path[] = { "/usr/sbin"' \
        'static char *unit_bin_path[] = { "${placeholder "out"}/sbin", "${placeholder "out"}/bin", "/usr/sbin"'
    substituteInPlace daemon/c_vol.c --replace-fail \
        '"/sbin/cml-service-container-static"' \
        '"${serviceStatic}/bin/cml-service-container-static"'
  '';

  nativeBuildInputs = [ protobuf protobufc ];
  buildInputs = [ protobufc protobuf-c-text openssl systemdLibs tpm2-tss ];

  components = [ "control" "daemon" "scd" "tpm2d" "tpm2_control" ];

  buildPhase = ''
    runHook preBuild
    for d in $components; do
      make -C "$d" -f Makefile_lsb -j"$NIX_BUILD_CORES" SYSTEMD=y TPM_BACKEND=tss2
    done
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    for d in $components; do
      make -C "$d" -f Makefile_lsb install DESTDIR="$out" PREFIX="/" SYSTEMD=y TPM_BACKEND=tss2
    done
    runHook postInstall
  '';

  passthru = { inherit serviceStatic; };

  meta = {
    description = "GyroidOS Container Management Layer (CML)";
    homepage = "https://github.com/gyroidos/cml";
    license = lib.licenses.gpl2Only;
    platforms = lib.platforms.linux;
    mainProgram = "cmld";
  };
}
