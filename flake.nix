{
  description = "gopkcs11 - CGO-free PKCS#11 binding for Go using purego";

  # Inputs are tack pins (.tack/pins.toml); `tack update` moves them. These
  # placeholders only let a plain flake `follows` them (see nix.md).
  inputs = {
    empty = {
      url = "file+https://raw.githubusercontent.com/NixOS/nixpkgs/619c39f6eac5d1ed6b8f073a9414baf7034b2356/nixos/tests/empty-file";
      flake = false;
    };
    nixpkgs.follows = "empty";
    go.follows = "empty";
    flake-utils.follows = "empty";
  };

  outputs =
    { ... }@args:
    let
      inputs = (import ./.tack) {
        overrides = args.tackOverrides or { };
        flakeInputs = args;
      };
      inherit (inputs) nixpkgs flake-utils kranix;
    in
    # nixpkgs 26.11 dropped x86_64-darwin, and importing it for that system
    # throws at eval time, so enumerate the systems still supported instead of
    # using eachDefaultSystem.
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ] (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        kn = kranix.lib;
        common = {
          inherit pkgs;
          root = ./.;
          pname = "gopkcs11";
          version = "0.0.1";
          vendorHash = "sha256-aFsBTavLgOD/jIrJ916kkiKmBRqW3P0fLw5cU4LzWik=";
          # go.dev's newest Go; nixpkgs lags it.
          goSource = inputs.go;
        };
        tools = kn.goDevTools common;

        softhsm2-lib = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";

        # The package is //go:build linux throughout, so the Go checks only
        # exist on Linux (CI runs x86_64-linux). The softhsm integration tests
        # hard-fail without a module, so gotest provides softhsm + config.
        goOutputs = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          formatter = kn.formatter common;
          checks = {
            build = kn.goBuild common;
            golangci-lint = kn.goLint common;
            formatting = kn.goFormat common;
            # zconst.go / zerror_strings.go are derived from the vendored
            # PKCS#11 v2.40 header. constgen is //go:build ignore, so it is
            # invisible to `go generate ./...` and must be named as a file
            # path; pkcs11t.h is not a .go file, so the src filter needs it
            # spelled out or the generator has nothing to read.
            generate = kn.goGenerate (
              common
              // {
                extraSrc = [ ./pkcs11t.h ];
                generateCommand = "go run ./cmd/constgen/main.go";
              }
            );
            gotest = kn.goTest (
              common
              // {
                # -race also turns on checkptr, which catches invalid
                # unsafe.Pointer use in the FFI layer.
                goRace = true;
                nativeCheckInputs = [ pkgs.softhsm ];
                testEnv = ''
                  export SOFTHSM_LIB=${softhsm2-lib}
                  export SOFTHSM_TOKENS_DIR=$TMPDIR/tokens
                  mkdir -p $SOFTHSM_TOKENS_DIR
                  export SOFTHSM2_CONF=$TMPDIR/softhsm2.conf
                  {
                    echo "directories.tokendir = $SOFTHSM_TOKENS_DIR"
                    echo "objectstore.backend = file"
                    echo "log.level = INFO"
                    echo "slots.removable = false"
                  } > $SOFTHSM2_CONF
                '';
              }
            );
          };
        };
      in
      goOutputs
      // {
        devShells.default = pkgs.mkShell {
          buildInputs = [
            tools.go
            tools.gopls
            tools.gofumpt
            tools.golangci-lint
            pkgs.prek
            pkgs.softhsm
            pkgs.opensc
          ]
          # TPM2 PKCS#11 support (for //go:build tpm2 integration tests) is
          # Linux-only; keep the dev shell evaluable on Darwin.
          ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
            pkgs.tpm2-pkcs11
            pkgs.tpm2-pkcs11.bin
            pkgs.tpm2-tools
          ];

          shellHook = ''
            export CGO_ENABLED=0
            export GOOS=linux

            # SoftHSM2 configuration
            export SOFTHSM_TOKENS_DIR="$PWD/.softhsm/tokens"
            mkdir -p "$SOFTHSM_TOKENS_DIR"

            export SOFTHSM2_CONF="$PWD/.softhsm/softhsm2.conf"
            if [ ! -f "$SOFTHSM2_CONF" ]; then
              cat > "$SOFTHSM2_CONF" <<EOF
            directories.tokendir = $SOFTHSM_TOKENS_DIR
            objectstore.backend = file
            log.level = INFO
            slots.removable = false
            EOF
            fi

            export SOFTHSM_LIB="${softhsm2-lib}"

            echo "gopkcs11 dev shell"
            echo "  CGO_ENABLED = $CGO_ENABLED"
            echo "  SOFTHSM_LIB = $SOFTHSM_LIB"
          '';
        };
      }
    );
}
