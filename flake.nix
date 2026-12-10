{
  description = "VeilBreak — Zero-dependency anti-stealth, Firecrawl/AI-crawler & multi-engine browser integrity gate";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          nodejs = pkgs.nodejs_22;
          pkgJson = builtins.fromJSON (builtins.readFile ./package.json);
          veilbreak = pkgs.stdenvNoCC.mkDerivation {
            pname = "veilbreak";
            version = pkgJson.version;
            src = self;

            nativeBuildInputs = [ nodejs ];

            dontConfigure = true;

            buildPhase = ''
              runHook preBuild
              VEILBREAK_RELEASE_OUT_DIR="$PWD/dist" ${nodejs}/bin/node scripts/build-release.js
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              install -Dm755 dist/veilbreak-cli.cjs "$out/libexec/veilbreak/veilbreak-cli.cjs"
              mkdir -p "$out/bin"
              cat > "$out/bin/veilbreak" <<EOF
              #!${pkgs.runtimeShell}
              exec ${nodejs}/bin/node "$out/libexec/veilbreak/veilbreak-cli.cjs" "\$@"
              EOF
              chmod 0755 "$out/bin/veilbreak"

              install -Dm644 dist/veilbreak-gate.js "$out/share/veilbreak/veilbreak-gate.js"
              install -Dm644 dist/veilbreak-gate.balanced.js "$out/share/veilbreak/veilbreak-gate.balanced.js"
              install -Dm644 dist/SRI.txt "$out/share/veilbreak/SRI.txt"
              install -Dm644 LICENSE "$out/share/doc/veilbreak/LICENSE"
              install -Dm644 README.md "$out/share/doc/veilbreak/README.md"
              runHook postInstall
            '';

            doInstallCheck = true;
            installCheckPhase = ''
              "$out/bin/veilbreak" --help | grep -q "VeilBreak v${pkgJson.version}"
              "$out/bin/veilbreak" explain "block stealth browsers on http://localhost:3000" --json | grep -q '"intent"'
            '';

            meta = with pkgs.lib; {
              description = "Zero-dependency anti-stealth, Firecrawl/AI-crawler & multi-engine browser integrity gate";
              homepage = "https://github.com/HusX99/veilbreak";
              license = licenses.asl20;
              mainProgram = "veilbreak";
              platforms = platforms.unix;
            };
          };
        in
        {
          default = veilbreak;
          veilbreak = veilbreak;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/veilbreak";
        };
      });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [ pkgs.nodejs_22 ];
          };
        });
    };
}
