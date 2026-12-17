{
  description = "Find expiring certificates, JWTs and hardcoded valid-until dates in a repo before they break it";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs nixpkgs.lib.systems.flakeExposed;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.python3Packages.buildPythonApplication (finalAttrs: {
            pname = "expiry-radar";
            version = "0.3.1";
            pyproject = true;

            src = pkgs.fetchPypi {
              pname = "expiry_radar";
              inherit (finalAttrs) version;
              hash = "sha256-0SWNvVg/74+SDO8g2ux71aQYKuD7Ewrh2CfC2tgFWPY=";
            };

            build-system = with pkgs.python3Packages; [ setuptools ];

            pythonImportsCheck = [ "expiry_radar" ];

            doInstallCheck = true;

            installCheckPhase = ''
              runHook preInstallCheck

              $out/bin/expiry-radar --help > /dev/null

              runHook postInstallCheck
            '';

            meta = {
              description = "Find expiring certificates, JWTs and hardcoded valid-until dates in a repo before they break it";
              homepage = "https://github.com/RakTikoo/expiry-radar";
              license = pkgs.lib.licenses.mit;
            };
          });
        }
      );

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/expiry-radar";
          meta = {
            description = "Find expiring certificates, JWTs and hardcoded valid-until dates in a repo before they break it";
          };
        };
      });
    };
}
