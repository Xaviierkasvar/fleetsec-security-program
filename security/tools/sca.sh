#!/usr/bin/env bash
# Trivy: dependencias del repositorio, o imagen y SBOM a partir de un fichero tar.
# Uso: security/tools/sca.sh dependencias
#      security/tools/sca.sh imagen <imagen.tar>
#      security/tools/sca.sh sbom <imagen.tar>
set -euo pipefail
source "$(dirname "$0")/lib.sh"
modo=${1:?dependencias, imagen o sbom}
img=$(imagen trivy)
mkdir -p "$CACHE/trivy"
montaje=()
trivy() {
  # Desde /tmp y con configuración propia: un trivy.yaml o un .trivyignore del repositorio
  # analizado podría ocultar vulnerabilidades.
  contenedor -w /tmp -v "$CACHE/trivy:/cache" "${montaje[@]}" "$img" \
    --cache-dir /cache --config /gates/tools/trivy-config.yaml "$@"
}
if [[ $modo != dependencias ]]; then
  # Se lee el tar: el contenedor no necesita el socket de Docker.
  tar=$(realpath "${2:?falta el tar de la imagen}")
  montaje=(-v "$tar:/imagen.tar:ro")
fi

case $modo in
  dependencias)
    # lab/ es vulnerable a propósito y no se despliega.
    trivy fs --quiet --scanners vuln --ignorefile /dev/null --list-all-pkgs --format json \
      --skip-dirs lab --skip-dirs reports --skip-dirs app/.venv --skip-dirs security/gates/.venv /src >"$SALIDA/trivy-fs.json"
    gate trivy sca "$SALIDA/trivy-fs.json"
    ;;
  imagen)
    trivy image --quiet --scanners vuln --ignorefile /dev/null --format json --input /imagen.tar >"$SALIDA/trivy-imagen.json"
    gate trivy imagen "$SALIDA/trivy-imagen.json"
    ;;
  sbom)
    sbom="$SALIDA/sbom.cdx.json"
    trivy image --quiet --format cyclonedx --input /imagen.tar >"$sbom"
    contenedor --network none -e DOTNET_BUNDLE_EXTRACT_BASE_DIR=/tmp -v "$SALIDA:/salida:ro" "$(imagen cyclonedx)" \
      validate --input-file /salida/sbom.cdx.json --input-format json --fail-on-errors
    # Un SBOM válido pero vacío no sirve: debe contener las dependencias directas de app/.
    gate sbom "$sbom"
    ;;
  *) echo "modo desconocido: $modo" >&2; exit 2 ;;
esac
