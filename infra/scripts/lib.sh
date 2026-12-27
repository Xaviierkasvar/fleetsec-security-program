# Entorno común: aísla Terraform y Checkov de cualquier credencial del equipo.
export AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_CONFIG_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
export TF_IN_AUTOMATION=1 TF_INPUT=0
# Los providers se descargan una vez y se comparten entre ejecuciones y copias.
export TF_PLUGIN_CACHE_DIR=${TF_PLUGIN_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/fleetsec/terraform-plugins}
mkdir -p "$TF_PLUGIN_CACHE_DIR"

INFRA=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CHECKOV_IMAGE=bridgecrew/checkov:3.4.18@sha256:b491df0a7df0000662db0480057b868d50c12318874a800043d8f3e80c80f0ac

# Sin red: el código no sale del equipo y el resultado no depende de terceros.
checkov() {
  docker run --rm --network none -e LOG_LEVEL=ERROR -v "$INFRA:/infra:ro" -w "${CHECKOV_WORKDIR:-/infra}" "$CHECKOV_IMAGE" "$@" 2>/dev/null
}
