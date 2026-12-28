# shellcheck shell=bash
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

# Plan de envs/aws-demo sin cuenta, con la API en marcha. Deja plan.json en $1.
plan_aws_demo() { # directorio | argumentos extra de terraform plan
  local dir=$1 env=${AWS_DEMO_DIR:-$INFRA/envs/aws-demo}; shift
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=api.fleetsec.example" \
    -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
  # Con init.sh ya ejecutado no hace falta red.
  if [[ -n ${TF_DATA_DIR:-} || ! -d $env/.terraform ]]; then
    terraform -chdir="$env" init -no-color -lockfile=readonly >"$dir/init.log" || { cat "$dir/init.log" >&2; return 1; }
  fi
  terraform -chdir="$env" plan -no-color -out="$dir/plan.tfplan" -var offline=true -var account_id=123456789012 \
    -var 'allowed_client_cidrs=["203.0.113.10/32"]' -var certificate_file="$dir/cert.pem" -var private_key_file="$dir/key.pem" \
    -var api_enabled=true -var "image_digest=sha256:$(printf '0%.0s' {1..64})" "$@" >"$dir/plan.txt" 2>&1 || { tail -30 "$dir/plan.txt" >&2; return 1; }
  terraform -chdir="$env" show -json "$dir/plan.tfplan" >"$dir/plan.json"
}
