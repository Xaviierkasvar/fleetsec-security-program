#!/usr/bin/env bash
# Descarga providers e imagen de Checkov. Es el único paso que usa la red, así que
# el CI puede cachearlo. Repetir solo si cambian los módulos o las versiones.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

docker image inspect "$CHECKOV_IMAGE" >/dev/null 2>&1 || docker pull --quiet "$CHECKOV_IMAGE"
for env in demo aws-demo; do
  terraform -chdir="$INFRA/envs/$env" init -no-color -lockfile=readonly
done
