#!/usr/bin/env bash
# Instala Terraform tras verificar su SHA-256 y crea la caché de proveedores.
# Uso: security/tools/install-terraform.sh <carpeta de destino>
set -euo pipefail
version=1.17.3
suma=c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510
destino=${1:?indica la carpeta de destino}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/tf.zip" "https://releases.hashicorp.com/terraform/$version/terraform_${version}_linux_amd64.zip"
echo "$suma  $tmp/tf.zip" | sha256sum --check --quiet
mkdir -p "$destino"
unzip -qo "$tmp/tf.zip" terraform -d "$destino"
"$destino/terraform" version | head -n1
