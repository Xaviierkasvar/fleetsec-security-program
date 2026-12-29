#!/usr/bin/env bash
# Introduce violaciones en copias temporales y exige que terraform test falle con
# el mensaje esperado. Demuestra que las pruebas detectan, no solo que pasan.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mods=modules/security-baseline/modules

mutate() { # nombre | archivo | buscar | reemplazar | archivo de prueba | mensaje esperado
  local name=$1 file=$2 from=$3 to=$4 test=$5 expected=$6 dir="$tmp/$1"
  mkdir -p "$dir/infra" "$dir/ir"
  cp -r "$INFRA/modules" "$INFRA/envs" "$dir/infra/"
  cp -r "$INFRA/../ir/threat-intel" "$dir/ir/"
  FROM=$from TO=$to python3 - "$dir/infra/$file" <<'PY'
import os, sys
path, old = sys.argv[1], os.environ["FROM"]
text = open(path).read()
assert text.count(old) >= 1, f"no se encontró el texto a mutar en {path}"
open(path, "w").write(text.replace(old, os.environ["TO"], 1))
PY
  # La copia trae rutas de módulos relativas, válidas también aquí.
  if out=$(cd "$dir/infra/envs/demo" && terraform test -no-color -filter="tests/$test" 2>&1); then
    echo "FALLO $name: la violación no se detectó"; return 1
  fi
  if tr -s ' \n│' ' ' <<<"$out" | grep -qF "$expected"; then
    echo "OK    $name"
  else
    echo "FALLO $name: falló por otro motivo"; tail -20 <<<"$out"; return 1
  fi
}

pids=()
mutate sg-abierto "$mods/network/main.tf" 'prefix_list_id    = var.cloudfront_prefix_list_id' 'cidr_ipv4         = "0.0.0.0/0"' access.tftest.hcl "Una regla de SG usa CIDR" & pids+=($!)
mutate iam-comodin "$mods/compute/main.tf" '["rds-db:connect"]' '["rds-db:*"]' access.tftest.hcl "Un rol ECS usa comodines en Action" & pids+=($!)
mutate rds-publico "$mods/database/main.tf" 'publicly_accessible    = false' 'publicly_accessible    = true' data.tftest.hcl "RDS tiene endpoint público" & pids+=($!)
mutate kms-sin-rotacion "$mods/kms/main.tf" 'enable_key_rotation     = true' 'enable_key_rotation     = false' data.tftest.hcl "Toda CMK debe rotar cada año" & pids+=($!)
mutate object-lock-governance "$mods/storage/main.tf" 'mode = "COMPLIANCE"' 'mode = "GOVERNANCE"' data.tftest.hcl "no tiene Object Lock COMPLIANCE" & pids+=($!)
mutate trail-una-region "$mods/logging/main.tf" 'is_multi_region_trail         = var.multi_region' 'is_multi_region_trail         = false' detection.tftest.hcl "CloudTrail debe ser multirregión" & pids+=($!)
mutate cache-sin-tls "$mods/cache/main.tf" 'transit_encryption_mode    = "required"' 'transit_encryption_mode    = "preferred"' data.tftest.hcl "Valkey admite conexiones sin TLS" & pids+=($!)
mutate guardduty-solo-high "$mods/detection/main.tf" 'numeric = [">=", 4, "<", 7]' 'numeric = [">=", 7]' detection.tftest.hcl "ConsoleLoginSuccess.B (Medium) no genera aviso" & pids+=($!)
mutate scp-sin-destino envs/demo/main.tf 'scp_target_ids            = ["ou-examplerootid111-exampleouid111"]' '' organization.tftest.hcl "La SCP no está adjunta a ninguna OU ni cuenta" & pids+=($!)
mutate scp-sin-adjunto "$mods/iam/main.tf" 'for_each = var.create_scp ? var.scp_target_ids : []' 'for_each = toset([])' organization.tftest.hcl "La SCP no está adjunta a ninguna OU ni cuenta" & pids+=($!)
mutate scp-sin-disablekey "$mods/iam/main.tf" '"kms:DisableKey",' '' access.tftest.hcl "La lista de acciones antiforenses de la SCP no es la documentada" & pids+=($!)

rc=0
for p in "${pids[@]}"; do wait "$p" || rc=1; done
exit $rc
