#!/usr/bin/env bash
# Prueba el perfil aws-demo sin cuenta: su plan, la guarda y el comportamiento de
# aws-demo.sh con aws, terraform y docker simulados.
set -euo pipefail
# shellcheck disable=SC2015 # ok y mal no fallan: aquí A && B || C equivale a if
source "$(dirname "$0")/lib.sh"

tmp=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"' EXIT
rc=0
ok() { echo "OK    $1"; }
mal() { echo "FALLO $1"; rc=1; }

# --- Plan ---
mkdir "$tmp/plan"; plan_aws_demo "$tmp/plan"
plan=$tmp/plan/plan.json
motivos=$(jq -r -f "$INFRA/scripts/aws-demo-guard.jq" "$plan" | jq -r '.[]')
[[ -z $motivos ]] && ok "el plan pasa la guarda ($(jq '.resource_changes | length' "$plan") recursos)" || mal "guarda: $motivos"
python3 - "$tmp/plan" <<'PY' && ok "la clave del certificado no está en el plan" || mal "la clave del certificado está en el plan"
import pathlib, sys, zipfile
d = pathlib.Path(sys.argv[1])
clave = d.joinpath("key.pem").read_text().splitlines()[1].encode()
partes = [d.joinpath("plan.json").read_bytes()] + [zipfile.ZipFile(d / "plan.tfplan").read(n) for n in zipfile.ZipFile(d / "plan.tfplan").namelist()]
sys.exit(any(clave in p for p in partes))
PY

guarda() { # nombre | cambio jq sobre el plan | motivo esperado
  if jq "$2" "$plan" | jq -r -f "$INFRA/scripts/aws-demo-guard.jq" | grep -qF "$3"; then ok "guarda: $1"; else mal "guarda no detecta: $1"; fi
}
tipo() { echo "(.resource_changes[] | select(.type == \"$1\") | .change.after)"; }
guarda "región ajena" "$(tipo aws_sns_topic).region = \"us-east-1\"" "región distinta"
guarda "GuardDuty" '.resource_changes[0].type = "aws_guardduty_detector"' "no admitido en la cuenta"
guarda "SG con CIDR" "$(tipo aws_vpc_security_group_ingress_rule).cidr_ipv4 = \"0.0.0.0/0\"" "regla de entrada con CIDR"
guarda "prefix list abierto" "$(tipo aws_ec2_managed_prefix_list).entry[0].cidr = \"0.0.0.0/0\"" "más amplio que /24"
guarda "RDS protegido" "$(tipo aws_db_instance).deletion_protection = true" "RDS no se puede borrar"
guarda "Object Lock largo" "$(tipo aws_s3_bucket_object_lock_configuration).rule[0].default_retention[0].days = 90" "Object Lock distinto"
guarda "WAF con cabecera" "$(tipo aws_wafv2_web_acl).description = \"X-Forwarded-For\"" "confía en X-Forwarded-For"
guarda "data source" '.resource_changes[0].mode = "data"' "lee la cuenta durante el plan"
guarda "otro proveedor" '.configuration.provider_config.otro = {"name": "aws", "alias": "otro"}' "proveedor con alias"
guarda "sin etiquetas" "$(tipo aws_db_instance).tags_all.Environment = \"otro\"" "sin etiquetas"

# --- Script con órdenes simuladas ---
export CURL_REAL; CURL_REAL=$(command -v curl)
export PATH="$INFRA/scripts/fixtures:$PATH" FALSO_PLAN=$plan FALSO_REGISTRO=$tmp/registro FALSO_ESTADO=$tmp/estado
export FLEETSEC_STATE_DIR=$tmp/base AWS_PROFILE=fleetsec
unset AWS_SHARED_CREDENTIALS_FILE AWS_CONFIG_FILE
mkdir "$FLEETSEC_STATE_DIR"
echo '{"account_id": "123456789012", "allowed_client_cidrs": ["203.0.113.10/32"]}' >"$FLEETSEC_STATE_DIR/config.json"
demo=$tmp/infra/scripts/aws-demo.sh
# Copia: verify escribe evidencia y no debe pisar la real.
mkdir -p "$tmp/infra/envs/aws-demo"; cp -r "$INFRA/scripts" "$tmp/infra/"
export PATH="$tmp/infra/scripts/fixtures:$PATH"
sed -i 's/sleep 60/sleep 0/' "$demo"

espera() { # nombre | código | texto en la salida | texto que NO debe registrarse | orden...
  local nombre=$1 codigo=$2 texto=$3 vetado=$4 out real=0; shift 4
  : >"$FALSO_REGISTRO"
  out=$("$@" 2>&1) || real=$?
  if [[ $real == "$codigo" && $out == *"$texto"* ]] && { [[ -z $vetado ]] || ! grep -qF -- "$vetado" "$FALSO_REGISTRO"; }; then ok "$nombre"
  else mal "$nombre (código $real)"; tail -5 <<<"$out"; fi
}
escribir() { local r=$1; shift; "$@" <<<"$r"; }

espera "sin perfil no llama a AWS" 1 "AWS_PROFILE" "aws" env -u AWS_PROFILE "$demo" plan
espera "claves en el entorno: se niega" 1 "claves AWS" "aws" env AWS_ACCESS_KEY_ID=x "$demo" down
espera "otra cuenta: se niega" 1 "cuenta distinta" "terraform" env FALSO_CUENTA=999999999999 "$demo" plan
espera "otra región: se niega" 1 "se espera us-east-2" "terraform" env FALSO_REGION=us-east-1 "$demo" plan
espera "grabador de Config previo: se niega" 1 "ya tiene un grabador" "terraform plan" env FALSO_GRABADOR=previo "$demo" plan
espera "up sin plan: se niega" 1 "no hay plan" "terraform apply" "$demo" up abc
echo '{' >"$tmp/roto.json"
espera "guarda que falla: el plan no queda aplicable" 1 "no pudo evaluar" "terraform apply" env FALSO_PLAN="$tmp/roto.json" "$demo" plan
[[ ! -f $FLEETSEC_STATE_DIR/plan.tfplan ]] && ok "sin plan guardado tras el fallo" || mal "quedó un plan sin validar"
espera "plan muestra la etapa y la huella" 0 "Etapa: infraestructura" "terraform apply" "$demo" plan
huella=$(sha256sum "$FLEETSEC_STATE_DIR/plan.tfplan" | cut -c1-12)
espera "up con otra huella: se niega" 1 "huella" "terraform apply" "$demo" up 000000000000
espera "up sin escribir el entorno: se niega" 1 "cancelado" "terraform apply" escribir no "$demo" up "$huella"
espera "up aplica el plan revisado" 0 "push-image" "" escribir aws-demo "$demo" up "$huella"
grep -q "terraform apply .*plan.tfplan.usado" "$FALSO_REGISTRO" && ok "se aplicó el plan guardado" || mal "no se aplicó el plan guardado"
espera "un plan no sirve dos veces" 1 "no hay plan" "terraform apply" escribir aws-demo "$demo" up "$huella"
espera "migrate antes de la imagen: se niega" 1 "push-image" "run-task" "$demo" migrate
espera "push-image registra el digest" 0 "Imagen sha256:" "" "$demo" push-image
espera "migrator fallido no habilita la API" 1 "código 1" "" env FALSO_CODIGO=1 "$demo" migrate
[[ ! -f $FLEETSEC_STATE_DIR/service.json ]] && ok "la API sigue sin habilitar" || mal "la API quedó habilitada"
espera "migrate habilita la API" 0 "Esquema creado" "" "$demo" migrate
espera "la etapa siguiente es servicio" 0 "Etapa: servicio" "" "$demo" plan
[[ -z $(find "$FLEETSEC_STATE_DIR" -type f -perm /077) ]] && ok "archivos locales solo para el usuario" || mal "permisos de archivos locales"

servir() { # modo sin WAF
  rm -f "$tmp/puerto"
  FALSO_SIN_WAF=$1 python3 "$tmp/infra/scripts/fixtures/api.py" "$FLEETSEC_STATE_DIR/cert.pem" "$FLEETSEC_STATE_DIR/key.pem" "$tmp/puerto" & servidor=$!
  until [[ -s $tmp/puerto ]]; do sleep 0.1; done
  export FALSO_PUERTO; FALSO_PUERTO=$(<"$tmp/puerto")
}
servir 0
espera "verify pasa con login, 403 y WAF" 0 "Fallos: 0" "" "$demo" verify
kill "$servidor"; servir 1
espera "verify falla si el WAF no bloquea" 1 "FALLO inyección SQL" "" "$demo" verify
kill "$servidor"
grep -qE '123456789012|127\.0\.0\.1|arn:aws' "$tmp/infra/evidence/aws-demo/verify.txt" && mal "evidencia sin redactar" || ok "evidencia redactada"

todo=$'module.security_baseline.module.kms.aws_kms_key.this["rds"]\nmodule.security_baseline.module.database.aws_secretsmanager_secret_rotation.master'
evidencias='module.security_baseline.module.storage.aws_s3_bucket.this["evidence"]'
echo "$todo" >"$FALSO_ESTADO"
espera "down sin escribir el entorno: se niega" 1 "cancelado" "terraform destroy" escribir "" "$demo" down
espera "down detecta un RDS que sigue vivo" 1 "quedan recursos" "" escribir aws-demo env FALSO_RDS='["fleetsec-aws-demo-postgres"]' "$demo" down
grep -q -- "state rm -backup=$FLEETSEC_STATE_DIR/" "$FALSO_REGISTRO" && ok "la copia del estado queda fuera del repositorio" || mal "state rm deja una copia del estado en el repositorio"
espera "down no da por limpio un servicio sin comprobar" 1 "SIN COMPROBAR WAF" "" escribir aws-demo env FALSO_ERROR=list-web-acls "$demo" down
retenido=$evidencias$'\n''module.security_baseline.module.kms.aws_kms_key.this["logs"]'
clave=arn:aws:kms:us-east-2:123456789012:key
export FALSO_S3='["fleetsec-aws-demo-evidence-123456789012"]'
destruir() { escribir aws-demo env "$@" "$demo" down; }
intentos() { [[ $(grep -c "terraform destroy" "$FALSO_REGISTRO") == "$1" ]] && ok "$2" || mal "$2"; }
espera "down avisa del bucket retenido" 3 "después de: $(date -u -d '23 hours' +%F)" "" destruir FALSO_QUEDA="$evidencias"
espera "down admite las CMK de las que depende el bucket" 3 "siguen activas las CMK" "" destruir FALSO_QUEDA="$retenido" FALSO_ETIQUETADO="[\"$clave/a\"]"
intentos 1 "con la retención vigente no se reintenta"
espera "down muestra una CMK activa que no está en el estado" 1 "KMS Enabled" "" destruir FALSO_QUEDA="$retenido" FALSO_ETIQUETADO="[\"$clave/a\", \"$clave/b\"]"
espera "retención vencida y el bucket sigue: es un fallo" 1 "quedan recursos" "" destruir FALSO_QUEDA="$retenido" FALSO_ULTIMO='"2026-01-01T00:00:00+00:00"'
intentos 3 "con la retención vencida se reintenta tres veces"
espera "bucket sin versiones que no se borra: es un fallo" 1 "quedan recursos" "" destruir FALSO_QUEDA="$retenido" FALSO_ULTIMO=null
espera "no se pudo leer la retención: es un fallo" 1 "quedan recursos" "" destruir FALSO_QUEDA="$retenido" FALSO_ERROR=list-object-versions
espera "muchos recursos junto al bucket: no se dan por retenidos" 1 "quedan recursos" "" destruir FALSO_QUEDA="$evidencias"$'\n'"$(printf 'module.security_baseline.module.network.aws_subnet.larga[%s]\n' {1..1500})"
unset FALSO_S3
espera "down no admite otro recurso junto al bucket" 1 "quedan recursos" "" escribir aws-demo env FALSO_QUEDA="$evidencias"$'\n''module.security_baseline.module.network.aws_vpc.this' "$demo" down
espera "down del día siguiente termina limpio" 0 "no queda nada con costo" "" destruir FALSO_ETIQUETADO="[\"$clave/a\"]" FALSO_CLAVE=PendingDeletion

exit $rc
