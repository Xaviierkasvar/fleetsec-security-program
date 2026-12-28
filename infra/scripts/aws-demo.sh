#!/usr/bin/env bash
# Opera envs/aws-demo en una cuenta AWS real. Orden:
#   cost → plan → up → push-image → plan → up → migrate → plan → up → verify → down
# plan deduce la etapa. Estado, planes, certificado y configuración quedan fuera
# del repositorio, con permisos solo para el usuario.
set -euo pipefail
umask 077

SCRIPTS=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
INFRA=$(dirname "$SCRIPTS")
ENTORNO=aws-demo
PREFIJO=fleetsec-$ENTORNO
REGION=us-east-2
BASE=${FLEETSEC_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/fleetsec/$ENTORNO}
CONFIG=$BASE/config.json
PLAN=$BASE/plan.tfplan
EVIDENCIA=$INFRA/evidence/aws-demo

export AWS_PAGER="" AWS_REGION=$REGION AWS_DEFAULT_REGION=$REGION
export TF_INPUT=0 TF_IN_AUTOMATION=1 TF_DATA_DIR=$BASE/terraform-data
export TF_PLUGIN_CACHE_DIR=${TF_PLUGIN_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/fleetsec/terraform-plugins}

fin() { echo "ERROR: $*" >&2; exit 1; }
tf() { terraform -chdir="$INFRA/envs/$ENTORNO" "$@"; }

# Para todo lo que se guarda como evidencia o se graba en pantalla.
redactar() {
  sed -E -e 's#arn:aws[a-z-]*:[^[:space:]",]+#<ARN>#g' -e "s/${CUENTA:-000000000000}/<CUENTA>/g" \
    -e 's/[A-Za-z0-9-]+\.us-east-2\.elb\.amazonaws\.com/<ALB>/g' -e 's/\b([0-9]{1,3}\.){3}[0-9]{1,3}\b/<IP>/g'
}

# --- Comprobaciones previas: ninguna orden toca AWS sin pasar por aquí ---

exigir_cuenta() {
  [[ ${AWS_PROFILE:-} == fleetsec ]] || fin "exporta AWS_PROFILE=fleetsec"
  # Estas variables tienen prioridad sobre el perfil y apuntarían a otra cuenta.
  [[ -z ${AWS_ACCESS_KEY_ID:-}${AWS_SECRET_ACCESS_KEY:-}${AWS_SESSION_TOKEN:-} ]] || fin "hay claves AWS en el entorno. Elimínalas y usa el perfil"
  [[ -f $CONFIG ]] || fin "falta $CONFIG. Parte de infra/envs/$ENTORNO/config.example.json"
  local esperada region
  esperada=$(jq -er '.account_id | select(test("^[0-9]{12}$") and . != "000000000000")' "$CONFIG") || fin "account_id no válido en $CONFIG"
  CUENTA=$(aws sts get-caller-identity --query Account --output text) || fin "el perfil no puede autenticarse"
  [[ $CUENTA == "$esperada" ]] || fin "el perfil apunta a una cuenta distinta de la configurada"
  region=$(aws configure get region || true)
  [[ $region == "$REGION" ]] || fin "la región del perfil es '${region:-ninguna}', se espera $REGION"
}

confirmar() {
  local respuesta
  read -rp "$1 Escribe $ENTORNO para continuar: " respuesta || true
  [[ $respuesta == "$ENTORNO" ]] || fin "cancelado, no se ha cambiado nada"
}

iniciar() {
  mkdir -p "$BASE" "$TF_PLUGIN_CACHE_DIR"
  # También lo que haya creado el usuario, como config.json.
  chmod -R go= "$BASE"
  tf init -no-color -lockfile=readonly -backend-config="path=$BASE/terraform.tfstate" >"$BASE/init.log" || { cat "$BASE/init.log" >&2; fin "terraform init"; }
}

etapa() {
  if [[ ! -f $BASE/image.json ]]; then echo infraestructura
  elif [[ ! -f $BASE/service.json ]]; then echo imagen
  else echo servicio; fi
}

certificado() {
  [[ -f $BASE/cert.pem && -f $BASE/key.pem ]] && return
  openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj "/CN=api.fleetsec.example" \
    -addext "subjectAltName=DNS:api.fleetsec.example" -keyout "$BASE/key.pem" -out "$BASE/cert.pem" 2>/dev/null
}

variables() {
  VARS=(-var-file="$CONFIG" -var "certificate_file=$BASE/cert.pem" -var "private_key_file=$BASE/key.pem")
  local f
  for f in account.json image.json service.json; do
    [[ -f $BASE/$f ]] && VARS+=(-var-file="$BASE/$f")
  done
  return 0
}

# Lo que una cuenta puede traer de antes y haría fallar el apply a medias.
revisar_cuenta() {
  [[ -z $(tf state list 2>/dev/null) ]] || return 0
  local grabadores roles
  grabadores=$(aws configservice describe-configuration-recorders --query 'ConfigurationRecorders[].name' --output text)
  [[ -z $grabadores ]] || fin "la cuenta ya tiene un grabador de AWS Config ($grabadores) y solo admite uno por región"
  roles=$(aws iam list-roles --path-prefix /aws-service-role/config.amazonaws.com/ --query 'Roles[].RoleName' --output text)
  jq -n --argjson crear "$([[ -z $roles ]] && echo true || echo false)" '{create_config_service_linked_role: $crear}' >"$BASE/account.json"
}

# --- Órdenes ---

# Sin cuenta: plan ficticio y lista pública de precios.
cmd_cost() (
  source "$SCRIPTS/lib.sh"
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  export TF_DATA_DIR=$tmp/data
  plan_aws_demo "$tmp"
  mkdir -p "$EVIDENCIA"
  python3 -I "$SCRIPTS/aws-demo-cost.py" "$tmp/plan.json" | tee "$EVIDENCIA/costo.txt"
)

cmd_plan() {
  exigir_cuenta; iniciar; revisar_cuenta; certificado; variables
  rm -f "$PLAN" "$PLAN".*
  # Solo recibe el nombre que aplica up tras pasar la guarda, también si esta falla.
  local motivos nuevo=$PLAN.pendiente
  tf plan -no-color "${VARS[@]}" -out="$nuevo" >"$PLAN.txt" || fin "el plan falló"
  tf show -json "$nuevo" >"$PLAN.json"
  motivos=$(jq -r -f "$SCRIPTS/aws-demo-guard.jq" "$PLAN.json" | jq -r '.[]') || fin "la guarda no pudo evaluar el plan"
  if [[ -n $motivos ]]; then rm -f "$nuevo"; echo "$motivos" >&2; fin "plan rechazado por la guarda"; fi
  mv "$nuevo" "$PLAN"

  echo "Etapa: $(etapa)"
  jq -r '[.resource_changes[] | select(.mode == "managed") | .change.actions | join("+")] | group_by(.) | map("  \(.[0]): \(length)") | .[]' "$PLAN.json"
  jq -r '.resource_changes[] | select(.change.actions | index("delete")) | "  BORRA \(.address)"' "$PLAN.json"
  echo "Detalle: $PLAN.txt"
  echo "Tras revisarlo: $0 up $(huella)"
}
huella() { sha256sum "$PLAN" | cut -c1-12; }

cmd_up() {
  [[ -f $PLAN ]] || fin "no hay plan guardado. Ejecuta plan"
  [[ ${1:-} == "$(huella)" ]] || fin "indica la huella que mostró plan: up <huella>"
  exigir_cuenta; iniciar
  echo "Etapa: $(etapa)"
  confirmar "Se aplicará el plan $1, con costo en la cuenta."
  # Se retira antes de aplicar: un plan sirve una sola vez, también si falla.
  mv "$PLAN" "$PLAN.usado"
  tf apply -no-color "$PLAN.usado" 2>&1 | tee "$BASE/apply.log" | redactar
  rm -f "$PLAN".*
  echo "Siguiente paso:"
  case $(etapa) in
    infraestructura) echo "  $0 push-image" ;;
    imagen) echo "  $0 migrate" ;;
    servicio) echo "  $0 verify" ;;
  esac
}

cmd_push_image() {
  exigir_cuenta; iniciar
  local repo etiqueta digest
  repo=$(tf output -raw ecr_repository_url) || fin "aplica antes la etapa infraestructura"
  etiqueta=$(date -u +%Y%m%dT%H%M%SZ)
  # Un solo manifiesto: el análisis básico de ECR no admite índices con atestaciones.
  docker build --platform linux/amd64 --provenance=false --sbom=false -t "$repo:$etiqueta" "$SCRIPTS/../../app" 2>&1 | redactar
  # Directorio propio: la credencial de ECR no queda en ~/.docker.
  DOCKER_TMP=$(mktemp -d); trap 'rm -rf "$DOCKER_TMP"' EXIT
  aws ecr get-login-password | DOCKER_CONFIG=$DOCKER_TMP docker login --username AWS --password-stdin "${repo%%/*}" >/dev/null
  DOCKER_CONFIG=$DOCKER_TMP docker push --quiet "$repo:$etiqueta" >/dev/null
  digest=$(aws ecr describe-images --repository-name "${repo#*/}" --image-ids imageTag="$etiqueta" --query 'imageDetails[0].imageDigest' --output text)
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || fin "ECR no devolvió el digest"
  aws ecr wait image-scan-complete --repository-name "${repo#*/}" --image-id imageDigest="$digest" &&
    aws ecr describe-image-scan-findings --repository-name "${repo#*/}" --image-id imageDigest="$digest" \
      --query 'imageScanFindings.findingSeverityCounts' --output json || echo "AVISO: ECR no entregó el análisis de la imagen"
  jq -n --arg d "$digest" '{image_digest: $d}' >"$BASE/image.json"
  # Una imagen nueva exige repetir migrator antes de arrancar la API.
  rm -f "$BASE/service.json"
  echo "Imagen $digest. Siguiente paso: $0 plan"
}

cmd_migrate() {
  exigir_cuenta; iniciar
  [[ -f $BASE/image.json ]] || fin "ejecuta antes push-image"
  local m cluster definicion imagen red tarea codigo
  m=$(tf output -json migration) || fin "aplica antes la etapa infraestructura"
  cluster=$(jq -r .cluster <<<"$m"); definicion=$(jq -r .task_definition <<<"$m")
  imagen=$(aws ecs describe-task-definition --task-definition "$definicion" --query 'taskDefinition.containerDefinitions[0].image' --output text)
  [[ $imagen == *@$(jq -r .image_digest "$BASE/image.json") ]] || fin "la tarea aún no usa la imagen subida. Ejecuta plan y up"
  red=$(jq -c '{awsvpcConfiguration: {subnets, securityGroups: .security_groups, assignPublicIp: "DISABLED"}}' <<<"$m")
  tarea=$(aws ecs run-task --cluster "$cluster" --task-definition "$definicion" --launch-type FARGATE \
    --network-configuration "$red" --query 'tasks[0].taskArn' --output text)
  [[ $tarea == arn:* ]] || fin "ECS no pudo lanzar migrator"
  aws ecs wait tasks-stopped --cluster "$cluster" --tasks "$tarea"
  codigo=$(aws ecs describe-tasks --cluster "$cluster" --tasks "$tarea" --query 'tasks[0].containers[0].exitCode' --output text)
  aws logs tail "$(jq -r .log_group <<<"$m")" --since 30m --format short | redactar || true
  if [[ $codigo != 0 ]]; then
    aws ecs describe-tasks --cluster "$cluster" --tasks "$tarea" --query 'tasks[0].[stoppedReason,containers[0].reason]' --output text | redactar >&2
    fin "migrator terminó con código $codigo"
  fi
  echo '{"api_enabled": true}' >"$BASE/service.json"
  echo "Esquema creado. Siguiente paso: $0 plan"
}

cmd_verify() {
  exigir_cuenta; iniciar
  mkdir -p "$EVIDENCIA"
  # Con pipefail, un caso fallido hace fallar la orden aunque la salida pase por tee.
  verificar 2>&1 | redactar | tee "$EVIDENCIA/verify.txt"
}

verificar() (
  alb=$(tf output -raw alb_dns_name); host=$(tf output -raw domain_name)
  cluster=$(tf output -json migration | jq -r .cluster)
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  fallos=0
  caso() { # descripción | condición ya evaluada: 0 u otro
    if [[ $2 == 0 ]]; then echo "OK    $1"; else echo "FALLO $1"; fallos=$((fallos + 1)); fi
  }
  # Valida el certificado propio: nada de --insecure.
  pedir() { curl -sS --max-time 20 --cacert "$BASE/cert.pem" --connect-to "$host:443:$alb:443" -o "$tmp/cuerpo" -D "$tmp/cabeceras" -w '%{http_code}' "$@" || echo 000; }
  si() { if "$@" >/dev/null 2>&1; then echo 0; else echo 1; fi; }
  es() { si test "$1" = "$2"; }
  cumple() { if jq -e "$1" >/dev/null 2>&1; then echo 0; else echo 1; fi; }

  aws ecs wait services-stable --cluster "$cluster" --services api
  caso "la API está estable en ECS" 0
  caso "GET /health responde 200 por HTTPS" "$(es "$(pedir "https://$host/health")" 200)"

  # Usuario desechable. La contraseña y el token no pasan por argumentos ni salida.
  id=$(date +%s)
  jq -n --arg e "verify-$id@fleetsec.example" --arg p "$(openssl rand -hex 16)" --arg n "$id" \
    '{email: $e, password: $p, full_name: "Verificacion Ficticia", national_id: $n, phone: "+573000000000"}' >"$tmp/alta"
  jq '{email, password}' "$tmp/alta" >"$tmp/login"
  caso "registro de un conductor: 201" "$(es "$(pedir -H 'Content-Type: application/json' --data @"$tmp/alta" "https://$host/auth/register")" 201)"
  caso "login real: 200" "$(es "$(pedir -H 'Content-Type: application/json' --data @"$tmp/login" "https://$host/auth/login")" 200)"
  jq -r '"Authorization: Bearer \(.access_token)"' "$tmp/cuerpo" >"$tmp/auth" 2>/dev/null || : >"$tmp/auth"

  caso "GET /me con el token: 200" "$(es "$(pedir -H @"$tmp/auth" "https://$host/me")" 200)"
  caso "GET /admin/users sin token: 401" "$(es "$(pedir "https://$host/admin/users")" 401)"
  codigo=$(pedir -H @"$tmp/auth" "https://$host/admin/users")
  caso "GET /admin/users como conductor: 403" "$(es "$codigo" 403)"
  caso "ese 403 lo emite la aplicación (JSON con detail)" "$(cumple .detail <"$tmp/cuerpo")"

  desde=$(($(date +%s) * 1000))
  codigo=$(pedir -G -H @"$tmp/auth" --data-urlencode "q=' UNION SELECT email,password_hash FROM users-- " "https://$host/drivers/search")
  caso "inyección SQL en /drivers/search: 403" "$(es "$codigo" 403)"
  caso "ese 403 no llega a la aplicación" "$(es "$(cumple .detail <"$tmp/cuerpo")" 1)"
  bloqueos=0
  for _ in {1..20}; do
    bloqueos=$(aws logs filter-log-events --log-group-name "aws-waf-logs-$PREFIJO-alb" --start-time "$desde" \
      --filter-pattern '{ $.action = "BLOCK" && $.terminatingRuleId = "AWSManagedRulesSQLiRuleSet" }' --output json | jq '.events | length')
    ((bloqueos > 0)) && break
    sleep 15
  done
  caso "el registro del WAF atribuye el bloqueo a AWSManagedRulesSQLiRuleSet" "$(si test "$bloqueos" -gt 0)"
  caso "un Host ajeno recibe el 403 por defecto del ALB" \
    "$(es "$(pedir -H 'Host: otro.example' "https://$host/health")" 403)"

  rds=$(aws rds describe-db-instances --db-instance-identifier "$PREFIJO-postgres" --output json)
  caso "RDS cifrado y sin acceso público" "$(cumple '.DBInstances[0] | .StorageEncrypted and (.PubliclyAccessible | not)' <<<"$rds")"
  caso "RDS Multi-AZ" "$(cumple '.DBInstances[0].MultiAZ' <<<"$rds")"
  valkey=$(aws elasticache describe-replication-groups --replication-group-id "$PREFIJO-cache" --output json)
  caso "Valkey Multi-AZ, con TLS y cifrado" "$(cumple '.ReplicationGroups[0] | .MultiAZ == "enabled" and .TransitEncryptionEnabled and .AtRestEncryptionEnabled' <<<"$valkey")"
  caso "CloudTrail está registrando" "$(es "$(aws cloudtrail get-trail-status --name "$PREFIJO-trail" --query IsLogging --output text)" True)"

  echo "Fallos: $fallos"
  ((fallos == 0))
)

# Escribe una línea por recurso con costo. Un error de la API no cuenta como cero.
residuos() {
  local error=0 out
  mirar() { # servicio | orden
    local nombre=$1; shift
    if ! out=$("$@" --output json 2>"$BASE/aws.err"); then
      echo "SIN COMPROBAR $nombre: $(head -c 300 "$BASE/aws.err" | tr '\n' ' ')"; error=1; return 0
    fi
    jq -r --arg n "$nombre" '(. // [])[] | "\($n): \(.)"' <<<"$out"
  }
  local et="Name=tag:Environment,Values=$ENTORNO"
  mirar "RDS" aws rds describe-db-instances --query "DBInstances[?starts_with(DBInstanceIdentifier, '$PREFIJO')].DBInstanceIdentifier"
  mirar "RDS snapshot" aws rds describe-db-snapshots --query "DBSnapshots[?starts_with(DBInstanceIdentifier, '$PREFIJO')].DBSnapshotIdentifier"
  mirar "RDS copia automática" aws rds describe-db-instance-automated-backups --query "DBInstanceAutomatedBackups[?starts_with(DBInstanceIdentifier, '$PREFIJO')].DBInstanceIdentifier"
  mirar "ElastiCache" aws elasticache describe-replication-groups --query "ReplicationGroups[?starts_with(ReplicationGroupId, '$PREFIJO')].ReplicationGroupId"
  mirar "ECS" aws ecs list-clusters --query "clusterArns[?contains(@, '$PREFIJO')]"
  mirar "ALB" aws elbv2 describe-load-balancers --query "LoadBalancers[?starts_with(LoadBalancerName, '$PREFIJO')].LoadBalancerName"
  mirar "Endpoint" aws ec2 describe-vpc-endpoints --filters "$et" --query "VpcEndpoints[?State!='deleted'].VpcEndpointId"
  mirar "VPC" aws ec2 describe-vpcs --filters "$et" --query 'Vpcs[].VpcId'
  mirar "IP elástica" aws ec2 describe-addresses --query 'Addresses[].AllocationId'
  mirar "NAT" aws ec2 describe-nat-gateways --filter Name=state,Values=pending,available --query 'NatGateways[].NatGatewayId'
  mirar "WAF" aws wafv2 list-web-acls --scope REGIONAL --query "WebACLs[?starts_with(Name, '$PREFIJO')].Name"
  mirar "Secreto" aws secretsmanager list-secrets --include-planned-deletion --query "SecretList[?starts_with(Name, '$PREFIJO') || starts_with(Name, 'rds!')].Name"
  mirar "KMS activa" aws kms list-aliases --query "Aliases[?starts_with(AliasName, 'alias/$PREFIJO')].AliasName"
  mirar "ECR" aws ecr describe-repositories --query "repositories[?starts_with(repositoryName, '$PREFIJO')].repositoryName"
  mirar "S3" aws s3api list-buckets --query "Buckets[?starts_with(Name, '$PREFIJO')].Name"
  mirar "Config" aws configservice describe-configuration-recorders --query "ConfigurationRecorders[?name=='$PREFIJO'].name"
  mirar "CloudTrail" aws cloudtrail describe-trails --query "trailList[?starts_with(Name, '$PREFIJO')].Name"
  mirar "Alarma" aws cloudwatch describe-alarms --alarm-name-prefix "$PREFIJO" --query 'MetricAlarms[].AlarmName'
  mirar "Logs" aws logs describe-log-groups --query "logGroups[?contains(logGroupName, '$PREFIJO') || logGroupName=='RDSOSMetrics'].logGroupName"
  # Las CMK salen también de aquí: borrar el alias no programa el borrado de la clave.
  local arn estado
  if ! out=$(aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=FleetSec "Key=Environment,Values=$ENTORNO" --query 'ResourceTagMappingList[].ResourceARN' --output json 2>"$BASE/aws.err"); then
    echo "SIN COMPROBAR etiquetas: $(head -c 300 "$BASE/aws.err")"; return 1
  fi
  while read -r arn; do
    case $arn in
      '') ;;
      *:kms:*:key/*)
        estado=$(aws kms describe-key --key-id "$arn" --query KeyMetadata.KeyState --output text) || { echo "SIN COMPROBAR KMS $arn"; error=1; continue; }
        [[ $estado == PendingDeletion ]] || echo "KMS $estado: $arn" ;;
      # Sin costo, o ya contados arriba por su propio servicio.
      *:task-definition/* | *:rds:* | *:elasticache:* | *:ecs:* | *:elasticloadbalancing:* | *:ec2:* | *:wafv2:* | *:secretsmanager:* | *:ecr:* | *:s3:::* | *:config:* | *:acm:* | *:sns:* | *:iam:* | *:cloudtrail:* | *:cloudwatch:* | *:logs:*) ;;
      *) echo "Etiquetado: $arn" ;;
    esac
  done < <(jq -r '.[]' <<<"$out")
  return $error
}

# Los crean RDS, ECS y los servicios de registro, no Terraform.
borrar_logs_automaticos() {
  local g
  for g in "/aws/ecs/containerinsights/$PREFIJO/performance" "/aws/rds/instance/$PREFIJO-postgres/postgresql" \
    "/aws/rds/instance/$PREFIJO-postgres/upgrade" "aws-waf-logs-$PREFIJO-alb"; do
    if [[ $(aws logs describe-log-groups --log-group-name-prefix "$g" --query 'length(logGroups)' --output text) != 0 ]]; then
      aws logs delete-log-group --log-group-name "$g"
    fi
  done
  # Lo comparten todas las instancias de la cuenta: solo si ya no queda ninguna.
  if [[ $(aws rds describe-db-instances --query 'length(DBInstances)' --output text) == 0 &&
    $(aws logs describe-log-groups --log-group-name-prefix RDSOSMetrics --query 'length(logGroups)' --output text) != 0 ]]; then
    aws logs delete-log-group --log-group-name RDSOSMetrics
  fi
}

# Fecha en que vence Object Lock para el último objeto. Vacía si ya venció o no se conoce.
fin_retencion() { # bucket
  local ultimo vence
  ultimo=$(aws s3api list-object-versions --bucket "$1" --output json --query 'max_by(Versions || `[]`, &LastModified).LastModified' 2>/dev/null | jq -r '. // empty') || return 0
  [[ -n $ultimo ]] || return 0
  vence=$(date -u -d "$ultimo + 1 day" +%s) || return 0
  if ((vence > $(date -u +%s))); then date -u -d "@$vence" '+%F %T UTC'; fi
}

# Solo quedan el bucket con retención vigente y las CMK, que Terraform no puede borrar antes que
# él. Con la retención vencida, que el bucket siga ahí es un fallo.
solo_retenido() { # recursos en el estado | dirección del bucket | nombre del bucket
  grep -qxF "$2" <<<"$1" || return 1
  [[ -z $(grep -vxF "$2" <<<"$1" | grep -v '^module\.security_baseline\.module\.kms\.aws_kms_key\.') ]] || return 1
  vence=$(fin_retencion "$3")
  [[ -n $vence ]]
}

cmd_down() {
  exigir_cuenta; iniciar; certificado; variables
  local quedan rotacion bucket="module.security_baseline.module.storage.aws_s3_bucket.this[\"evidence\"]" i restantes rc=0
  local nombre=$PREFIJO-evidence-$CUENTA vence='' claves
  quedan=$(tf state list)
  echo "Recursos en el estado: $(grep -c . <<<"$quedan" || true)"
  confirmar "Se destruirá todo, con sus datos y sin copia final."
  rm -f "$PLAN" "$PLAN".*

  # La rotación pertenece al secreto que gestiona RDS y desaparece con la
  # instancia. Cancelarla por separado puede ser rechazado.
  rotacion=module.security_baseline.module.database.aws_secretsmanager_secret_rotation.master
  if grep -qxF "$rotacion" <<<"$quedan"; then tf state rm -backup="$BASE/state-rm.backup" "$rotacion" >/dev/null; fi

  # Los servicios de registro pueden escribir en un bucket recién vaciado: se reintenta.
  for i in 1 2 3; do
    tf destroy -no-color -auto-approve "${VARS[@]}" 2>&1 | tee "$BASE/destroy-$i.log" | redactar || true
    quedan=$(tf state list)
    if [[ -z $quedan ]] || solo_retenido "$quedan" "$bucket" "$nombre"; then break; fi
    sleep 60
  done
  rm -f "$BASE/image.json" "$BASE/service.json"
  borrar_logs_automaticos

  echo; echo "Comprobación por servicio y por etiquetas:"
  restantes=$(residuos) || rc=1
  if solo_retenido "$quedan" "$bucket" "$nombre"; then
    echo "Queda el bucket de evidencias: Object Lock COMPLIANCE impide borrarlo antes de 1 día."
    echo "Repite '$0 down' después de: $vence"
    echo "Hasta entonces siguen activas las CMK, de las que depende: unos 0,03 USD al día cada una."
    restantes=$(grep -vxF "S3: $nombre" <<<"$restantes" || true)
    # Más claves activas que en el estado: alguna quedó sin gestionar y hay que mostrarla.
    claves=$(grep -c 'aws_kms_key' <<<"$quedan" || true)
    if (($(grep -c '^KMS .*:key/' <<<"$restantes" || true) <= claves)); then restantes=$(grep -v '^KMS .*:key/' <<<"$restantes" || true); fi
    [[ -n $restantes || $rc != 0 ]] || return 3
  fi
  if [[ -n $restantes || -n $quedan || $rc != 0 ]]; then
    redactar <<<"${restantes:-Quedan recursos en el estado}" >&2
    fin "quedan recursos o comprobaciones pendientes. Revisa $BASE/destroy-*.log y repite down"
  fi
  rm -f "$BASE/cert.pem" "$BASE/key.pem" "$BASE/account.json"
  echo "OK: no queda nada con costo. Las CMK están en espera de borrado, sin cargo."
}

cmd_status() {
  exigir_cuenta; iniciar
  echo "Etapa pendiente: $(etapa)"
  echo "Recursos en el estado: $(tf state list 2>/dev/null | grep -c . || true)"
  local lista rc=0
  lista=$(residuos) || rc=1
  if [[ -n $lista ]]; then echo "Recursos con costo o sin comprobar:"; redactar <<<"$lista"; else echo "Sin recursos con costo."; fi
  return $rc
}

case ${1:-} in
  cost | plan | verify | down | status | migrate) "cmd_$1" ;;
  up) cmd_up "${2:-}" ;;
  push-image) cmd_push_image ;;
  *) echo "Uso: $0 cost|plan|up <huella>|push-image|migrate|verify|down|status" >&2; exit 2 ;;
esac
