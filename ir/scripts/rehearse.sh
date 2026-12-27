#!/usr/bin/env bash
# Ensaya el playbook contra moto (AWS simulado). Extrae los bloques bash de playbook.md y los
# ejecuta tal cual: primero los pasos en orden, luego los rollback en orden inverso.
# Nunca usa AWS real: credenciales ficticias y endpoint local obligatorio.
#
# Uso: rehearse.sh            levanta moto en 127.0.0.1:5055 y lo elimina al terminar
#      MOTO_URL=http://127.0.0.1:PUERTO rehearse.sh   usa uno ya levantado, que se reinicia
set -euo pipefail
IMAGE="motoserver/moto@sha256:9d6a02f85c40484818cece7a5f54cb27ca4a5eabcfe395c8da1462dcd4997219"
IR=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d); export WORK="$TMP/work"; mkdir "$WORK"
CONTAINER=""
cleanup() { local rc=$?; if [ $rc != 0 ] && [ -f "$TMP/seed.log" ]; then tail -3 "$TMP/seed.log"; fi; rm -rf "$TMP"; if [ -n "$CONTAINER" ]; then docker rm -f "$CONTAINER" >/dev/null; fi; }
trap cleanup EXIT
if [ -z "${MOTO_URL:-}" ]; then
  CONTAINER=$(docker run -d --rm -e MOTO_IAM_LOAD_MANAGED_POLICIES=true -p 127.0.0.1:5055:5000 "$IMAGE")
  MOTO_URL=http://127.0.0.1:5055
fi
[[ "$MOTO_URL" =~ ^http://(127\.0\.0\.1|localhost):[0-9]+$ ]] || { echo "Solo se permite un endpoint local" >&2; exit 2; }
curl -fs --retry 30 --retry-delay 1 --retry-all-errors -o /dev/null -X POST "$MOTO_URL/moto-api/reset"

export AWS_ENDPOINT_URL=$MOTO_URL AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
export AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_CONFIG_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
export AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_SESSION_TOKEN=testing
unset AWS_PROFILE

# --- Estado del incidente ---
seed_iam() {
  aws iam create-user --user-name svc-monitoring
  aws iam create-access-key --user-name svc-monitoring
  aws iam create-login-profile --user-name svc-monitoring --password "Ensayo-$(openssl rand -hex 12)!"
  aws iam attach-user-policy --user-name svc-monitoring --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
  aws iam create-user --user-name dev-inicial
  aws iam create-access-key --user-name dev-inicial
  aws iam create-user --user-name usuario-del-hallazgo
  aws iam create-role --role-name app-role --assume-role-policy-document '{"Version":"2012-10-17","Statement":[]}'
}
seed_ec2() {
  local ami subnet vpc
  vpc=$(aws ec2 create-vpc --cidr-block 10.0.0.0/16 --query Vpc.VpcId --output text)
  subnet=$(aws ec2 create-subnet --vpc-id "$vpc" --cidr-block 10.0.2.0/24 --query Subnet.SubnetId --output text)
  ami=$(aws ec2 describe-images --query 'Images[0].ImageId' --output text)
  aws ec2 run-instances --image-id "$ami" --subnet-id "$subnet" --private-ip-address 10.0.2.45
  aws ec2 run-instances --image-id "$ami" --subnet-id "$subnet" --query 'Instances[0].InstanceId' --output text > "$TMP/instance"
}
seed_data() {
  aws s3api create-bucket --bucket fleetpay-prod-drivers
  aws s3api create-bucket --bucket trail-ensayo
  echo '{"Records":[]}' | aws s3 cp - s3://trail-ensayo/AWSLogs/123456789012/CloudTrail/ejemplo.json
  local key; key=$(aws kms create-key --query KeyMetadata.KeyId --output text)
  aws kms create-alias --alias-name alias/prod-data-key --target-key-id "$key"
}
seed_ecs() {
  aws ecs create-cluster --cluster-name prod
  aws ecs register-task-definition --family telemetria --container-definitions '[{"name":"x","image":"docker.io/attacker/exfil:latest","memory":128}]'
  aws ecs register-task-definition --family legitima --container-definitions '[{"name":"x","image":"registro.example/app:1.0","memory":128}]'
}
seed_org() {
  aws organizations create-organization --feature-set ALL
  aws organizations create-account --account-name prod --email prod@fleetsec.example --query CreateAccountStatus.AccountId --output text > "$TMP/account"
}
pids=()
for part in iam ec2 data ecs org; do (set -e; "seed_$part") >> "$TMP/seed.log" 2>&1 & pids+=($!); done
for pid in "${pids[@]}"; do wait "$pid"; done
FINDING_INSTANCE=$(cat "$TMP/instance"); ORG_TARGET_ID=$(cat "$TMP/account")
SEEDED_INSTANCE=$FINDING_INSTANCE
export ORG_TARGET_ID SEEDED_INSTANCE
T0=$(date -u -d '-2 hours' +%Y-%m-%dT%H:%M:%SZ); export T0
export IR_ROLE_ARN=arn:aws:iam::123456789012:role/incident-response
export EVIDENCE_BUCKET=evidencia-ensayo TRAIL_BUCKET=trail-ensayo

# --- Ejecución ---
python3 - "$IR/playbook.md" "$TMP" <<'PY'
import json, os, re, subprocess, sys
from pathlib import Path

text = Path(sys.argv[1]).read_text()
blocks = re.findall(r"```bash\n# \[([\w.]+)\] (.*?)\n(.*?)```", text, re.S)
total = len(re.findall(r"```bash\n", text))
if len(blocks) != total:
    sys.exit(f"{total - len(blocks)} bloque(s) sin etiqueta")

# moto no ofrece lookup-events ni hallazgos: se inyectan el usuario del hallazgo y actividad de otra identidad.
def event(name, source, kind, arn, ip="185.220.101.22", read_only=False):
    return json.dumps({"eventTime": "2026-01-01T00:15:00Z", "eventSource": source, "eventName": name,
                       "readOnly": read_only, "awsRegion": "us-east-1", "sourceIPAddress": ip,
                       "userIdentity": {"type": kind, "arn": f"arn:aws:{arn}"}, "requestParameters": None})

EVENTS = "\n".join([
    event("CreateLoginProfile", "iam.amazonaws.com", "IAMUser", "iam::123456789012:user/equipo/dev-inicial"),
    event("GetCallerIdentity", "sts.amazonaws.com", "AssumedRole", "sts::123456789012:assumed-role/app-role/s1", read_only=True),
    event("ListUsers", "iam.amazonaws.com", "IAMUser", "iam::123456789012:user/legitimo", "198.51.100.7", True),
])
# Sustituye a aws en los bloques sin ensayo: valida comando y parámetros sin enviar nada.
SHIM = r'''
aws() {
  # La CLI valida los parámetros antes de conectar: si llega a fallar la conexión, el comando es válido.
  local out
  out=$(AWS_MAX_ATTEMPTS=1 command aws "$@" --endpoint-url http://127.0.0.1:9 --cli-connect-timeout 1 2>&1) || true
  case "$out" in *"Could not connect"*) ;; *) echo "INVALIDO: aws $* -> $out" >&2; touch "$SHIM_FAIL" ;; esac
  case "$*" in *CloudTrailEvent*) echo '[]' ;; *FindingIds*) printf '%032d\n' 0 ;; *DetectorIds*) printf '%032d\n' 1 ;;
    *TrailARN*) echo arn:aws:cloudtrail:us-east-1:123456789012:trail/ejemplo ;; *) echo valor-ejemplo ;; esac
}
'''
MARK = "@@RESULTADO@@"
tmp = Path(sys.argv[2])
env_file = tmp / "env"
forward = [b for b in blocks if not b[0].endswith("r")]
rollback = [b for b in reversed(blocks) if b[0].endswith("r")]
checks = {t.split(".")[0]: (t, code) for t, _, code in blocks if t.endswith(".v")}
script, controlled, syntax = ["exec 2>&1"], set(), []

def write(name, code, save=True):
    # Cada bloque corre con -euo pipefail; las variables pasan de uno a otro por archivo.
    path = tmp / f"block-{name}"
    body = f'set -euo pipefail\n[ -f "{env_file}" ] && . "{env_file}"\n{code}\n'
    if save:
        body += f'declare -p | grep -vE "^declare -[a-zA-Z-]*r|^declare -[aA]|BASH|SHELLOPTS" > "{env_file}"\n'
    path.write_text(body)
    return path

for tag, title, code in forward + rollback:
    step = tag.split(".")[0]
    # Control negativo: la verificación debe fallar antes de aplicar el paso.
    if tag == step and step in {"1", "2", "3", "7"} or tag == "0.4":
        name, check = checks[step]
        script.append(f"if bash '{write('pre-' + name, check, save=False)}' >/dev/null 2>&1; then echo '{MARK} pre-{name} FALLO'; "
                      f"else echo '{MARK} pre-{name} OK'; fi")
        controlled.add(name)
    if title.startswith("SIN ENSAYO"):
        # Trabaja sobre una copia para que los valores de ejemplo no contaminen el ensayo.
        fail, copy = tmp / f"invalid-{tag}", tmp / f"work-{tag}"
        path = write(tag, f"SHIM_FAIL='{fail}'\ncp -r \"$WORK\" '{copy}'; WORK='{copy}'\n{SHIM}\n{code}\n[ ! -e '{fail}' ]", save=False)
        syntax.append((tag, path))
        continue
    extra = "\nexport FINDING_INSTANCE=$SEEDED_INSTANCE\n" if tag == "P" else ""
    script.append(f"if bash '{write(tag, code + extra)}'; then echo '{MARK} {tag} OK'; else echo '{MARK} {tag} FALLO'; fi")
    if tag == "P":
        (tmp / "events").write_text(EVENTS + "\n")
        (tmp / "initial").write_text("2026-01-01T00:00:00Z\tusuario-del-hallazgo\tAIDAEJEMPLO\n")
        script.append(f"cp '{tmp}/events' \"$WORK/cloudtrail-events.jsonl\"; cp '{tmp}/initial' \"$WORK/initial-identity.tsv\"; echo ejemplo > \"$WORK/dnsfw-association\"")
for tag, path in syntax:
    script.append(f"(if bash '{path}' > '{path}.log' 2>&1; then echo OK; else echo FALLO; fi > '{path}.rc') &")
script.append("wait")
for tag, path in syntax:
    script.append(f"cat '{path}.log'; if grep -q OK '{path}.rc'; then echo '{MARK} {tag} SINTAXIS'; else echo '{MARK} {tag} FALLO'; fi")
result = subprocess.run(["bash", "-c", "\n".join(script)], capture_output=True, text=True, env=os.environ)
status, output, buffer = {}, {}, []
for line in result.stdout.splitlines():
    if line.startswith(MARK):
        _, tag, value = line.split()
        status[tag], output[tag], buffer = value, buffer, []
    else:
        buffer.append(line)
for tag, title, _ in forward + rollback:
    print(f"{status.get(tag, 'SIN RESULTADO'):<8} [{tag}] {title.removeprefix('SIN ENSAYO: ')}")
    if status.get(tag) == "FALLO":
        print("    " + "\n    ".join(output[tag][-15:]))
print("\nControl negativo (la verificación falla si el paso no se aplicó): "
      + ", ".join(f"{t} {status['pre-' + t]}" for t in sorted(controlled)))
bad = [t for t in status if status[t] == "FALLO"]
print(f"\n{sum(v == 'OK' for v in status.values())} OK, {len(bad)} con fallo, "
      f"{sum(v == 'SINTAXIS' for v in status.values())} solo sintaxis")
sys.exit(bool(bad) or len(status) != len(blocks) + len(controlled))
PY
