#!/usr/bin/env bash
# Comprueba que CKV_FLEETSEC_1 bloquea cada variante insegura y deja pasar 443.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

# Fuera de /infra para que no se cargue .checkov.yaml, que omite los fixtures.
out=$(CHECKOV_WORKDIR=/ checkov -d /infra/checkov/fixtures/insecure --external-checks-dir /infra/checkov/policies \
  --check CKV_FLEETSEC_1 --framework terraform --output json || true)

jq -e '
  ([.results.failed_checks[].resource] | sort) == [
    "aws_security_group.ssh_ipv4",
    "aws_security_group_rule.rdp_ipv6",
    "aws_vpc_security_group_ingress_rule.rango",
    "aws_vpc_security_group_ingress_rule.todo"
  ] and [.results.passed_checks[].resource] == ["aws_vpc_security_group_ingress_rule.https"]
' <<<"$out" >/dev/null || { echo "FALLO: la política propia no se comporta como se espera"; exit 1; }

echo "OK    22 por IPv4 bloqueado"
echo "OK    3389 por IPv6 bloqueado"
echo "OK    rango que contiene 22 y 3389 bloqueado"
echo "OK    todos los protocolos bloqueado"
echo "OK    443 público no lo bloquea esta política"
