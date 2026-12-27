"""Bloquea SSH (22) y RDP (3389) abiertos a todo Internet, por IPv4 o IPv6.

Cubre las tres formas de declarar reglas en el provider AWS 6 y los rangos de
puertos que incluyen 22 o 3389, no solo la coincidencia exacta.
"""

from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck

ADMIN_PORTS = (22, 3389)
ANYWHERE = {"0.0.0.0/0", "::/0"}


def _first(value):
    while isinstance(value, list):
        value = value[0] if value else None
    return value


def _flat(value):
    if isinstance(value, list):
        return [x for item in value for x in _flat(item)]
    return [value]


def _is_open(rule):
    sources = set()
    for key in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"):
        sources.update(str(x) for x in _flat(rule.get(key, [])))
    if not sources & ANYWHERE:
        return False
    protocol = str(_first(rule.get("protocol", rule.get("ip_protocol", ["-1"]))))
    if protocol in ("-1", "all"):
        return True
    try:
        low, high = int(_first(rule["from_port"])), int(_first(rule["to_port"]))
    except (KeyError, TypeError, ValueError):
        return True  # puerto desconocido con origen público: se bloquea
    return any(low <= port <= high for port in ADMIN_PORTS)


class NoPublicAdminPorts(BaseResourceCheck):
    def __init__(self):
        super().__init__(
            name="Ningún SG abre 22 o 3389 a 0.0.0.0/0 ni ::/0",
            id="CKV_FLEETSEC_1",
            categories=[CheckCategories.NETWORKING],
            supported_resources=[
                "aws_security_group",
                "aws_default_security_group",
                "aws_security_group_rule",
                "aws_vpc_security_group_ingress_rule",
            ],
        )

    def scan_resource_conf(self, conf):
        if self.entity_type.endswith("security_group"):
            rules = [r for r in conf.get("ingress", []) if isinstance(r, dict)]
        elif self.entity_type == "aws_security_group_rule":
            rules = [conf] if _first(conf.get("type")) == "ingress" else []
        else:
            rules = [conf]
        return CheckResult.FAILED if any(map(_is_open, rules)) else CheckResult.PASSED


check = NoPublicAdminPorts()
