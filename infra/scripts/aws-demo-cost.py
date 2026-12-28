#!/usr/bin/env python3
"""Costo de envs/aws-demo a partir de su plan y de la lista pública de precios.

Uso: aws-demo-cost.py plan.json [directorio de caché]
No usa credenciales. Si un precio no aparece o es ambiguo, falla en vez de estimarlo.
"""

import csv
import json
import pathlib
import sys
import time
import urllib.request

URL = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/{}/current/us-east-2/index.csv"
MES = 730  # horas. AWS prorratea por hora los cargos mensuales de esta tabla.
SESIONES = {"prueba": 4, "grabación": 4}

# Consumo supuesto por sesión: no sale del plan. Se mide después en Cost Explorer.
SUPUESTOS = {
    "gb_logs": 1,
    "gb_endpoints": 2,
    "peticiones_waf": 10_000,
    "peticiones_kms": 20_000,
    "peticiones_s3": 20_000,
    "cambios_config_por_recurso": 3,
    "evaluaciones_por_regla": 100,
    "metricas_container_insights": 50,
}


class Precios:
    def __init__(self, cache: pathlib.Path):
        self.cache, self.filas, self.fechas = cache, {}, {}
        cache.mkdir(parents=True, exist_ok=True)

    def _cargar(self, servicio: str) -> None:
        archivo = self.cache / f"{servicio}.csv"
        if not archivo.exists() or time.time() - archivo.stat().st_mtime > 86400:
            parcial = archivo.with_suffix(".parcial")
            with urllib.request.urlopen(URL.format(servicio), timeout=120) as r, parcial.open("wb") as f:
                while bloque := r.read(1 << 20):
                    f.write(bloque)
            parcial.replace(archivo)
        with archivo.open(newline="", encoding="utf-8") as f:
            filas = list(csv.reader(f))
        # Cinco líneas de metadatos antes de la cabecera.
        self.fechas[servicio] = next(x[1] for x in filas[:5] if x[0] == "Publication Date")
        self.filas[servicio] = [dict(zip(filas[5], x)) for x in filas[6:]]

    def usd(self, servicio: str, uso: str, **filtro: str) -> float:
        if servicio not in self.filas:
            self._cargar(servicio)
        hallados = {
            float(x["PricePerUnit"])
            for x in self.filas[servicio]
            if x["TermType"] == "OnDemand" and x["usageType"] == uso and x["StartingRange"] == "0"
            and all(x[k.replace("_", " ")] == v for k, v in filtro.items())
        }
        if len(hallados) != 1:
            sys.exit(f"Precio ausente o ambiguo: {servicio} {uso} {filtro}: {sorted(hallados)}")
        return hallados.pop()


def main() -> None:
    plan = json.load(open(sys.argv[1]))
    cache = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else pathlib.Path.home() / ".cache/fleetsec/prices")
    p = Precios(cache)

    recursos: dict[str, list[dict]] = {}
    for r in plan["resource_changes"]:
        if r["mode"] == "managed" and r["change"]["after"] is not None:
            recursos.setdefault(r["type"], []).append(r["change"]["after"])
    n = {tipo: len(lista) for tipo, lista in recursos.items()}
    zonas = plan["planned_values"]["outputs"]["billable_zones"]["value"]

    [db] = recursos["aws_db_instance"]
    [cache_] = recursos["aws_elasticache_replication_group"]
    [servicio] = recursos["aws_ecs_service"]
    if not servicio["desired_count"]:
        sys.exit("El plan no arranca la API: el costo saldría incompleto.")
    tarea = next(t for t in recursos["aws_ecs_task_definition"] if t["family"].endswith("-api"))
    [acl] = recursos["aws_wafv2_web_acl"]
    interfaz = sum(e["vpc_endpoint_type"] == "Interface" for e in recursos["aws_vpc_endpoint"])
    az = "Multi-AZ" if db["multi_az"] else "Single-AZ"
    pre = "Multi-AZ-" if db["multi_az"] else ""
    tareas, vcpu, gb = servicio["desired_count"], int(tarea["cpu"]) / 1024, int(tarea["memory"]) / 1024
    secretos = n["aws_secretsmanager_secret"] + 1  # más el de la credencial maestra, que crea RDS

    # (concepto, cantidad, USD por hora de una unidad)
    por_hora = [
        ("Endpoints de interfaz, por zona", interfaz * zonas["interface_endpoints"],
         p.usd("AmazonVPC", "USE2-VpcEndpoint-Hours")),
        ("Fargate, tareas de la API", tareas,
         vcpu * p.usd("AmazonECS", "USE2-Fargate-vCPU-Hours:perCPU") + gb * p.usd("AmazonECS", "USE2-Fargate-GB-Hours")),
        (f"RDS {db['instance_class']} {az}", 1,
         p.usd("AmazonRDS", f"USE2-{'Multi-AZ' if db['multi_az'] else 'Instance'}Usage:{db['instance_class']}",
               Database_Engine="PostgreSQL")),
        (f"RDS almacenamiento gp3 {az}, GB", db["allocated_storage"],
         p.usd("AmazonRDS", f"USE2-RDS:{pre}GP3-Storage", Database_Engine="PostgreSQL") / MES),
        (f"ElastiCache {cache_['node_type']}, nodos", cache_["num_cache_clusters"],
         p.usd("AmazonElastiCache", f"USE2-NodeUsage:{cache_['node_type']}", Cache_Engine="Valkey")),
        ("ALB", n["aws_lb"], p.usd("AWSELB", "USE2-LoadBalancerUsage", operation="LoadBalancing:Application")),
        ("ALB, 1 LCU supuesta", n["aws_lb"], p.usd("AWSELB", "USE2-LCUUsage", operation="LoadBalancing:Application")),
        ("IPv4 públicas del ALB, una por zona", zonas["alb"], p.usd("AmazonVPC", "USE2-PublicIPv4:InUseAddress")),
        ("WAF, web ACL", n["aws_wafv2_web_acl"], p.usd("awswaf", "USE2-WebACLV2") / MES),
        ("WAF, reglas y grupos", len(acl["rule"]), p.usd("awswaf", "USE2-RuleV2") / MES),
        ("KMS, claves propias", n["aws_kms_key"], p.usd("awskms", "us-east-2-KMS-Keys") / MES),
        ("Secrets Manager, secretos", secretos, p.usd("AWSSecretsManager", "USE2-AWSSecretsManager-Secrets") / MES),
        ("CloudWatch, alarmas", n["aws_cloudwatch_metric_alarm"], p.usd("AmazonCloudWatch", "USE2-CW:AlarmMonitorUsage") / MES),
        ("CloudWatch, métricas de los filtros", n["aws_cloudwatch_log_metric_filter"],
         p.usd("AmazonCloudWatch", "USE2-CW:MetricMonitorUsage") / MES),
        ("Container Insights, métricas supuestas", SUPUESTOS["metricas_container_insights"],
         p.usd("AmazonCloudWatch", "USE2-CW:MetricsUsage", operation="MetricStorage:CI-ECS") / MES),
    ]
    total_recursos = sum(n.values())
    por_sesion = [
        ("AWS Config, cambios registrados", total_recursos * SUPUESTOS["cambios_config_por_recurso"],
         p.usd("AWSConfig", "USE2-ConfigurationItemRecorded")),
        ("AWS Config, evaluaciones", n["aws_config_config_rule"] * SUPUESTOS["evaluaciones_por_regla"],
         p.usd("AWSConfig", "USE2-ConfigRuleEvaluations")),
        ("CloudWatch Logs, GB ingeridos", SUPUESTOS["gb_logs"], p.usd("AmazonCloudWatch", "USE2-DataProcessing-Bytes")),
        ("Endpoints, GB procesados", SUPUESTOS["gb_endpoints"], p.usd("AmazonVPC", "USE2-VpcEndpoint-Bytes")),
        ("S3, escrituras", SUPUESTOS["peticiones_s3"], p.usd("AmazonS3", "USE2-Requests-Tier1")),
        ("KMS, peticiones", SUPUESTOS["peticiones_kms"], p.usd("awskms", "us-east-2-KMS-Requests")),
        ("WAF, peticiones", SUPUESTOS["peticiones_waf"], p.usd("awswaf", "USE2-Request")),
    ]

    hora = sum(c * u for _, c, u in por_hora)
    sesion = sum(c * u for _, c, u in por_sesion)

    print("Costo de envs/aws-demo en us-east-2, USD, sin impuestos ni créditos")
    print("Fuente: lista pública de precios de AWS. Publicación más reciente usada:", max(p.fechas.values()))
    print(f"\n{'Cargo por hora':<42}{'Cant.':>6}{'USD/h':>10}{'USD/día':>10}")
    for concepto, c, u in sorted(por_hora, key=lambda x: -x[1] * x[2]):
        print(f"{concepto:<42}{c:>6}{c * u:>10.4f}{c * u * 24:>10.2f}")
    print(f"{'Total':<48}{hora:>10.4f}{hora * 24:>10.2f}")

    print(f"\n{'Uso supuesto por sesión':<42}{'Cant.':>6}{'USD':>10}")
    for concepto, c, u in sorted(por_sesion, key=lambda x: -x[1] * x[2]):
        print(f"{concepto:<42}{c:>6}{c * u:>10.4f}")
    print(f"{'Total por sesión':<48}{sesion:>10.4f}")

    print()
    for nombre, horas in SESIONES.items():
        print(f"Sesión de {nombre}, {horas} h: {hora * horas + sesion:.2f} USD")
    print(f"Total de las dos sesiones: {sum(hora * h + sesion for h in SESIONES.values()):.2f} USD")

    grupos: dict[str, float] = {}
    for concepto, c, u in por_hora:
        clave = concepto.split()[0].rstrip(",")
        clave = {"IPv4": "ALB", "Container": "CloudWatch"}.get(clave, clave)
        grupos[clave] = grupos.get(clave, 0) + c * u
    mayores = sorted(grupos.items(), key=lambda x: -x[1])[:3]
    print("Tres mayores por hora:", ", ".join(f"{k} {v:.4f} ({v / hora:.0%})" for k, v in mayores))
    print("\nNo incluye transferencia de salida a Internet ni almacenamiento residual de S3, ECR y copias de RDS.")


if __name__ == "__main__":
    main()
