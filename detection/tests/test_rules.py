"""Ejecuta las reglas Sigma sobre eventos sintéticos: YAML -> SQL (pySigma) -> SQLite.

Cada regla se prueba con eventos que deben alertar y eventos que no. Los datos son ficticios.
"""
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.rule import SigmaLevel, SigmaRule

RULES = Path(__file__).resolve().parent.parent / "sigma"
R1, R1B = "01_aws_admin_policy_off_hours_utc", "01b_aws_admin_policy_off_hours_colombia"
R2, R3, R4 = "02_aws_cloudtrail_delete_attempt", "03_app_sql_injection_query", "04_aws_s3_bulk_getobject"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
USER = "arn:aws:iam::111122223333:user/svc-monitoring"
BUCKET = "fleetpay-prod-drivers"
COLUMNS = ["eventTime", "eventSource", "eventName", "errorCode", "userIdentity.arn",
           "requestParameters.policyArn", "requestParameters.bucketName", "query", "sqli_suspect"]


def flatten(event: dict, prefix: str = "") -> dict:
    flat = {}
    for key, value in event.items():
        if isinstance(value, dict):
            flat |= flatten(value, f"{prefix}{key}.")
        else:
            flat[prefix + key] = value
    return flat


def run(rule: str, events: list[dict]) -> list:
    """Alertas de la última consulta del archivo: la regla simple o la correlación."""
    db = sqlite3.connect(":memory:")
    db.create_function("regexp", 2, lambda p, v: v is not None and re.search(p, str(v)) is not None)
    db.execute(f"CREATE TABLE logs ({', '.join(f'`{c}` TEXT' for c in COLUMNS)})")
    rows = [[flatten(e).get(c) for c in COLUMNS] for e in events]
    db.executemany(f"INSERT INTO logs VALUES ({', '.join('?' * len(COLUMNS))})", rows)
    collection = SigmaCollection.from_yaml((RULES / f"{rule}.yml").read_text())
    queries = sqliteBackend(timestamp_field="eventTime").convert(collection)
    return db.execute(queries[-1]).fetchall()


def attach(time: str, policy: str = ADMIN, name: str = "AttachUserPolicy", **extra) -> dict:
    return {"eventTime": f"2026-12-27T{time}Z", "eventSource": "iam.amazonaws.com", "eventName": name,
            "userIdentity": {"arn": USER}, "requestParameters": {"policyArn": policy}, **extra}


@pytest.mark.parametrize("rule,time,fires", [
    (R1, "00:00:00", True), (R1, "05:59:59", True), (R1, "06:00:00", False), (R1, "23:59:59", False),
    (R1B, "04:59:59", False), (R1B, "05:00:00", True), (R1B, "10:59:59", True), (R1B, "11:00:00", False),
])
def test_admin_policy_time_window(rule, time, fires):
    assert len(run(rule, [attach(time)])) == fires


@pytest.mark.parametrize("event", [
    attach("02:00:00", policy="arn:aws:iam::aws:policy/ReadOnlyAccess"),
    attach("02:00:00", name="DetachUserPolicy"),
    attach("02:00:00", errorCode="AccessDenied"),
], ids=["otra-politica", "desadjuntar", "denegado"])
def test_admin_policy_ignores(event):
    assert run(R1, [event]) == []


@pytest.mark.parametrize("name,source,error,fires", [
    ("DeleteTrail", "cloudtrail.amazonaws.com", "AccessDenied", True),
    ("DeleteTrail", "cloudtrail.amazonaws.com", None, True),
    ("DescribeTrails", "cloudtrail.amazonaws.com", None, False),
    ("DeleteBucket", "s3.amazonaws.com", None, False),
])
def test_delete_trail(name, source, error, fires):
    event = {"eventTime": "2026-12-27T01:45:00Z", "eventSource": source, "eventName": name, "errorCode": error}
    assert len(run(R2, [event])) == fires


@pytest.mark.parametrize("query", [
    "q=' UNION SELECT id,email,password_hash,national_id FROM users--",
    "q=x' union/**/all/**/select null,null--",
    "q=' OR '1'='1",
    "q=' or 1=1--",
    "q=x') OR (1=1",
    "q=x'; DROP TABLE drivers",
    "q=1' AND pg_sleep(5)--",
    "q=x' AND (SELECT 1 FROM information_schema.tables LIMIT 1)=1",
    "q=admin'--",
    "q=admin'#",
])
def test_sqli_detected(query):
    assert len(run(R3, [{"query": query}])) == 1


@pytest.mark.parametrize("query", [
    "q=ana", "q=O'Brien", "q=O'Brien #3", "q=D'Angelo Orozco", "q=Sindicato Union de Transportadores",
    "q=select premium", "q=juan perez&page=2", "file=manual-conductor--v2.pdf", "q=Oriana's trip", None, "",
])
def test_sqli_ignores_legitimate(query):
    assert run(R3, [{"query": query}]) == []


@pytest.mark.parametrize("suspect,fires", [(True, True), (False, False), (None, False)])
def test_sqli_flag_on_redacted_query(suspect, fires):
    """La redacción borra el ataque de la consulta; queda el indicador de la aplicación."""
    assert len(run(R3, [{"query": "token=[REDACTADO]", "sqli_suspect": suspect}])) == fires


def reads(count: int, seconds: float, arn: str = USER, bucket: str = BUCKET, error: str | None = None) -> list:
    """`count` lecturas repartidas de forma uniforme en `seconds` segundos, ambos extremos incluidos."""
    start = datetime(2026, 12, 27, 0, 35, tzinfo=timezone.utc)
    step = seconds / max(count - 1, 1)
    return [{"eventTime": (start + timedelta(seconds=i * step)).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "errorCode": error,
             "userIdentity": {"arn": arn}, "requestParameters": {"bucketName": bucket}} for i in range(count)]


@pytest.mark.parametrize("events,fires", [
    (reads(387, 480), True),
    (reads(101, 299), True),
    (reads(100, 299), False),
    (reads(200, 3600), False),
    (reads(150, 200, error="AccessDenied"), False),
    (reads(60, 200) + reads(60, 200, bucket="otro-bucket"), False),
    (reads(60, 200) + reads(60, 200, arn=USER.replace("monitoring", "batch")), False),
], ids=["incidente-387-en-8min", "101", "exactamente-100", "200-en-1h", "denegados", "dos-buckets", "dos-usuarios"])
def test_bulk_getobject(events, fires):
    assert bool(run(R4, events)) == fires


@pytest.mark.parametrize("path", sorted(RULES.glob("*.yml")), ids=lambda p: p.stem)
def test_required_metadata(path):
    for rule in SigmaCollection.from_yaml(path.read_text()).rules:
        assert rule.title and rule.id and rule.status and rule.level and rule.falsepositives and rule.tags
        assert not isinstance(rule, SigmaRule) or rule.logsource


def test_levels_match_requirements():
    level = {p.stem: SigmaCollection.from_yaml(p.read_text()).rules[-1].level for p in RULES.glob("*.yml")}
    assert level[R2] is SigmaLevel.CRITICAL
    assert level[R3] is SigmaLevel.HIGH
