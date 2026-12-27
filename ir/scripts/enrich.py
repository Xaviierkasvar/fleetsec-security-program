#!/usr/bin/env python3
"""Enriquece IPs con fuentes públicas. Solo consulta pasiva: nunca se conecta a la IP.

Uso: enrich.py [IP ...]   (sin argumentos usa el Threat Intel Set)
Claves opcionales por entorno: VT_API_KEY, ABUSEIPDB_API_KEY, SHODAN_API_KEY, OTX_API_KEY.
Una fuente sin clave o con error se registra como tal; no se rellenan valores.
Guarda la respuesta cruda de cada fuente en ir/evidence/enrichment/<ip>/<fuente>.json.
"""
import ipaddress
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

IR = Path(__file__).resolve().parent.parent
TI_SET = IR / "threat-intel" / "fleetsec-threat-intel-set.txt"
OUT = IR / "evidence" / "enrichment"
ENV = os.environ.get


def sources(ip: str) -> dict:
    """nombre -> (url, cabeceras, variable de entorno exigida)"""
    q = urllib.parse.quote(ip)
    ripe = "https://stat.ripe.net/data"
    shodan = urllib.parse.quote(ENV("SHODAN_API_KEY", ""))
    return {
        "ripestat-prefix": (f"{ripe}/prefix-overview/data.json?resource={q}", {}, None),
        "ripestat-asn-enunciado": (f"{ripe}/as-overview/data.json?resource=AS213151", {}, None),
        "ripestat-geo": (f"{ripe}/maxmind-geo-lite/data.json?resource={q}", {}, None),
        "onionoo": (f"https://onionoo.torproject.org/details?search={q}", {}, None),
        "tor-exit-list": ("https://check.torproject.org/torbulkexitlist", {}, None),
        "shodan-internetdb": (f"https://internetdb.shodan.io/{q}", {}, None),
        "otx": (f"https://otx.alienvault.com/api/v1/indicators/IPv4/{q}/general",
                {"X-OTX-API-KEY": ENV("OTX_API_KEY")} if ENV("OTX_API_KEY") else {}, None),
        "virustotal": (f"https://www.virustotal.com/api/v3/ip_addresses/{q}",
                       {"x-apikey": ENV("VT_API_KEY", "")}, "VT_API_KEY"),
        "abuseipdb": (f"https://api.abuseipdb.com/api/v2/check?ipAddress={q}&maxAgeInDays=90",
                      {"Key": ENV("ABUSEIPDB_API_KEY", ""), "Accept": "application/json"},
                      "ABUSEIPDB_API_KEY"),
        "shodan": (f"https://api.shodan.io/shodan/host/{q}?key={shodan}", {}, "SHODAN_API_KEY"),
    }


def fetch(ip: str, name: str, spec: tuple) -> dict:
    url, headers, required = spec
    record = {"source": name, "ip": ip, "url": url.split("?key=")[0],
              "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if required and not ENV(required):
        return record | {"status": "pendiente de clave", "requires": required}
    request = urllib.request.Request(url, headers={"User-Agent": "ip-enrichment/1.0", **headers})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read().decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError) as error:
        return record | {"status": "error", "error": str(error)}
    if name == "tor-exit-list":
        exits = body.split()
        return record | {"status": "ok", "data": {"listed": ip in exits, "list_size": len(exits)}}
    try:
        return record | {"status": "ok", "data": json.loads(body)}
    except json.JSONDecodeError:
        return record | {"status": "error", "error": "respuesta no JSON"}


def main() -> int:
    ips = sys.argv[1:] or TI_SET.read_text().split()
    for ip in ips:
        if not ipaddress.ip_address(ip).is_global:
            print(f"{ip}: no es pública; no se consulta a terceros", file=sys.stderr)
            return 2
        folder = OUT / ip
        folder.mkdir(parents=True, exist_ok=True)
        specs = sources(ip)
        with ThreadPoolExecutor(len(specs)) as pool:
            results = pool.map(lambda item: fetch(ip, *item), specs.items())
            for result in results:
                path = folder / f"{result['source']}.json"
                path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
                print(f"{ip}  {result['source']:<24} {result['status']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
