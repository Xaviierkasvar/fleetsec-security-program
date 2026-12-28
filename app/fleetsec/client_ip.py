"""IP del cliente según los proxies de confianza declarados (TRUSTED_PROXY_HOPS)."""

import ipaddress

from starlette.types import Scope


def resolve_client_ip(scope: Scope, trusted_hops: int) -> str | None:
    """Con N saltos, el valor N de X-Forwarded-For contando desde el final.

    Lo anterior a ese valor lo escribe el cliente y se ignora. Si faltan valores o el
    elegido no es una IP, se usa la de la conexión.
    """
    conexion = scope["client"][0] if scope.get("client") else None
    if trusted_hops < 1:
        return conexion
    cadena = b",".join(v for k, v in scope["headers"] if k == b"x-forwarded-for").decode("latin-1")
    valores = cadena.split(",") if cadena else []
    if len(valores) < trusted_hops:
        return conexion
    candidato = valores[-trusted_hops].strip()
    if "%" in candidato:
        return conexion
    try:
        # Forma canónica: dos escrituras de la misma IPv6 comparten contador.
        return str(ipaddress.ip_address(candidato))
    except ValueError:
        return conexion
