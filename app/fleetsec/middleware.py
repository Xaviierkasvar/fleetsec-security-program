"""Middleware ASGI: límites de URL y cuerpo, IP del cliente, cabeceras de seguridad y access log."""

import asyncio
import json
import logging
import time
import uuid

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from fleetsec.client_ip import resolve_client_ip
from fleetsec.logging_config import contexto_http
from fleetsec.redaction import is_sqli_suspect, redact_query, redact_url_part

access_logger = logging.getLogger("fleetsec.access")
error_logger = logging.getLogger("fleetsec.error")

_CABECERAS = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"cache-control", b"no-store"),
    (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), geolocation=(), microphone=()"),
)


# Límites de la URL, comprobados antes de redactar: redactar cuesta CPU en el event loop.
MAX_TARGET_BYTES = 2 * 1024
MAX_QUERY_PARAMS = 50
# Plazo total para recibir el cuerpo, llegue al ritmo que llegue.
BODY_TIMEOUT_SECONDS = 10.0
_PARAMETROS_DE_NOMBRE = {"/drivers/search": frozenset({"q"})}


async def _responder(send: Send, status: int, detalle: str) -> None:
    cuerpo = json.dumps({"detail": detalle}).encode()
    # Son rechazos sin leer la petición entera: la conexión se cierra para no quedar retenida.
    cabeceras = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(cuerpo)).encode()),
        (b"connection", b"close"),
    ]
    await send({"type": "http.response.start", "status": status, "headers": cabeceras})
    await send({"type": "http.response.body", "body": cuerpo})


def prepare_log_fields(scope: Scope) -> tuple[bool, str, str, bool | None]:
    """Devuelve si la URL excede los límites y los campos ya redactados para el log."""
    consulta = scope.get("query_string", b"")
    largo = len(scope.get("raw_path") or scope["path"].encode()) + len(consulta)
    if largo > MAX_TARGET_BYTES or consulta.count(b"&") >= MAX_QUERY_PARAMS:
        return True, "[DEMASIADO LARGA]", "[DEMASIADO LARGA]", None
    cruda = consulta.decode("latin-1")
    ruta = redact_url_part(scope["path"].replace("+", "%2B"))
    nombres = _PARAMETROS_DE_NOMBRE.get(scope["path"].rstrip("/"), frozenset())
    return False, ruta, redact_query(cruda, nombres), is_sqli_suspect(cruda)


class SecurityMiddleware:
    def __init__(self, app: ASGIApp, max_body_bytes: int, trusted_hops: int = 0) -> None:
        self.app = app
        self.max_body = max_body_bytes
        self.trusted_hops = trusted_hops

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        inicio = time.perf_counter()
        request_id = uuid.uuid4().hex
        estado: dict[str, int | None] = {"status": None}
        scope.setdefault("state", {})

        async def enviar(mensaje: Message) -> None:
            if mensaje["type"] == "http.response.start":
                estado["status"] = mensaje["status"]
                mensaje["headers"] = [*mensaje.get("headers", []), *_CABECERAS, (b"x-request-id", request_id.encode())]
            await send(mensaje)

        ip = resolve_client_ip(scope, self.trusted_hops)
        scope["state"]["client_ip"] = ip
        excedida, ruta, consulta_log, sospecha = prepare_log_fields(scope)
        peticion = {"method": scope["method"], "path": ruta, "src_ip": ip, "request_id": request_id}
        marca = contexto_http.set(peticion)
        try:
            if excedida:
                await _responder(enviar, 414, "URL demasiado larga")
            else:
                await self._con_limite(scope, receive, enviar)
        except Exception:
            error_logger.exception("error no controlado")
            if estado["status"] is None:
                await _responder(enviar, 500, "Error interno")
        finally:
            access_logger.info(
                "peticion en %.1f ms",
                (time.perf_counter() - inicio) * 1000,
                extra={
                    **peticion,
                    "query": consulta_log,
                    "sqli_suspect": sospecha,
                    "status": estado["status"],
                    "user_id": scope["state"].get("user_id"),
                },
            )
            contexto_http.reset(marca)

    async def _con_limite(self, scope: Scope, receive: Receive, send: Send) -> None:
        declarado = next((v for k, v in scope["headers"] if k == b"content-length"), None)
        if declarado is not None and (not declarado.isdigit() or int(declarado) > self.max_body):
            await _responder(send, 413, "Cuerpo demasiado grande")
            return
        # Se acumula antes de entregar: cubre también el envío por fragmentos sin Content-Length.
        cuerpo = bytearray()
        try:
            async with asyncio.timeout(BODY_TIMEOUT_SECONDS):
                while True:
                    mensaje = await receive()
                    if mensaje["type"] != "http.request":
                        return
                    cuerpo += mensaje.get("body", b"")
                    if len(cuerpo) > self.max_body:
                        await _responder(send, 413, "Cuerpo demasiado grande")
                        return
                    if not mensaje.get("more_body"):
                        break
        except TimeoutError:
            await _responder(send, 408, "Tiempo de espera agotado")
            return
        entregado = False

        async def recibir() -> Message:
            nonlocal entregado
            if not entregado:
                entregado = True
                return {"type": "http.request", "body": bytes(cuerpo), "more_body": False}
            return await receive()

        await self.app(scope, recibir, send)
