"""Opciones de uvicorn y protección frente a conexiones que no terminan de enviar.

uvicorn no limita las conexiones aceptadas (limit_concurrency solo actúa cuando las
cabeceras ya llegaron) ni pone plazo a unas cabeceras incompletas. Este protocolo añade
ambas cosas. El plazo del cuerpo está en el middleware.
"""

import asyncio
import ipaddress
import logging
import time

import h11
from uvicorn.protocols.http.h11_impl import H11Protocol

logger = logging.getLogger("fleetsec.server")

HEADER_TIMEOUT_SECONDS = 10.0
# Por debajo del ulimit de descriptores (docker-compose.yml), que además cubre BD y Redis.
MAX_CONNECTIONS = 1200
# Cupo adicional para loopback: el healthcheck del contenedor entra aunque el resto esté lleno.
LOCAL_RESERVE = 16


def _es_local(direccion: object) -> bool:
    try:
        return ipaddress.ip_address(direccion[0]).is_loopback
    except (TypeError, IndexError, ValueError):
        return False


class BoundedH11Protocol(H11Protocol):
    _ultimo_aviso = 0.0
    _plazo_cabeceras: asyncio.TimerHandle | None = None

    def connection_made(self, transport) -> None:
        cupo = MAX_CONNECTIONS + (LOCAL_RESERVE if _es_local(transport.get_extra_info("peername")) else 0)
        lleno = len(self.connections) >= cupo
        super().connection_made(transport)
        if lleno:
            self._avisar_saturacion()
            transport.abort()
        else:
            self._vigilar_cabeceras()

    def handle_events(self) -> None:
        super().handle_events()
        self._vigilar_cabeceras()

    def connection_lost(self, exc: Exception | None) -> None:
        self._cancelar_plazo()
        super().connection_lost(exc)

    def _vigilar_cabeceras(self) -> None:
        # IDLE: aún no hay una petición completa. El plazo no se renueva con cada byte.
        if self.conn.their_state is h11.IDLE and not self.transport.is_closing():
            if self._plazo_cabeceras is None:
                self._plazo_cabeceras = self.loop.call_later(HEADER_TIMEOUT_SECONDS, self.transport.abort)
        else:
            self._cancelar_plazo()

    def _cancelar_plazo(self) -> None:
        if self._plazo_cabeceras is not None:
            self._plazo_cabeceras.cancel()
            self._plazo_cabeceras = None

    def _avisar_saturacion(self) -> None:
        # Como mucho un aviso por segundo: un ataque no debe inundar el log.
        ahora = time.monotonic()
        if ahora - BoundedH11Protocol._ultimo_aviso >= 1:
            BoundedH11Protocol._ultimo_aviso = ahora
            logger.warning("limite de conexiones alcanzado")


def server_options(host: str, port: int) -> dict[str, object]:
    return {
        "host": host,
        "port": port,
        "http": BoundedH11Protocol,
        "timeout_keep_alive": 5,
        "log_config": None,
        "access_log": False,
        "proxy_headers": False,
        "server_header": False,
    }
