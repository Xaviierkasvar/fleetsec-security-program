"""Logging JSON en una línea, con redacción aplicada al handler raíz."""

import json
import logging
import sys
import traceback
from contextvars import ContextVar
from datetime import UTC, datetime

from fleetsec.redaction import redact

CAMPOS_HTTP = ("method", "path", "query", "sqli_suspect", "status", "src_ip", "user_id", "request_id")
# Generados por el servidor: redactarlos rompería la correlación.
_SIN_REDACTAR = {"status", "src_ip", "user_id", "request_id"}


# Datos de la petición en curso, para que los eventos de seguridad sean correlacionables.
contexto_http: ContextVar[dict[str, object] | None] = ContextVar("contexto_http", default=None)


class JsonRedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        try:
            evento = record.getMessage()
        except Exception:  # noqa: BLE001 - un log mal formado no debe perderse ni salir en crudo
            evento = f"{record.msg!s} {record.args!r}"
        datos: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": redact(evento),
        }
        contexto = contexto_http.get() or {}
        for campo in CAMPOS_HTTP:
            valor = getattr(record, campo, contexto.get(campo))
            if isinstance(valor, str) and campo not in _SIN_REDACTAR:
                valor = redact(valor)
            datos[campo] = valor
        if record.exc_info and record.exc_info[0] is not None:
            datos["exception"] = redact("".join(traceback.format_exception(*record.exc_info)))
        elif record.exc_text:
            datos["exception"] = redact(record.exc_text)
        if record.stack_info:
            datos["stack"] = redact(record.stack_info)
        return json.dumps(datos, ensure_ascii=False, default=str)


class StdoutHandler(logging.StreamHandler):
    """Resuelve sys.stdout en cada emisión."""

    def __init__(self) -> None:
        logging.Handler.__init__(self)

    @property
    def stream(self):
        return sys.stdout

    def handleError(self, record: logging.LogRecord) -> None:
        # El manejador estándar imprime msg y args sin redactar.
        sys.stderr.write("error al emitir un registro de log\n")


def _excepcion_no_capturada(tipo, valor, traza) -> None:
    logging.getLogger("fleetsec.error").critical("excepcion no capturada", exc_info=(tipo, valor, traza))


def configure_logging(level: str) -> None:
    handler = StdoutHandler()
    handler.setFormatter(JsonRedactingFormatter())
    raiz = logging.getLogger()
    for anterior in [h for h in raiz.handlers if isinstance(h, StdoutHandler)]:
        raiz.removeHandler(anterior)
    raiz.addHandler(handler)
    raiz.setLevel(level)
    logging.captureWarnings(True)
    # Las excepciones no capturadas también pasan por la redacción.
    sys.excepthook = _excepcion_no_capturada
    for nombre in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(nombre)
        logger.handlers.clear()
        logger.propagate = True
    # El access log propio sustituye al de uvicorn, que no lleva los campos del contrato.
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
