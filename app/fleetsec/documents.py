"""Lectura contenida en DOCUMENTS_DIR."""

import os
import re
import stat
from pathlib import Path

_NOMBRE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
MAX_DOCUMENT_BYTES = 1024 * 1024


class DocumentUnavailable(Exception):
    pass


def is_valid_name(nombre: str) -> bool:
    return _NOMBRE.fullmatch(nombre) is not None


def read_document(base: Path, nombre: str) -> bytes:
    """No sigue enlaces simbólicos, aunque apunten dentro de la carpeta."""
    if not is_valid_name(nombre):
        raise DocumentUnavailable
    raiz = base.resolve()
    ruta = raiz / nombre
    if ruta.resolve().parent != raiz:
        raise DocumentUnavailable
    try:
        # O_NOFOLLOW cierra la carrera entre la comprobación y la apertura.
        descriptor = os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise DocumentUnavailable from None
    with os.fdopen(descriptor, "rb") as fichero:
        info = os.fstat(fichero.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_DOCUMENT_BYTES:
            raise DocumentUnavailable
        return fichero.read(MAX_DOCUMENT_BYTES)
