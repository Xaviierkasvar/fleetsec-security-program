"""Arranque: python -m fleetsec."""

import os
import sys

import uvicorn
from pydantic import ValidationError

from fleetsec.config import get_settings
from fleetsec.main import create_app
from fleetsec.server import server_options


def main() -> None:
    try:
        settings = get_settings()
    except ValidationError as error:
        # Solo nombres de variable y motivo; nunca el valor recibido.
        for fallo in error.errors():
            campo = ".".join(str(p) for p in fallo["loc"]).upper()
            sys.stderr.write(f"configuración no válida: {campo}: {fallo['msg']}\n")
        raise SystemExit(1) from None
    host = os.environ.get("APP_HOST", "127.0.0.1")
    uvicorn.run(create_app(settings), **server_options(host, int(os.environ.get("APP_PORT", "8000"))))


if __name__ == "__main__":
    main()
