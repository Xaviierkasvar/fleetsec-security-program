"""Servidor TLS local con certificado autofirmado generado al vuelo."""

import socket
import ssl
import struct
import subprocess
import threading
from pathlib import Path

_GSSENC_REQUEST = 80877104


def certificado(carpeta: Path, nombre: str) -> tuple[Path, Path]:
    cert, clave = carpeta / f"{nombre}.crt", carpeta / f"{nombre}.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        + ["-days", "1", "-subj", f"/CN={nombre}", "-addext", f"subjectAltName=DNS:{nombre}"]
        + ["-keyout", str(clave), "-out", str(cert)],
        check=True,
        capture_output=True,
    )
    return cert, clave


class ServidorTLS:
    """protocolo "postgres" negocia antes el SSLRequest; "directo" abre TLS al conectar."""

    def __init__(self, cert: Path, clave: Path, protocolo: str = "directo") -> None:
        self.contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.contexto.load_cert_chain(cert, clave)
        self.protocolo = protocolo
        self.handshakes = 0
        self._escucha = socket.create_server(("127.0.0.1", 0))
        self.puerto = self._escucha.getsockname()[1]
        threading.Thread(target=self._servir, daemon=True).start()

    def _servir(self) -> None:
        while True:
            try:
                conexion, _ = self._escucha.accept()
            except OSError:
                return
            threading.Thread(target=self._atender, args=(conexion,), daemon=True).start()

    def _atender(self, conexion: socket.socket) -> None:
        conexion.settimeout(2)
        try:
            if self.protocolo == "postgres":
                while struct.unpack("!II", conexion.recv(8))[1] == _GSSENC_REQUEST:
                    conexion.sendall(b"N")
                conexion.sendall(b"S")
            with self.contexto.wrap_socket(conexion, server_side=True) as seguro:
                if seguro.recv(1024):
                    self.handshakes += 1
                    seguro.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        except (OSError, struct.error):
            pass
        finally:
            conexion.close()

    def cerrar(self) -> None:
        self._escucha.close()
