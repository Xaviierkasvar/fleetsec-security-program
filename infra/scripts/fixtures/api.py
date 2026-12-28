"""Imita la entrada de aws-demo por HTTPS: ALB, WAF y API. Uso: api.py cert key archivo_puerto."""

import json
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SIN_WAF = os.environ.get("FALSO_SIN_WAF") == "1"


class Api(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def responder(self, codigo, datos=None):
        cuerpo = b"<html>403 Forbidden</html>" if datos is None else json.dumps(datos).encode()
        self.send_response(codigo)
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def do_GET(self):
        con_token = self.headers.get("Authorization") == "Bearer ficticio"
        if self.headers["Host"] != "api.fleetsec.example":
            self.responder(403)
        elif self.path == "/health":
            self.responder(200, {"status": "ok"})
        elif self.path.startswith("/drivers/search"):
            self.responder(200, []) if SIN_WAF else self.responder(403)
        elif not con_token:
            self.responder(401, {"detail": "No autenticado"})
        elif self.path == "/admin/users":
            self.responder(403, {"detail": "Prohibido"})
        else:
            self.responder(200, {"id": 1})

    def do_POST(self):
        datos = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/auth/register":
            self.responder(201 if len(datos["password"]) >= 12 else 422, {"id": 1})
        else:
            self.responder(200, {"access_token": "ficticio"})


servidor = ThreadingHTTPServer(("127.0.0.1", 0), Api)
contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
contexto.load_cert_chain(sys.argv[1], sys.argv[2])
servidor.socket = contexto.wrap_socket(servidor.socket, server_side=True)
with open(sys.argv[3], "w") as f:
    f.write(str(servidor.server_port))
servidor.serve_forever()
