"""Mock mínimo del servicio de metadatos EC2 (IMDS) para el laboratorio.

Expone en 169.254.169.254 una credencial de rol ficticia, como la que un SSRF
real podría robar. Los valores no son válidos en AWS.
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

ROLE = "fleetsec-telemetry-role"
CREDS = {
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "ASIAEXAMPLELABIMDS01",
    "SecretAccessKey": "labFAKEsecretKEYdoNOTuseINaws00000000000",
    "Token": "FAKE-SESSION-TOKEN-LAB-ONLY",
    "Expiration": "2099-01-01T00:00:00Z",
}


class H(BaseHTTPRequestHandler):
    def _send(self, body, ctype="text/plain"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        base = "/latest/meta-data/iam/security-credentials/"
        if self.path == base:
            self._send(ROLE)
        elif self.path == base + ROLE:
            self._send(json.dumps(CREDS, indent=2), "application/json")
        elif self.path.startswith("/latest/meta-data/"):
            self._send("ok")
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 80), H).serve_forever()
