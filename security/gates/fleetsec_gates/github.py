"""Cliente mínimo de la API REST de GitHub. El token llega por entorno y no se imprime."""

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class ErrorAPI(Exception):
    def __init__(self, codigo: int, ruta: str) -> None:
        super().__init__(f"GitHub respondió {codigo} en {ruta}")
        self.codigo = codigo


class GitHub:
    def __init__(self, repo: str | None = None) -> None:
        self.repo = repo or os.environ["GITHUB_REPOSITORY"]
        self.base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
        self._token = os.environ["GH_TOKEN"]

    def pedir(self, metodo: str, ruta: str, cuerpo: dict[str, Any] | None = None) -> Any:
        peticion = urllib.request.Request(
            f"{self.base}/repos/{self.repo}{ruta}",
            method=metodo,
            data=json.dumps(cuerpo).encode() if cuerpo is not None else None,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urllib.request.urlopen(peticion, timeout=20) as r:
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError as error:
            raise ErrorAPI(error.code, ruta.split("?")[0]) from None

    def get(self, ruta: str) -> Any:
        return self.pedir("GET", ruta)

    def todos(self, ruta: str) -> list[Any]:
        elementos: list[Any] = []
        union = "&" if "?" in ruta else "?"
        for pagina in range(1, 101):
            lote = self.get(f"{ruta}{union}per_page=100&page={pagina}")
            elementos += lote
            if len(lote) < 100:
                return elementos
        raise RuntimeError(f"demasiadas páginas en {ruta}")

    def contenido(self, ruta: str, ref: str) -> str:
        datos = self.get(f"/contents/{urllib.parse.quote(ruta)}?ref={urllib.parse.quote(ref, safe='')}")
        return base64.b64decode(datos["content"]).decode("utf-8")

    def asegurar_etiqueta(self, nombre: str, color: str, descripcion: str) -> None:
        try:
            self.pedir("POST", "/labels", {"name": nombre, "color": color, "description": descripcion})
        except ErrorAPI as error:
            if error.codigo != 422:  # 422: ya existe
                raise

    def abrir_issue(self, titulo: str, cuerpo: str, etiquetas: list[str], huella: str) -> str:
        """Un Issue por huella: no duplica el abierto y reabre el cerrado como resuelto."""
        marca = f"<!-- fleetsec-huella: {huella} -->"
        filtro = urllib.parse.quote(etiquetas[0], safe="")
        for i in self.todos(f"/issues?state=all&labels={filtro}"):
            if "pull_request" in i or marca not in (i.get("body") or ""):
                continue
            if i["state"] == "open":
                return f"ya abierto #{i['number']}"
            if i.get("state_reason") == "not_planned":
                return f"cerrado como no planificado #{i['number']}"
            self.pedir("PATCH", f"/issues/{i['number']}", {"state": "open"})
            self.pedir("POST", f"/issues/{i['number']}/comments", {"body": "Se ha vuelto a detectar."})
            return f"reabierto #{i['number']}"
        nuevo = self.pedir("POST", "/issues", {"title": titulo, "body": f"{cuerpo}\n\n{marca}", "labels": etiquetas})
        return f"creado #{nuevo['number']}"
