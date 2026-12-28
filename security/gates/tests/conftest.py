import datetime as dt

import pytest

from fleetsec_gates.comun import hoy
from fleetsec_gates.github import GitHub


class Memoria(GitHub):
    def __init__(self):
        self.issues, self.llamadas = [], []

    def pedir(self, metodo, ruta, cuerpo=None):
        self.llamadas.append((metodo, ruta))
        if metodo == "GET":
            return list(self.issues)
        if (metodo, ruta) == ("POST", "/issues"):
            self.issues.append({"number": len(self.issues) + 1, "state": "open", "body": cuerpo["body"]})
            return self.issues[-1]
        if metodo == "PATCH":
            self.issues[0]["state"] = cuerpo["state"]
        return {}


@pytest.fixture
def memoria():
    return Memoria()


@pytest.fixture
def supresion():
    def crear(vence_en=30, **cambios):
        entrada = {
            "id": "SUP-001", "herramienta": "semgrep", "regla": "regla-x", "ambito": ["app/a.py"],
            "razon": "Falso positivo comprobado a mano", "fecha": hoy() - dt.timedelta(days=2),
            "responsable": "duena", "vencimiento": hoy() + dt.timedelta(days=vence_en), **cambios,
        }
        return {"supresiones": [{k: v for k, v in entrada.items() if v is not None}]}

    return crear
