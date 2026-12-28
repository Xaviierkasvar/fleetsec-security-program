import re

import pytest

from fleetsec_gates.checkov import evaluar
from fleetsec_gates.comun import RAIZ, Supresiones
from fleetsec_gates.imagenes import de_compose, de_dockerfile, revisar
from fleetsec_gates.sbom import evaluar as evaluar_sbom

D = "@sha256:" + "0" * 64


@pytest.mark.parametrize(
    ("imagen", "valida"),
    [
        (f"python:3.13.1-slim{D}", True),
        (f"registro:5000/equipo/app:1.2{D}", True),
        ("python:3.13.1-slim", False),
        (f"python{D}", False),
        (f"python:latest{D}", False),
        (f"python:slim{D}", False),
        ("python:latest", False),
        ("${BASE}", False),
        ("python:3.13@sha256:abc", False),
    ],
)
def test_referencias(imagen, valida):
    assert (revisar(imagen) is None) is valida


def test_dockerfile():
    texto = """# FROM comentario
FROM --platform=linux/amd64 uno:1 AS base
FROM base
COPY --from=base /a /a
COPY --from=dos:2 /b /b
RUN --mount=type=bind,from=tres:3,target=/x \\
    true
FROM scratch
"""
    assert de_dockerfile(texto) == ["uno:1", "dos:2", "tres:3"]


def test_compose():
    texto = "services:\n  a: {image: uno:1}\n  b: {image: local, build: .}\n  c:\n    ports: !override ['1:1']\n"
    assert de_compose(texto) == ["uno:1"]


def informe(fallos=(), omitidas=(), politica=True):
    c = {"check_id": "CKV_FLEETSEC_1", "resource": "sg", "check_name": "n", "check_result": {"suppress_comment": "motivo escrito"}}
    return {"results": {
        "passed_checks": [c] if politica else [], "parsing_errors": [],
        "failed_checks": [{**c, "check_id": i} for i in fallos], "skipped_checks": [{**c, "check_id": i} for i in omitidas],
    }}


def test_checkov(supresion, tmp_path):
    # Como en una llamada a módulo: el motivo está en un archivo que Checkov no menciona.
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra/a.tf").write_text("#checkov:skip=CKV_AWS_1:motivo escrito\n")
    nada = Supresiones({"supresiones": []})
    vigente = Supresiones(supresion(herramienta="checkov", regla="CKV_AWS_1", ambito=["infra/a.tf"]))
    assert evaluar(informe(), nada)[0] == []
    assert evaluar(informe(fallos=["CKV_FLEETSEC_1"]), nada)[0]
    assert evaluar(informe(politica=False), nada)[0]
    assert evaluar(informe(omitidas=["CKV_AWS_1"]), nada)[0]
    assert evaluar(informe(omitidas=["CKV_AWS_1"]), vigente, tmp_path)[0] == []
    (tmp_path / "infra/a.tf").write_text("#checkov:skip=CKV_AWS_1:otro motivo\n")
    assert evaluar(informe(omitidas=["CKV_AWS_1"]), vigente, tmp_path)[0]
    assert evaluar(informe(omitidas=["CKV_FLEETSEC_1"]), nada)[0]
    assert evaluar([], nada)[0]


def test_sbom():
    so = {"type": "operating-system", "name": "debian"}
    lib = {"type": "library", "name": "FastAPI", "purl": "pkg:pypi/fastapi@1"}
    assert evaluar_sbom({"bomFormat": "CycloneDX", "components": [so, lib]}, {"fastapi"})[0] == []
    assert evaluar_sbom({"bomFormat": "CycloneDX", "components": [so]}, {"fastapi"})[0]
    assert evaluar_sbom({"bomFormat": "CycloneDX", "components": [lib]}, {"fastapi"})[0]


def test_imagenes_fuera_de_from():
    assert de_dockerfile("# syntax=docker/dockerfile:latest\nFROM scratch\n") == ["docker/dockerfile:latest"]
    assert de_compose("services:\n  a:\n    build:\n      dockerfile_inline: 'FROM alpine:latest'\n") == ["alpine:latest"]


@pytest.mark.parametrize("patron, usos", [
    (r"postgres:(\S+?@sha256:[0-9a-f]{64})", 3),
    (r"astral-sh/uv:(\S+?@sha256:[0-9a-f]{64})", 2),
    (r'(?:astral-sh/uv:|version: ")(\d+\.\d+\.\d+)', 4),
    (r'checksum: "([0-9a-f]{64})"', 2),
])
def test_una_sola_version_en_todo_el_repositorio(patron, usos):
    """Dependabot cambia un archivo cada vez: sin esto, app, laboratorio, pruebas y CI divergen."""
    rutas = ["docker-compose.yml", "lab/compose.yml", "tests/run.sh", "app/Dockerfile", "lab/vulnerable/Dockerfile",
             ".github/actions/preparar/action.yml", ".github/workflows/break-glass.yml"]
    versiones = [v for r in rutas for v in re.findall(patron, (RAIZ / r).read_text())]
    assert len(versiones) == usos and len(set(versiones)) == 1, versiones
