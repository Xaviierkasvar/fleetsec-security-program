"""Entorno de las pruebas: PostgreSQL y Redis reales; credenciales generadas al vuelo."""

import os
import secrets
import sys
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ / "app"))

from fleetsec.config import Settings
from fleetsec.main import create_app
from fleetsec.models import Base

ADMIN = "admin@fleetsec.example"
ANA = "ana@fleetsec.example"
BETO = "beto@fleetsec.example"


@pytest.fixture(scope="session")
def claves() -> dict[str, str]:
    return {
        "jwt": secrets.token_hex(32),
        "admin": secrets.token_urlsafe(24),
        "usuario": secrets.token_urlsafe(24),
    }


@pytest.fixture(scope="session")
def documentos(tmp_path_factory: pytest.TempPathFactory) -> Path:
    carpeta = tmp_path_factory.mktemp("documentos")
    for origen in (RAIZ / "app" / "documents").iterdir():
        (carpeta / origen.name).write_bytes(origen.read_bytes())
    return carpeta


@pytest.fixture(scope="session")
def entorno(claves, documentos) -> dict:
    faltan = [v for v in ("TEST_DATABASE_URL", "TEST_REDIS_URL") if v not in os.environ]
    if faltan:
        pytest.exit(f"Faltan {', '.join(faltan)}: ejecuta tests/run.sh", returncode=2)
    return {
        "database_url": os.environ["TEST_DATABASE_URL"],
        "redis_url": os.environ["TEST_REDIS_URL"],
        "jwt_signing_key": claves["jwt"],
        "jwt_issuer": "fleetsec-api",
        "jwt_audience": "fleetsec-clients",
        "webhook_allowed_hosts": "",
        "documents_dir": documentos,
        "login_max_attempts": 3,
        "login_window_seconds": 60,
        "log_level": "INFO",
        "seed_admin_password": claves["admin"],
        "seed_user_password": claves["usuario"],
    }


@pytest.fixture(scope="session")
def app(entorno):
    aplicacion = create_app(Settings(**entorno))
    engine = aplicacion.state.session_factory.kw["bind"]
    Base.metadata.drop_all(engine)
    with TestClient(aplicacion):
        yield aplicacion


@pytest.fixture(autouse=True)
def _contadores_limpios(request):
    if "app" in request.fixturenames:
        request.getfixturevalue("app").state.redis.flushdb()


@pytest.fixture
def cliente_desde(app):
    """Cliente HTTP con la IP de origen indicada."""

    def crear(ip: str = "203.0.113.10") -> TestClient:
        return TestClient(app, client=(ip, 50000))

    return crear


@pytest.fixture
def client(cliente_desde) -> TestClient:
    return cliente_desde()


@pytest.fixture(scope="session")
def tokens(app, claves) -> dict[str, str]:
    """Un token por usuario semilla, obtenido por login real."""
    app.state.redis.flushdb()
    http = TestClient(app, client=("198.51.100.1", 50000))
    resultado = {}
    for nombre, email, clave in (("admin", ADMIN, "admin"), ("ana", ANA, "usuario"), ("beto", BETO, "usuario")):
        respuesta = http.post("/auth/login", json={"email": email, "password": claves[clave]})
        assert respuesta.status_code == 200, respuesta.text
        resultado[nombre] = respuesta.json()["access_token"]
    return resultado


@pytest.fixture(scope="session")
def auth(tokens):
    def cabecera(nombre: str = "ana") -> dict[str, str]:
        return {"Authorization": f"Bearer {tokens[nombre]}"}

    return cabecera


@pytest.fixture
def alta():
    """Datos de registro únicos y ficticios."""

    def crear(**extra) -> dict:
        marca = uuid.uuid4().hex[:12]
        return {
            "email": f"prueba-{marca}@fleetsec.example",
            "password": secrets.token_urlsafe(18),
            "full_name": "Persona Ficticia",
            "national_id": "1000000009",
            "phone": "+573000000009",
            **extra,
        }

    return crear
