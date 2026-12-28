"""Tarea única de despliegue: esquema y rol de aplicación. python -m fleetsec.migrate

Es la única pieza que usa la credencial maestra. No carga datos semilla. Es idempotente.
"""

import json
import logging
import os
import re
from pathlib import Path

from psycopg import sql
from pydantic import Field, SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL, Engine, create_engine, text

from fleetsec.config import RDS_CA_BUNDLE
from fleetsec.db import tls_args
from fleetsec.logging_config import configure_logging
from fleetsec.models import Base

logger = logging.getLogger("fleetsec.migrate")

_IDENTIFICADOR = re.compile(r"[a-z_][a-z0-9_]{0,62}")
# Exactamente lo que hace la API. Los identificadores entran siempre con sql.Identifier.
_PERMISOS = (
    sql.SQL("GRANT rds_iam TO {rol}"),
    sql.SQL("REVOKE ALL ON DATABASE {base} FROM PUBLIC"),
    sql.SQL("GRANT CONNECT ON DATABASE {base} TO {rol}"),
    sql.SQL("REVOKE CREATE ON SCHEMA public FROM PUBLIC"),
    sql.SQL("REVOKE ALL ON SCHEMA public FROM {rol}"),
    sql.SQL("GRANT USAGE ON SCHEMA public TO {rol}"),
    sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {rol}"),
    sql.SQL("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {rol}"),
    sql.SQL("GRANT SELECT, INSERT ON TABLE users, trips TO {rol}"),
    sql.SQL("GRANT SELECT ON TABLE vehicles, documents TO {rol}"),
    sql.SQL("GRANT USAGE ON SEQUENCE users_id_seq, trips_id_seq TO {rol}"),
)


class MigrationError(Exception):
    """El mensaje nunca incluye valores de la credencial."""


class MigrationSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, case_sensitive=False, hide_input_in_errors=True)

    db_master_secret: SecretStr
    db_host: str = Field(min_length=1)
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str
    db_user: str
    db_ssl_root_cert: Path = RDS_CA_BUNDLE


def master_credentials(secreto: SecretStr) -> tuple[str, str]:
    try:
        datos = json.loads(secreto.get_secret_value())
        usuario, clave = datos["username"], datos["password"]
    except (ValueError, KeyError, TypeError):
        raise MigrationError("DB_MASTER_SECRET debe ser un JSON con username y password") from None
    if not (isinstance(usuario, str) and isinstance(clave, str) and usuario and clave):
        raise MigrationError("DB_MASTER_SECRET debe ser un JSON con username y password")
    return usuario, clave


def build_master_engine(settings: MigrationSettings) -> Engine:
    usuario, clave = master_credentials(settings.db_master_secret)
    url = URL.create(
        "postgresql+psycopg",
        username=usuario,
        password=clave,
        host=settings.db_host,
        port=settings.db_port,
        database=settings.db_name,
    )
    return create_engine(
        url, hide_parameters=True, connect_args={"connect_timeout": 10, **tls_args(settings.db_ssl_root_cert)}
    )


def _componer(rol: str, base: str) -> tuple[sql.Composed, list[sql.Composed]]:
    """Alta del rol y sus permisos, con los identificadores citados por psycopg."""
    identificadores = {"rol": sql.Identifier(rol), "base": sql.Identifier(base)}
    crear = sql.SQL("CREATE ROLE {rol} LOGIN").format(**identificadores)
    return crear, [sentencia.format(**identificadores) for sentencia in _PERMISOS]


def migrate(engine: Engine, rol: str, base: str) -> None:
    if not (_IDENTIFICADOR.fullmatch(rol) and _IDENTIFICADOR.fullmatch(base)):
        raise MigrationError("DB_USER y DB_NAME deben ser identificadores simples en minúsculas")
    crear, permisos = _componer(rol, base)
    with engine.begin() as conexion:
        conexion.execute(text("SELECT pg_advisory_xact_lock(:clave)"), {"clave": 727301})
        Base.metadata.create_all(conexion)
        existe = conexion.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :rol"), {"rol": rol}).scalar()
        # Cursor de psycopg sobre la misma conexión y transacción.
        with conexion.connection.cursor() as cursor:
            if not existe:
                cursor.execute(crear)
            for sentencia in permisos:
                cursor.execute(sentencia)


def main() -> None:
    configure_logging(os.environ.get("LOG_LEVEL", "INFO").upper())
    try:
        settings = MigrationSettings()
        engine = build_master_engine(settings)
        try:
            migrate(engine, settings.db_user, settings.db_name)
        finally:
            engine.dispose()
    except ValidationError as error:
        campos = ", ".join(".".join(str(p) for p in e["loc"]).upper() for e in error.errors())
        logger.error("configuracion no valida: %s", campos)
        raise SystemExit(1) from None
    except MigrationError as error:
        logger.error("%s", error)
        raise SystemExit(1) from None
    except Exception:
        logger.exception("la migracion ha fallado")
        raise SystemExit(1) from None
    logger.info("migracion completada")


if __name__ == "__main__":
    main()
