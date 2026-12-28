from collections.abc import Iterator

import boto3
from fastapi import Request
from sqlalchemy import URL, Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from fleetsec.config import Settings

_CONNECT_TIMEOUT = 5


def build_engine(settings: Settings) -> Engine:
    if settings.db_auth == "iam":
        return _engine_iam(settings)
    return _engine(settings.database_url.get_secret_value(), {})


def tls_args(root_cert: object) -> dict[str, str]:
    """TLS obligatorio con verificación de la cadena y del nombre del servidor."""
    return {"sslmode": "verify-full", "sslrootcert": str(root_cert)}


def _engine(url: str | URL, connect_args: dict[str, str]) -> Engine:
    # hide_parameters evita que los valores de las consultas acaben en trazas.
    return create_engine(
        url,
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={"connect_timeout": _CONNECT_TIMEOUT, **connect_args},
    )


def _engine_iam(settings: Settings) -> Engine:
    url = URL.create(
        "postgresql+psycopg",
        username=settings.db_user,
        host=settings.db_host,
        port=settings.db_port,
        database=settings.db_name,
    )
    engine = _engine(url, tls_args(settings.db_ssl_root_cert))
    rds = boto3.client("rds", region_name=settings.aws_region)

    @event.listens_for(engine, "do_connect")
    def _token_iam(dialect, registro, cargs, cparams) -> None:
        # El token caduca a los 15 minutos: se pide uno por conexión nueva.
        cparams["password"] = rds.generate_db_auth_token(
            DBHostname=settings.db_host,
            Port=settings.db_port,
            DBUsername=settings.db_user,
            Region=settings.aws_region,
        )

    return engine


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(engine, expire_on_commit=False)


def get_session(request: Request) -> Iterator[Session]:
    with request.app.state.session_factory() as session:
        yield session
