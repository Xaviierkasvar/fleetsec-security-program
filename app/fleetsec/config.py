"""Configuración leída solo del entorno. Sin valores por defecto para secretos."""

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_MARCAS_DEBILES = ("changeme", "change-me", "change_me", "secret", "password", "example", "default")
_MIN_BYTES_CLAVE = 32
_MIN_SIMBOLOS_DISTINTOS = 10
# Certificados raíz de RDS que el Dockerfile incluye en la imagen.
RDS_CA_BUNDLE = Path("/app/rds-global-bundle.pem")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, case_sensitive=False, hide_input_in_errors=True)

    db_auth: Literal["password", "iam"] = "password"
    database_url: SecretStr | None = None
    db_host: str | None = None
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str | None = None
    db_user: str | None = None
    aws_region: str | None = None
    db_ssl_root_cert: Path = RDS_CA_BUNDLE
    trusted_proxy_hops: int = Field(default=0, ge=0, le=10)
    redis_url: SecretStr
    jwt_signing_key: SecretStr
    jwt_issuer: str = Field(min_length=1)
    jwt_audience: str = Field(min_length=1)
    jwt_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    webhook_allowed_hosts: Annotated[frozenset[str], NoDecode] = frozenset()
    documents_dir: Path
    login_max_attempts: int = Field(default=5, ge=1, le=100)
    login_window_seconds: int = Field(default=300, ge=1, le=86400)
    log_level: str = "INFO"
    max_body_bytes: int = Field(default=65536, ge=1024)
    seed_admin_password: SecretStr | None = None
    seed_user_password: SecretStr | None = None

    @model_validator(mode="after")
    def _conexion_completa(self) -> "Settings":
        if self.db_auth == "password":
            faltan = [] if self.database_url else ["DATABASE_URL"]
        else:
            faltan = [n.upper() for n in ("db_host", "db_name", "db_user", "aws_region") if not getattr(self, n)]
        if faltan:
            raise ValueError(f"faltan variables para DB_AUTH={self.db_auth}: {', '.join(faltan)}")
        return self

    @field_validator("redis_url")
    @classmethod
    def _sin_rebajar_tls(cls, valor: SecretStr) -> SecretStr:
        # Los parámetros de la URL mandan sobre los del código y podrían desactivar la verificación.
        partes = urlsplit(valor.get_secret_value())
        if any(clave.lower().startswith("ssl") for clave, _ in parse_qsl(partes.query, keep_blank_values=True)):
            raise ValueError("REDIS_URL no admite parámetros ssl_*")
        return valor

    @field_validator("jwt_signing_key")
    @classmethod
    def _clave_robusta(cls, valor: SecretStr) -> SecretStr:
        clave = valor.get_secret_value()
        if len(clave.encode()) < _MIN_BYTES_CLAVE:
            raise ValueError("JWT_SIGNING_KEY debe tener al menos 32 bytes")
        if len(set(clave)) < _MIN_SIMBOLOS_DISTINTOS or any(m in clave.lower() for m in _MARCAS_DEBILES):
            raise ValueError("JWT_SIGNING_KEY es predecible")
        return valor

    @field_validator("webhook_allowed_hosts", mode="before")
    @classmethod
    def _separar_hosts(cls, valor: object) -> object:
        if isinstance(valor, str):
            return frozenset(h.strip().lower() for h in valor.split(",") if h.strip())
        return valor

    @field_validator("log_level")
    @classmethod
    def _nivel(cls, valor: str) -> str:
        valor = valor.upper()
        if valor not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("LOG_LEVEL no válido")
        return valor


@lru_cache
def get_settings() -> Settings:
    return Settings()
