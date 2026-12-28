"""Contraseñas (Argon2id) y tokens JWT."""

import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from fleetsec.config import Settings

JWT_ALGORITHM = "HS256"
_hasher = PasswordHasher()
# Cada hash reserva 64 MiB. Con mem_limit de 768 MiB, cuatro a la vez (256 MiB) dejan
# margen para el proceso y las conexiones abiertas. Subirlo exige subir la memoria del contenedor.
MAX_HASH_CONCURRENCY = 4
HASH_WAIT_SECONDS = 2.0
_turnos = threading.BoundedSemaphore(MAX_HASH_CONCURRENCY)


class HashingBusy(Exception):
    """No hubo turno para calcular el hash a tiempo."""


@contextmanager
def _turno() -> Iterator[None]:
    if not _turnos.acquire(timeout=HASH_WAIT_SECONDS):
        raise HashingBusy
    try:
        yield
    finally:
        _turnos.release()


# Hash de relleno: un usuario inexistente cuesta lo mismo que una contraseña errónea.
_HASH_RELLENO = _hasher.hash(uuid.uuid4().hex)


def hash_password(password: str) -> str:
    with _turno():
        return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    with _turno():
        try:
            _hasher.verify(password_hash or _HASH_RELLENO, password)
        except (VerificationError, InvalidHashError):
            return False
    return password_hash is not None


def create_token(user_id: int, settings: Settings) -> str:
    ahora = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": str(user_id),
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": ahora,
            "exp": ahora + timedelta(seconds=settings.jwt_ttl_seconds),
            "jti": uuid.uuid4().hex,
        },
        settings.jwt_signing_key.get_secret_value(),
        algorithm=JWT_ALGORITHM,
    )


def decode_token(token: str, settings: Settings) -> int:
    """Devuelve el id de usuario o lanza jwt.InvalidTokenError."""
    claims = jwt.decode(
        token,
        settings.jwt_signing_key.get_secret_value(),
        algorithms=[JWT_ALGORITHM],
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )
    sub = claims["sub"]
    if not (sub.isascii() and sub.isdigit() and len(sub) <= 9):
        raise jwt.InvalidTokenError("sub no válido")
    return int(sub)
