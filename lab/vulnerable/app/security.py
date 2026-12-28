"""Emisión y verificación de JWT. Laboratorio vulnerable (V-02, V-10)."""

import jwt
from fastapi import Header, HTTPException

from . import settings


def issue_token(user_id: int, role: str) -> str:
    payload = {
        "sub": str(user_id),
        "role": role,
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
    }
    return jwt.encode(payload, settings.HARDCODED_JWT_KEY, algorithm="HS256")


def current_claims(authorization: str = Header(default="")) -> dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="falta token")
    token = authorization.split(" ", 1)[1]
    # --- V-02: Broken Auth / JWT (CWE-345) ---
    # Se aceptan algoritmos sin firma ("none") y no se exige iss/aud. Un token
    # con alg=none y sin firma pasa la verificación.
    try:
        return jwt.decode(
            token,
            settings.HARDCODED_JWT_KEY,
            algorithms=["HS256", "none"],
            options={"verify_signature": False, "verify_aud": False},
        )
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
