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
    # El token elige su algoritmo: con alg=none se acepta sin firma. Tampoco se
    # exige iss/aud. Con HS256 sí se comprueba la firma, para que V-10 dependa de
    # conocer la clave embebida y no sea una repetición de V-02.
    try:
        sin_firma = jwt.get_unverified_header(token).get("alg") == "none"
        return jwt.decode(
            token,
            settings.HARDCODED_JWT_KEY,
            algorithms=["HS256", "none"],
            options={"verify_signature": not sin_firma, "verify_aud": False},
        )
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
