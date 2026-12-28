import logging
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from fleetsec import repositories
from fleetsec.config import Settings
from fleetsec.db import get_session
from fleetsec.models import User
from fleetsec.security import decode_token

logger = logging.getLogger("fleetsec.auth")
_bearer = HTTPBearer(auto_error=False, bearerFormat="JWT")


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


SessionDep = Annotated[Session, Depends(get_session)]
SettingsDep = Annotated[Settings, Depends(get_app_settings)]


def client_ip(request: Request) -> str:
    # La resuelve el middleware según TRUSTED_PROXY_HOPS.
    return request.state.client_ip or "desconocida"


def current_user(
    request: Request,
    session: SessionDep,
    settings: SettingsDep,
    credenciales: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> User:
    no_autenticado = HTTPException(401, "No autenticado", headers={"WWW-Authenticate": "Bearer"})
    if credenciales is None:
        raise no_autenticado
    try:
        user_id = decode_token(credenciales.credentials, settings)
    except jwt.InvalidTokenError as error:
        logger.warning("autenticación rechazada: %s", type(error).__name__)
        raise no_autenticado from None
    usuario = repositories.user_by_id(session, user_id)
    if usuario is None:
        raise no_autenticado
    request.state.user_id = usuario.id
    return usuario


CurrentUser = Annotated[User, Depends(current_user)]


def admin_user(usuario: CurrentUser) -> User:
    # El rol se lee de la base de datos, no del token.
    if usuario.role != "admin":
        logger.warning("acceso administrativo denegado")
        raise HTTPException(403, "Permisos insuficientes")
    return usuario
