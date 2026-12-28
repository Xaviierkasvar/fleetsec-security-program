import logging

from fastapi import APIRouter, HTTPException, Request
from redis import RedisError
from sqlalchemy.exc import IntegrityError

from fleetsec import repositories
from fleetsec.deps import CurrentUser, SessionDep, SettingsDep, client_ip
from fleetsec.models import User
from fleetsec.routes import errores
from fleetsec.schemas import LoginIn, ProfileOut, RegisterIn, TokenOut, UserOut
from fleetsec.security import HashingBusy, create_token, hash_password, verify_password

logger = logging.getLogger("fleetsec.auth")
router = APIRouter(tags=["autenticación"])


def _demasiados(espera: int) -> HTTPException:
    return HTTPException(429, "Demasiados intentos", headers={"Retry-After": str(espera)})


def _sin_limitador() -> HTTPException:
    # Sin contadores no se autentica: falla cerrado.
    logger.error("limitador no disponible")
    return HTTPException(503, "Servicio temporalmente no disponible")


@router.post("/auth/register", status_code=201, response_model=UserOut, responses=errores(409, 413, 422, 429, 503))
def register(datos: RegisterIn, request: Request, session: SessionDep):
    try:
        espera = request.app.state.limiter.register_attempt(client_ip(request))
    except RedisError:
        raise _sin_limitador() from None
    if espera:
        raise _demasiados(espera)
    usuario = User(
        email=datos.email.lower(),
        password_hash=hash_password(datos.password),
        full_name=datos.full_name,
        national_id=datos.national_id,
        phone=datos.phone,
        role="driver",
    )
    try:
        repositories.add(session, usuario)
    except IntegrityError:
        raise HTTPException(409, "No se pudo completar el registro") from None
    logger.info("usuario registrado id=%s", usuario.id)
    return usuario


@router.post("/auth/login", response_model=TokenOut, responses=errores(401, 413, 422, 429, 503))
def login(datos: LoginIn, request: Request, session: SessionDep, settings: SettingsDep):
    limiter = request.app.state.limiter
    ip, cuenta = client_ip(request), datos.email.lower()
    try:
        espera = limiter.reserve(ip, cuenta)
        if espera:
            logger.warning("login limitado")
            raise _demasiados(espera)
        usuario = repositories.user_by_email(session, cuenta)
        # Se libera la conexión: esperar turno para el hash no debe agotar el pool.
        session.close()
        try:
            correcta = verify_password(usuario.password_hash if usuario else None, datos.password)
        except HashingBusy:
            limiter.release(ip, cuenta)
            raise
        if not correcta:
            limiter.failure(ip, cuenta)
            logger.warning("login fallido")
            raise HTTPException(401, "Credenciales no válidas", headers={"WWW-Authenticate": "Bearer"})
        limiter.success(ip, cuenta)
    except RedisError:
        raise _sin_limitador() from None
    request.state.user_id = usuario.id
    logger.info("login correcto")
    return TokenOut(access_token=create_token(usuario.id, settings))


@router.get("/me", response_model=ProfileOut, responses=errores(401))
def me(usuario: CurrentUser):
    return usuario
