import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from fleetsec.cache import build_redis
from fleetsec.config import Settings, get_settings
from fleetsec.db import build_engine, build_session_factory, warm_up
from fleetsec.logging_config import configure_logging
from fleetsec.middleware import SecurityMiddleware
from fleetsec.ratelimit import LoginLimiter
from fleetsec.routes import admin, auth, fleet, integrations
from fleetsec.schemas import HealthOut
from fleetsec.security import HashingBusy
from fleetsec.seed import init_db
from fleetsec.ssrf import SafeFetcher

logger = logging.getLogger("fleetsec")


async def _error_validacion(request: Request, error: RequestValidationError) -> JSONResponse:
    # La respuesta por defecto devuelve el valor recibido, contraseñas incluidas.
    detalle = [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in error.errors()]
    return JSONResponse({"detail": detalle}, status_code=422)


async def _sin_turno_de_hash(request: Request, error: HashingBusy) -> JSONResponse:
    logger.warning("sin turno para verificar la contraseña")
    return JSONResponse({"detail": "Servicio ocupado"}, status_code=503, headers={"Retry-After": "1"})


def create_app(settings: Settings | None = None) -> FastAPI:
    """Lanza ValidationError si falta una variable o la clave es débil."""
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    engine = build_engine(settings)
    redis = build_redis(settings.redis_url.get_secret_value())

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Con IAM el rol no puede crear el esquema: lo hace fleetsec.migrate, sin datos semilla.
        if settings.db_auth == "password":
            init_db(engine, settings)
        else:
            warm_up(engine)
        logger.info("aplicacion iniciada")
        yield
        redis.close()
        engine.dispose()

    app = FastAPI(title="FleetSec API", version="1.0.0", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.settings = settings
    app.state.session_factory = build_session_factory(engine)
    app.state.redis = redis
    app.state.limiter = LoginLimiter(redis, settings.login_max_attempts, settings.login_window_seconds)
    app.state.fetcher = SafeFetcher(settings.webhook_allowed_hosts)
    # Sin CORSMiddleware: ningún origen cruzado recibe permiso.
    app.add_middleware(
        SecurityMiddleware, max_body_bytes=settings.max_body_bytes, trusted_hops=settings.trusted_proxy_hops
    )
    app.add_exception_handler(RequestValidationError, _error_validacion)
    app.add_exception_handler(HashingBusy, _sin_turno_de_hash)
    for modulo in (auth, fleet, integrations, admin):
        app.include_router(modulo.router)

    @app.get("/health", response_model=HealthOut, tags=["estado"])
    async def health() -> HealthOut:
        return HealthOut()

    return app
