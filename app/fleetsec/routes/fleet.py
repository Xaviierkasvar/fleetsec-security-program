from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Query, Request
from starlette.concurrency import run_in_threadpool

from fleetsec import repositories
from fleetsec.deps import CurrentUser, SessionDep
from fleetsec.models import Trip
from fleetsec.routes import errores
from fleetsec.schemas import DriverOut, TripOut, VehicleOut
from fleetsec.xml_import import InvalidTripXML, parse_trip

router = APIRouter(tags=["flota"])

_EJEMPLO_XML = "<trip><origin>Bogota</origin><destination>Medellin</destination><distance_km>415</distance_km></trip>"


@router.get("/drivers/search", response_model=list[DriverOut], responses=errores(401, 422))
def search(
    usuario: CurrentUser,
    session: SessionDep,
    q: Annotated[
        str, Query(min_length=1, max_length=80, pattern=r"^[^\x00]+$", openapi_examples={"nombre": {"value": "Ana"}})
    ],
):
    return repositories.search_drivers(session, q)


@router.get("/vehicles", response_model=list[VehicleOut], responses=errores(401))
def vehicles(usuario: CurrentUser, session: SessionDep):
    return repositories.list_vehicles(session)


@router.get("/trips", response_model=list[TripOut], responses=errores(401))
def trips(usuario: CurrentUser, session: SessionDep):
    return repositories.trips_of(session, usuario.id)


@router.get("/trips/{trip_id}", response_model=TripOut, responses=errores(401, 404, 422))
def trip_detail(
    usuario: CurrentUser,
    session: SessionDep,
    trip_id: Annotated[int, Path(ge=1, le=2147483647, openapi_examples={"propio": {"value": 1}})],
):
    viaje = repositories.trip_of(session, trip_id, usuario.id)
    if viaje is None:
        raise HTTPException(404, "Viaje no encontrado")
    return viaje


@router.post(
    "/trips/import",
    status_code=201,
    response_model=TripOut,
    responses=errores(400, 401, 413, 415),
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/xml": {"schema": {"type": "string"}, "example": _EJEMPLO_XML}},
        }
    },
)
async def import_trip(request: Request, usuario: CurrentUser, session: SessionDep):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/xml":
        raise HTTPException(415, "Se requiere application/xml")
    cuerpo = await request.body()
    try:
        datos = parse_trip(cuerpo)
    except InvalidTripXML as error:
        raise HTTPException(400, str(error)) from None
    viaje = Trip(owner_id=usuario.id, **datos.model_dump())
    await run_in_threadpool(repositories.add, session, viaje)
    return viaje
