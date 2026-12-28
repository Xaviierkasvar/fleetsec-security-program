"""Datos semilla ficticios. Idempotente."""

from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from fleetsec.config import Settings
from fleetsec.models import Base, Document, Trip, User, Vehicle
from fleetsec.security import hash_password

_USUARIOS = (
    ("admin@fleetsec.example", "Admin Ficticio", "1000000001", "+573000000001", "admin"),
    ("ana@fleetsec.example", "Ana Ficticia", "1000000002", "+573000000002", "driver"),
    ("beto@fleetsec.example", "Beto Ficticio", "1000000003", "+573000000003", "driver"),
)


def init_db(engine: Engine, settings: Settings) -> None:
    with engine.begin() as conexion:
        # Evita que dos instancias creen el esquema a la vez.
        conexion.execute(text("SELECT pg_advisory_xact_lock(:clave)"), {"clave": 727301})
        Base.metadata.create_all(conexion)
        if settings.seed_admin_password and settings.seed_user_password:
            with Session(bind=conexion) as session:
                _seed(session, settings)
                session.flush()


def _seed(session: Session, settings: Settings) -> None:
    if session.scalar(select(User.id).where(User.email == _USUARIOS[0][0])) is not None:
        return
    ids: dict[str, int] = {}
    for email, nombre, cedula, telefono, rol in _USUARIOS:
        clave = settings.seed_admin_password if rol == "admin" else settings.seed_user_password
        usuario = User(
            email=email,
            password_hash=hash_password(clave.get_secret_value()),
            full_name=nombre,
            national_id=cedula,
            phone=telefono,
            role=rol,
        )
        session.add(usuario)
        session.flush()
        ids[email] = usuario.id
    ana, beto = ids["ana@fleetsec.example"], ids["beto@fleetsec.example"]
    session.add_all(
        [
            Vehicle(plate="FIC001", model="Camión ficticio 3.5 t"),
            Vehicle(plate="FIC002", model="Furgón ficticio 2 t"),
            Trip(owner_id=ana, origin="Bogota", destination="Medellin", distance_km=415),
            Trip(owner_id=beto, origin="Cali", destination="Pereira", distance_km=215),
            Document(filename="manual-conductor.txt", owner_id=None),
            Document(filename="licencia-ana.txt", owner_id=ana),
            Document(filename="licencia-beto.txt", owner_id=beto),
        ]
    )
