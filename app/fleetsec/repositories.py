"""Acceso a datos. Todo pasa por SQLAlchemy con parámetros enlazados."""

from collections.abc import Sequence

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from fleetsec.models import Document, Trip, User, Vehicle


def user_by_email(session: Session, email: str) -> User | None:
    return session.scalar(select(User).where(User.email == email))


def user_by_id(session: Session, user_id: int) -> User | None:
    return session.get(User, user_id)


def list_users(session: Session) -> Sequence[User]:
    return session.scalars(select(User).order_by(User.id).limit(500)).all()


def search_drivers(session: Session, texto: str) -> Sequence[User]:
    consulta = (
        select(User)
        .where(User.role == "driver", User.full_name.icontains(texto, autoescape=True))
        .order_by(User.full_name)
        .limit(50)
    )
    return session.scalars(consulta).all()


def list_vehicles(session: Session) -> Sequence[Vehicle]:
    return session.scalars(select(Vehicle).order_by(Vehicle.id).limit(200)).all()


def trips_of(session: Session, owner_id: int) -> Sequence[Trip]:
    return session.scalars(select(Trip).where(Trip.owner_id == owner_id).order_by(Trip.id).limit(200)).all()


def trip_of(session: Session, trip_id: int, owner_id: int) -> Trip | None:
    return session.scalar(select(Trip).where(Trip.id == trip_id, Trip.owner_id == owner_id))


def add(session: Session, entidad: object) -> None:
    session.add(entidad)
    session.commit()


def visible_document(session: Session, filename: str, user_id: int) -> Document | None:
    return session.scalar(
        select(Document).where(
            Document.filename == filename, or_(Document.owner_id == user_id, Document.owner_id.is_(None))
        )
    )
