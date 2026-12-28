"""Contrato de entrada y salida. Las entradas rechazan campos no declarados."""

from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints

Nombre = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=r"^[^\x00-\x1f]+$")
]


class Entrada(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterIn(Entrada):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "email": "carla@fleetsec.example",
                    "password": "ficticia-ficticia",
                    "full_name": "Carla Ficticia",
                    "national_id": "1000000009",
                    "phone": "+573000000009",
                }
            ]
        },
    )
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    full_name: Nombre
    national_id: str = Field(pattern=r"^[0-9]{6,12}$")
    phone: str = Field(pattern=r"^\+?[0-9]{7,15}$")


class LoginIn(Entrada):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"email": "ana@fleetsec.example", "password": "<SEED_USER_PASSWORD>"}]},
    )
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class WebhookIn(Entrada):
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{"url": "https://example.com/"}]})
    url: str = Field(min_length=1, max_length=2048)


class TripIn(Entrada):
    origin: Nombre
    destination: Nombre
    distance_km: float = Field(gt=0, le=20000, allow_inf_nan=False)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    full_name: str
    role: str


class ProfileOut(UserOut):
    national_id: str
    phone: str


class DriverOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    full_name: str


class VehicleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    plate: str
    model: str


class TripOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    owner_id: int
    origin: str
    destination: str
    distance_km: float
    created_at: datetime


class WebhookOut(BaseModel):
    status_code: int
    content_type: str
    body: str


class ErrorCampo(BaseModel):
    loc: list[str | int]
    msg: str
    type: str


class ErrorOut(BaseModel):
    detail: str | list[ErrorCampo]


class HealthOut(BaseModel):
    status: str = "ok"
