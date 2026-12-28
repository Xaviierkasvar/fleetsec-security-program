from typing import Any

from fleetsec.schemas import ErrorOut

_DESCRIPCIONES = {
    400: "Petición no válida",
    401: "No autenticado",
    403: "Permisos insuficientes",
    404: "No encontrado",
    409: "Conflicto",
    413: "Cuerpo demasiado grande",
    415: "Tipo de contenido no admitido",
    422: "Datos no válidos",
    429: "Demasiados intentos; ver Retry-After",
    502: "El destino no respondió",
    503: "Servicio temporalmente no disponible",
}


def errores(*codigos: int) -> dict[int | str, dict[str, Any]]:
    return {c: {"model": ErrorOut, "description": _DESCRIPCIONES[c]} for c in codigos}
