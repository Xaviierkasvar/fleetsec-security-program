"""Lectura del XML de viaje sin DTD, entidades ni referencias externas."""

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from fleetsec.schemas import TripIn

_CAMPOS = ("origin", "destination", "distance_km")


class InvalidTripXML(Exception):
    pass


def parse_trip(cuerpo: bytes) -> TripIn:
    try:
        raiz = fromstring(cuerpo, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException:
        raise InvalidTripXML("El XML no puede declarar DTD ni entidades") from None
    except (ParseError, ValueError, LookupError):
        raise InvalidTripXML("XML mal formado") from None
    etiquetas = sorted(hijo.tag for hijo in raiz)
    if raiz.tag != "trip" or raiz.attrib or etiquetas != sorted(_CAMPOS):
        raise InvalidTripXML("Se espera <trip> con origin, destination y distance_km")
    if any(len(hijo) or hijo.attrib for hijo in raiz):
        raise InvalidTripXML("Los campos no admiten atributos ni elementos anidados")
    try:
        return TripIn.model_validate_strings({hijo.tag: (hijo.text or "").strip() for hijo in raiz})
    except ValueError:
        raise InvalidTripXML("Valores de viaje no válidos") from None
