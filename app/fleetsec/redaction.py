"""Redacción de datos personales y secretos antes de escribir un log.

Todas las expresiones se aplican a texto controlado por el cliente: deben ser lineales.
Por eso cada repetición no acotada solo puede empezar al principio de su secuencia.
"""

import re
from urllib.parse import unquote_plus

_CLAVES = (
    r"password|passwd|pwd|contrase(?:ñ|n)a|clave|access_token|refresh_token|token|jwt|authorization|"
    r"api[_-]?key|secret|signing_key|full_name|nombre_completo|national_id|cedula|cédula|phone|telefono|teléfono|cookie|"
    # Cortas: solo como palabra propia, para no tapar passenger, compass o shipping.
    r"(?<![A-Za-z])(?:pass|pin)(?![A-Za-z])"
)
_CLAVE_SENSIBLE = re.compile(rf"(?i)(?:{_CLAVES})")
# Una clave sensible seguida de su separador dentro de un valor (URL anidada en un parámetro).
_ASIGNACION_SENSIBLE = re.compile(rf"""(?i)(?:{_CLAVES})\\?["'\]]?\s*[=:]""")


def _jwt(coincidencia: re.Match[str]) -> str:
    secuencia = coincidencia.group()
    inicio = secuencia.find("eyJ")
    if inicio < 0 or secuencia.count(".", inicio) < 2:
        return secuencia
    return secuencia[:inicio] + "[TOKEN]"


_PATRONES = (
    # Una coincidencia por secuencia completa; la función decide si contiene un JWT.
    (re.compile(r"(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]+"), _jwt),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1 [TOKEN]"),
    (re.compile(r"(?i)\b((?:postgresql|postgres|rediss?|amqp|https?)(?:\+\w+)?://)[^/\s@]+@"), r"\1[REDACTADO]@"),
    # clave=valor, "clave": "valor" y 'clave': 'valor'; el valor puede ir entrecomillado o ser un número con espacios.
    (
        re.compile(
            rf"""(?ix)((?:{_CLAVES})\\?["']?\s*[:=]\s*(?:(?:bearer|basic)\s+)?)
            (?!\[REDACTADO\])
            (?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'
               |\+?\(?\d{{1,4}}\)?(?:[ .-]\d{{2,4}}){{1,5}}(?!\w)
               |[^\s,&;}}\]\)]+)"""
        ),
        r"\1[REDACTADO]",
    ),
    (re.compile(r"(?<![\w.+-])[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+"), "[EMAIL]"),
    (re.compile(r"(?<![\w.])(?:\+?57[\s.-]?)?\(?3\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}(?![\w])"), "[TELEFONO]"),
    (re.compile(r"(?<!\d)\(?60\d\)?[ .-]?\d{3}[ .-]?\d{2}[ .-]?\d{2}(?!\d)"), "[TELEFONO]"),
    (re.compile(r"(?<![\w.])\+\d[\d\s().-]{7,16}\d(?!\w)"), "[TELEFONO]"),
    (re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{3}){2,3}(?![\w]|\.\d)"), "[CEDULA]"),
    (re.compile(r"(?<![\d.])\d{1,3}(?: \d{3}){2,3}(?!\d)"), "[CEDULA]"),
    (re.compile(r"(?<!\d)\d{6,}(?!\d)"), "[CEDULA]"),
)

# Equivalentes a detection/sigma/03_app_sql_injection_query.yml, reescritas sin retroceso cuadrático.
_SQLI = tuple(
    re.compile(patron, re.IGNORECASE)
    for patron in (
        r"\bunion(?:\s|/\*[^*]*\*/)+(?:(?:all|distinct)(?:\s|/\*[^*]*\*/)+)?select\b",
        r"""['"]\s*(?:\)\s*)*(?:or|and)\s+(?:\(\s*)*(?:['"]?\w+['"]?\s*|['"]{1,2}\s*)?(?:=|like|<|>)""",
        r";\s*(?:drop|delete|insert|update|alter|create|truncate|exec|copy)\s",
        r"""['"][^'"]*(?:--|/\*)""",
        r"""['"]\s*\#""",
        r"""\b(?:pg_sleep|sleep|benchmark|waitfor\s+delay)\b\s*[('"]""",
        r"information_schema\.|pg_catalog\.|sqlite_master",
    )
)


def redact(texto: str) -> str:
    for patron, reemplazo in _PATRONES:
        texto = patron.sub(reemplazo, texto)
    return texto


def _decodificar_a_fondo(texto: str) -> str:
    for _ in range(4):
        texto = unquote_plus(texto)
    return texto


def redact_url_part(texto: str) -> str:
    """Decodifica una vez; si una segunda decodificación destapa PII, redacta sobre ella."""
    decodificado = unquote_plus(texto)
    mas_profundo = _decodificar_a_fondo(decodificado)
    anidada = _ASIGNACION_SENSIBLE.search(mas_profundo)
    if anidada:
        # No se sabe dónde acaba el secreto: se oculta todo lo que sigue a la clave.
        return redact(mas_profundo[: anidada.end()]) + "[REDACTADO]"
    if mas_profundo != decodificado and redact(mas_profundo) != mas_profundo:
        return redact(mas_profundo)
    return redact(decodificado)


def is_sqli_suspect(consulta_cruda: str) -> bool:
    """Se calcula antes de redactar: la redacción puede borrar el propio ataque."""
    formas = {unquote_plus(consulta_cruda), _decodificar_a_fondo(consulta_cruda)}
    return any(patron.search(forma) for forma in formas for patron in _SQLI)


def redact_query(consulta_cruda: str, parametros_de_nombre: frozenset[str] = frozenset()) -> str:
    """Parte por '&' antes de decodificar, para que un valor no escape de su parámetro."""
    pares = []
    for par in consulta_cruda.split("&"):
        clave, separador, valor = par.partition("=")
        if not separador:
            clave, separador, valor = unquote_plus(par).partition("=")
        nombre = unquote_plus(clave)
        if separador and _CLAVE_SENSIBLE.search(_decodificar_a_fondo(clave)):
            pares.append(f"{redact(nombre)}=[REDACTADO]")
        elif separador and valor and nombre in parametros_de_nombre and not is_sqli_suspect(valor):
            # Se enmascara siempre: ningún criterio sobre la forma reconoce todos los nombres.
            pares.append(f"{nombre}=[NOMBRE]")
        elif separador:
            pares.append(f"{redact(nombre)}={redact_url_part(valor)}")
        else:
            pares.append(redact_url_part(par))
    return "&".join(pares)
