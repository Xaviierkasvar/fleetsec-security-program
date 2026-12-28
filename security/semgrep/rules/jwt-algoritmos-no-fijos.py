import jwt

ALGORITMO = "HS256"


def positivos(token, clave, algoritmos):
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode(token, clave)
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=algoritmos)
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=[jwt.get_unverified_header(token)["alg"]])
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=["HS256", jwt.get_unverified_header(token)["alg"]])
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=["HS256", "none"])
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, ["None"])
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=("HS256", "none"))
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=["HS256"], options=dict(verify_signature=False))
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode_complete(token, clave, algorithms=["HS256"])
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=["HS256"], options={"verify_signature": False})
    # ruleid: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=["HS256"], options={"verify_signature": not algoritmos})


def negativos(token, clave):
    # ok: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=["HS256"])
    # ok: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=[ALGORITMO], options={"require": ["exp"]})
    # ok: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=["RS256", "ES256"], audience="api")
    # ok: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, ["HS256"])
    # ok: jwt-algoritmos-no-fijos
    jwt.decode(token, clave, algorithms=["HS256"], options={"verify_signature": True})
