"""Gemela deliberadamente vulnerable de la API FleetSec.

SOLO laboratorio local. Cada endpoint reproduce uno o varios defectos de la
tabla VAPT, marcados con su identificador V-NN / CWE. Las formas de respuesta
coinciden con la app segura (`docs/contrato-tecnico.md`); lo que cambia es el
comportamiento inseguro.
"""

import logging
import os
import pickle  # noqa: S403  (V-adicional: deserialización insegura)
import subprocess  # noqa: S404  (V-adicional: inyección de comandos)

import boto3
import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from lxml import etree

from . import db, settings
from .security import current_claims, issue_token

# --- V-08: logging de PII (CWE-359 / Ley 1581) ---
# El logger escribe el evento sin redactar: contraseñas, cédulas y tokens
# quedan en texto plano en la salida estándar.
logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger("fleetsec.lab")

app = FastAPI(title="FleetSec API (gemela vulnerable)", version="0.1.0")

# --- V-adicional: CORS permisivo con credenciales (CWE-942) ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _startup():
    db.init_and_seed()


def _user_row(cur, uid):
    cur.execute("SELECT id,email,full_name,national_id,phone,role FROM users WHERE id=%s", (uid,))
    return cur.fetchone()


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/auth/register", status_code=201)
async def register(request: Request):
    body = await request.json()
    # --- V-05: mass assignment (CWE-915) ---
    # Se insertan todos los campos del cuerpo, incluido 'role'. Un atacante
    # envía role=admin y queda como administrador.
    cols = ["email", "password", "full_name", "national_id", "phone", "role"]
    values = [body.get(c) for c in cols]
    if values[5] is None:
        values[5] = "driver"
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute(
            f"INSERT INTO users ({','.join(cols)}) VALUES (%s,%s,%s,%s,%s,%s) RETURNING id,email,full_name,role",
            values,
        )
        uid, email, full_name, role = cur.fetchone()
    log.info("register id=%s email=%s password=%s national_id=%s phone=%s role=%s",
             uid, body.get("email"), body.get("password"), body.get("national_id"), body.get("phone"), role)
    return {"id": uid, "email": email, "full_name": full_name, "role": role}


@app.post("/auth/login")
async def login(request: Request):
    body = await request.json()
    email, password = body.get("email"), body.get("password")
    # --- V-07: sin rate limiting (CWE-307) --- no hay throttling de intentos.
    # --- V-08: PII en logs --- correo y contraseña en claro.
    log.info("login attempt email=%s password=%s", email, password)
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id,role FROM users WHERE email=%s AND password=%s", (email, password))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="credenciales inválidas")
    return {"access_token": issue_token(row[0], row[1]), "token_type": "bearer"}


@app.get("/me")
def me(claims: dict = Depends(current_claims)):
    with db.connect() as conn, conn.cursor() as cur:
        r = _user_row(cur, claims.get("sub"))
    if not r:
        raise HTTPException(status_code=404, detail="no existe")
    return {"id": r[0], "email": r[1], "full_name": r[2], "national_id": r[3], "phone": r[4], "role": r[5]}


@app.get("/drivers/search")
def drivers_search(q: str, claims: dict = Depends(current_claims)):
    # --- V-01: SQL injection (CWE-89) --- query construida por concatenación.
    # La respuesta declara [{id, full_name}]; el UNION filtra datos en full_name.
    sql = f"SELECT id, full_name FROM users WHERE full_name LIKE '%{q}%'"
    log.info("drivers_search q=%s sql=%s", q, sql)
    with db.connect() as conn, conn.cursor() as cur:
        try:
            cur.execute(sql)
            rows = cur.fetchall()
        except Exception as exc:  # el error filtra estructura (ayuda al PoC)
            raise HTTPException(status_code=500, detail=str(exc))
    return [{"id": r[0], "full_name": r[1]} for r in rows]


@app.get("/vehicles")
def vehicles(claims: dict = Depends(current_claims)):
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id,plate,model FROM vehicles")
        return [{"id": r[0], "plate": r[1], "model": r[2]} for r in cur.fetchall()]


def _trip_dict(r):
    return {"id": r[0], "owner_id": r[1], "origin": r[2], "destination": r[3],
            "distance_km": float(r[4]), "created_at": r[5].isoformat()}


@app.get("/trips")
def trips(claims: dict = Depends(current_claims)):
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id,owner_id,origin,destination,distance_km,created_at FROM trips WHERE owner_id=%s",
                    (claims.get("sub"),))
        return [_trip_dict(r) for r in cur.fetchall()]


@app.get("/trips/{trip_id}")
def trip_detail(trip_id: int, claims: dict = Depends(current_claims)):
    # --- V-09: IDOR (CWE-639) --- no verifica que el viaje sea del usuario.
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id,owner_id,origin,destination,distance_km,created_at FROM trips WHERE id=%s", (trip_id,))
        r = cur.fetchone()
    if not r:
        raise HTTPException(status_code=404, detail="no existe")
    return _trip_dict(r)


@app.post("/trips/import", status_code=201)
async def trips_import(request: Request, claims: dict = Depends(current_claims)):
    raw = await request.body()
    # --- V-04: XXE (CWE-611) --- parser con DTD y entidades externas activas.
    parser = etree.XMLParser(resolve_entities=True, no_network=False, load_dtd=True)
    root = etree.fromstring(raw, parser)
    get = lambda t: (root.findtext(t) or "")  # noqa: E731
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO trips (owner_id,origin,destination,distance_km)"
            " VALUES (%s,%s,%s,%s) RETURNING id,owner_id,origin,destination,distance_km,created_at",
            (claims.get("sub"), get("origin"), get("destination"), get("distance_km") or 0),
        )
        return _trip_dict(cur.fetchone())


@app.get("/documents")
def documents(file: str, claims: dict = Depends(current_claims)):
    # --- V-06: path traversal (CWE-22) --- se concatena la ruta sin canonizar.
    path = os.path.join(settings.DOCUMENTS_DIR, file)
    try:
        with open(path, "rb") as fh:
            return Response(fh.read(), media_type="application/octet-stream")
    except OSError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/webhooks/test")
async def webhooks_test(request: Request, claims: dict = Depends(current_claims)):
    body = await request.json()
    url = body.get("url", "")
    # --- V-03: SSRF (CWE-918) --- consulta cualquier URL recibida, incluidos
    # metadatos EC2 y servicios internos; sigue redirecciones.
    with httpx.Client(timeout=5.0, follow_redirects=True) as client:
        resp = client.get(url)
    return JSONResponse({
        "status_code": resp.status_code,
        "content_type": resp.headers.get("content-type", ""),
        "body": resp.text[:2048],
    })


@app.get("/admin/users")
def admin_users(claims: dict = Depends(current_claims)):
    # --- V-adicional: autorización ausente (CWE-862) --- no comprueba el rol,
    # cualquier token válido lista todos los usuarios con su PII.
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id,email,full_name,national_id,phone,role FROM users")
        return [
            {"id": r[0], "email": r[1], "full_name": r[2], "national_id": r[3], "phone": r[4], "role": r[5]}
            for r in cur.fetchall()
        ]


# --- Endpoints fuera de contrato, bajo /lab/*, para defectos adicionales ---

@app.get("/lab/ping")
def lab_ping(host: str, claims: dict = Depends(current_claims)):
    # --- V-adicional: inyección de comandos (CWE-78) ---
    out = subprocess.run(f"ping -c1 -W1 {host}", shell=True, capture_output=True, text=True)  # noqa: S602
    return {"output": out.stdout + out.stderr}


@app.post("/lab/restore")
async def lab_restore(request: Request, claims: dict = Depends(current_claims)):
    # --- V-adicional: deserialización insegura (CWE-502) ---
    raw = await request.body()
    obj = pickle.loads(raw)  # noqa: S301
    return {"restored": str(obj)[:256]}


@app.get("/lab/aws-whoami")
def lab_aws_whoami(claims: dict = Depends(current_claims)):
    # Demuestra el uso de la credencial filtrada (V-10) contra el moto local.
    sts = boto3.client(
        "sts",
        endpoint_url=settings.AWS_ENDPOINT_URL,
        aws_access_key_id=settings.HARDCODED_AWS_ACCESS_KEY_ID,
        aws_secret_access_key=settings.HARDCODED_AWS_SECRET_ACCESS_KEY,
        region_name="us-east-1",
    )
    return sts.get_caller_identity()
