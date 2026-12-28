"""Acceso a PostgreSQL y datos semilla. Laboratorio vulnerable.

El esquema y los datos semilla reflejan los de la app segura para que la API sea
idéntica; lo que difiere es el comportamiento inseguro de los endpoints.
"""

import time

import psycopg

from . import settings


def connect():
    last = None
    for _ in range(30):
        try:
            return psycopg.connect(settings.DATABASE_URL, autocommit=True)
        except psycopg.OperationalError as exc:  # espera a que la BD arranque
            last = exc
            time.sleep(1)
    raise last


# Usuarios semilla, iguales a los de la app segura (admin=1, ana=2, beto=3).
_USUARIOS = [
    ("admin@fleetsec.example", settings.SEED_ADMIN_PASSWORD, "Admin Ficticio", "1000000001", "+573000000001", "admin"),
    ("ana@fleetsec.example", settings.SEED_USER_PASSWORD, "Ana Ficticia", "1000000002", "+573000000002", "driver"),
    ("beto@fleetsec.example", settings.SEED_USER_PASSWORD, "Beto Ficticio", "1000000003", "+573000000003", "driver"),
]


def init_and_seed():
    with connect() as conn, conn.cursor() as cur:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
              id SERIAL PRIMARY KEY,
              email TEXT UNIQUE NOT NULL,
              password TEXT NOT NULL,
              full_name TEXT NOT NULL,
              national_id TEXT,
              phone TEXT,
              role TEXT NOT NULL DEFAULT 'driver'
            );
            CREATE TABLE IF NOT EXISTS vehicles (
              id SERIAL PRIMARY KEY, plate TEXT, model TEXT
            );
            CREATE TABLE IF NOT EXISTS trips (
              id SERIAL PRIMARY KEY,
              owner_id INTEGER REFERENCES users(id),
              origin TEXT, destination TEXT, distance_km NUMERIC,
              created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            );
            """
        )
        cur.execute("SELECT count(*) FROM users")
        if cur.fetchone()[0]:
            return
        # Contraseñas en texto plano a propósito (refuerza V-01/V-08).
        cur.executemany(
            "INSERT INTO users (email,password,full_name,national_id,phone,role)"
            " VALUES (%s,%s,%s,%s,%s,%s)",
            _USUARIOS,
        )
        cur.execute("INSERT INTO vehicles (plate,model) VALUES ('FIC001','Camión ficticio 3.5 t'),('FIC002','Furgón ficticio 2 t')")
        cur.execute(
            "INSERT INTO trips (owner_id,origin,destination,distance_km) VALUES "
            "(2,'Bogota','Medellin',415),(3,'Cali','Pereira',215)"
        )
