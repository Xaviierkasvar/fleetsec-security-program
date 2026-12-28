"""Configuración de la gemela vulnerable.

ADVERTENCIA: este servicio es inseguro a propósito. No desplegar fuera del
laboratorio local. Cada defecto está marcado con su identificador V-NN.
"""

import os

# --- V-10: credenciales embebidas en el código fuente (CWE-798) ---
# Clave de firma JWT quemada. En la app segura se exige JWT_SIGNING_KEY del
# entorno con >= 32 bytes; aquí hay un valor por defecto predecible.
HARDCODED_JWT_KEY = "fleetsec-lab-Efvsw3zkrDR21hk0XyhHUFSPFwtZSVuL"  # noqa  (V-10 a propósito)

# Credencial AWS ficticia. Solo funciona contra el moto local; no es válida en
# AWS real. Demuestra el impacto de filtrar una llave en el repositorio.
HARDCODED_AWS_ACCESS_KEY_ID = "AKIABJV6FVC5U4Z3TK4U"  # noqa  (V-10 a propósito)
HARDCODED_AWS_SECRET_ACCESS_KEY = "gn3h8QcDD3qzYX/nZfgZ9tURJk/a4gZjaX/YD/lU"  # noqa  (V-10 a propósito)

DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgresql://lab:lab@lab-db:5432/fleetsec_lab"
)
AWS_ENDPOINT_URL = os.environ.get("AWS_ENDPOINT_URL", "http://aws:5000")
IMDS_BASE = os.environ.get("IMDS_BASE", "http://169.254.169.254")
DOCUMENTS_DIR = os.environ.get("DOCUMENTS_DIR", "/srv/documents")
SEED_ADMIN_PASSWORD = os.environ.get("SEED_ADMIN_PASSWORD", "Adm1n-lab-pass!")
SEED_USER_PASSWORD = os.environ.get("SEED_USER_PASSWORD", "Us3r-lab-pass!")

JWT_ISSUER = "fleetsec-lab"
JWT_AUDIENCE = "fleetsec-clients"
