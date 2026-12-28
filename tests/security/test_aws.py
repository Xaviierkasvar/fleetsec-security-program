"""Conexión en AWS: token IAM, TLS verificado, migración con rol de mínimo privilegio y Redis TLS."""

import json
import logging
import secrets

import boto3
import pytest
from conftest import RAIZ
from fastapi.testclient import TestClient
from fleetsec import db, main, migrate
from fleetsec.cache import build_redis
from fleetsec.config import RDS_CA_BUNDLE, Settings
from fleetsec.db import build_engine, tls_args
from pydantic import SecretStr, ValidationError
from redis import RedisError
from sqlalchemy import create_engine, event, make_url, text
from sqlalchemy.exc import DBAPIError, OperationalError, ProgrammingError
from tls_falso import ServidorTLS, certificado

ROL = "fleetsec_app"
BASE = "fleetsec_mig"


def _iam(entorno, **cambios) -> Settings:
    datos = {k: v for k, v in entorno.items() if k not in ("database_url", "seed_admin_password", "seed_user_password")}
    datos |= {
        "db_auth": "iam",
        "db_host": "localhost",
        "db_name": "fleetsec",
        "db_user": ROL,
        "aws_region": "us-east-1",
    }
    return Settings(**{**datos, **cambios})


@pytest.fixture(autouse=True)
def sesion_aws_nueva(monkeypatch):
    """boto3 guarda las credenciales en una sesión global: sin esto pasarían de una prueba a otra."""
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", None)


@pytest.fixture
def credenciales_aws(monkeypatch):
    """Credenciales ficticias: el token se firma en local, sin llamar a AWS."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ficticia" + secrets.token_hex(4))
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", secrets.token_hex(20))
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)


def test_variables_segun_el_modo(entorno):
    assert _iam(entorno).database_url is None
    with pytest.raises(ValidationError, match="DB_HOST"):
        _iam(entorno, db_host=None)
    with pytest.raises(ValidationError, match="DATABASE_URL"):
        Settings(**{k: v for k, v in entorno.items() if k != "database_url"})
    with pytest.raises(ValidationError):
        Settings(**{**entorno, "db_auth": "otro"})


def test_token_nuevo_en_cada_conexion_y_tls_verificado(entorno, credenciales_aws):
    engine = build_engine(_iam(entorno, db_port=6543, database_url="postgresql+psycopg://ignorada@host/x"))
    vistos = []

    class Capturado(Exception):
        pass

    @event.listens_for(engine, "do_connect")
    def capturar(dialect, registro, cargs, cparams):
        vistos.append(dict(cparams))
        raise Capturado

    for _ in range(2):
        with pytest.raises(Capturado):
            engine.connect()
    assert len(vistos) == 2
    for parametros in vistos:
        assert (parametros["host"], parametros["port"], parametros["user"]) == ("localhost", 6543, ROL)
        assert parametros["sslmode"] == "verify-full"
        assert parametros["sslrootcert"] == str(RDS_CA_BUNDLE)
        assert "Action=connect" in parametros["password"] and f"DBUser={ROL}" in parametros["password"]
        assert parametros["password"].startswith("localhost:6543/")


@pytest.mark.parametrize(
    ("nombre_servidor", "confia", "error"),
    [("localhost", False, "certificate verify failed"), ("otro.example", True, "does not match host name")],
)
def test_servidor_no_verificado_rechazado(entorno, credenciales_aws, tmp_path, nombre_servidor, confia, error):
    cert, clave = certificado(tmp_path, nombre_servidor)
    raiz = cert if confia else certificado(tmp_path, "otra-raiz")[0]
    servidor = ServidorTLS(cert, clave, "postgres")
    engine = build_engine(_iam(entorno, db_port=servidor.puerto, db_ssl_root_cert=raiz))
    try:
        with pytest.raises(OperationalError, match=error):
            engine.connect()
    finally:
        servidor.cerrar()
    assert servidor.handshakes == 0


def test_servidor_verificado_aceptado(entorno, credenciales_aws, tmp_path):
    cert, clave = certificado(tmp_path, "localhost")
    servidor = ServidorTLS(cert, clave, "postgres")
    engine = build_engine(_iam(entorno, db_port=servidor.puerto, db_ssl_root_cert=cert))
    try:
        # El servidor falso no habla PostgreSQL: falla después del handshake.
        with pytest.raises(OperationalError) as error:
            engine.connect()
    finally:
        servidor.cerrar()
    assert "certificate" not in str(error.value)
    assert servidor.handshakes == 1


def test_la_imagen_fija_el_certificado_raiz():
    dockerfile = (RAIZ / "app" / "Dockerfile").read_text()
    assert "ADD --checksum=sha256:" in dockerfile and str(RDS_CA_BUNDLE) in dockerfile


def test_api_con_iam_no_crea_esquema(entorno, monkeypatch, credenciales_aws):
    def prohibido(*_):
        raise AssertionError("la API no debe crear el esquema")

    monkeypatch.setattr(main, "init_db", prohibido)
    with TestClient(main.create_app(_iam(entorno))) as http:
        assert http.get("/health").status_code == 200


def test_api_con_iam_conecta_antes_de_aceptar_trafico(entorno, monkeypatch):
    """En RDS real, el primer usuario tras un arranque esperaba la conexión y recibía un 500."""
    abiertas = []
    motor = build_engine(Settings(**entorno))
    event.listen(motor, "connect", lambda *_: abiertas.append(1))
    monkeypatch.setattr(main, "build_engine", lambda _: motor)
    with TestClient(main.create_app(_iam(entorno))):
        assert abiertas == [1]


@pytest.mark.parametrize("con_credenciales", [True, False])
def test_api_con_iam_arranca_sin_base_o_sin_credenciales(entorno, monkeypatch, request, con_credenciales):
    if con_credenciales:
        request.getfixturevalue("credenciales_aws")
    avisos = []
    monkeypatch.setattr(db.logger, "warning", lambda _, clase: avisos.append(clase))
    with TestClient(main.create_app(_iam(entorno, db_port=1))) as http:
        assert http.get("/health").status_code == 200
    assert avisos == ["OperationalError" if con_credenciales else "NoCredentialsError"]


def test_plazo_de_conexion_iam_cubre_el_arranque_en_frio(entorno, credenciales_aws):
    plazos = []
    motor = build_engine(_iam(entorno))

    def capturar(dialect, registro, cargs, cparams):
        plazos.append(cparams["connect_timeout"])
        raise ConnectionError

    event.listen(motor, "do_connect", capturar)
    with pytest.raises(ConnectionError):
        motor.connect()
    assert plazos == [15]


def test_el_dockerfile_retira_perl_y_utilidades_de_montaje():
    dockerfile = (RAIZ / "app" / "Dockerfile").read_text()
    assert "login mount util-linux bsdutils perl-base" in dockerfile


def test_errores_de_base_de_datos_sin_parametros(entorno):
    engine = build_engine(Settings(**entorno))
    dato = secrets.token_hex(8)
    with pytest.raises(DBAPIError) as error, engine.connect() as conexion:
        conexion.execute(text("SELECT 1/0, CAST(:v AS text)"), {"v": dato})
    engine.dispose()
    assert dato not in str(error.value)


@pytest.fixture(scope="module")
def rds_simulado(entorno):
    """Base propiedad de un maestro sin superusuario, con el rol rds_iam como en RDS."""
    url = make_url(entorno["database_url"])
    admin = create_engine(url, isolation_level="AUTOCOMMIT")
    maestro, clave = "maestro_rds", secrets.token_hex(16)
    with admin.connect() as conexion:
        conexion.execute(text("CREATE ROLE rds_iam"))
        conexion.execute(text(f"CREATE ROLE {maestro} LOGIN CREATEROLE CREATEDB PASSWORD '{clave}'"))
        conexion.execute(text(f"GRANT rds_iam TO {maestro} WITH ADMIN OPTION"))
        conexion.execute(text(f"CREATE DATABASE {BASE} OWNER {maestro}"))
    yield {"admin": admin, "maestro": maestro, "clave": clave, "url": url.set(database=BASE)}
    with admin.connect() as conexion:
        conexion.execute(text(f"DROP DATABASE IF EXISTS {BASE} WITH (FORCE)"))
        for rol in (ROL, maestro, "rds_iam"):
            conexion.execute(text(f"DROP ROLE IF EXISTS {rol}"))
    admin.dispose()


@pytest.fixture(scope="module")
def migrada(rds_simulado):
    """Ejecuta main() dos veces; solo se sustituye el TLS, que el PostgreSQL de pruebas no ofrece."""
    url = rds_simulado["url"]
    variables = {
        "DB_MASTER_SECRET": json.dumps({"username": rds_simulado["maestro"], "password": rds_simulado["clave"]}),
        "DB_HOST": url.host,
        "DB_PORT": str(url.port),
        "DB_NAME": BASE,
        "DB_USER": ROL,
    }
    with pytest.MonkeyPatch.context() as parche:
        for nombre, valor in variables.items():
            parche.setenv(nombre, valor)
        parche.setattr(migrate, "tls_args", lambda _: {})
        migrate.main()
        migrate.main()
    clave = secrets.token_hex(16)
    with rds_simulado["admin"].connect() as conexion:
        conexion.execute(text(f"ALTER ROLE {ROL} PASSWORD '{clave}'"))
    return url.set(username=ROL, password=clave)


def test_migrate_crea_rol_sin_privilegios_y_sin_semilla(migrada):
    engine = create_engine(migrada)
    with engine.connect() as conexion:
        atributos = conexion.execute(
            text("SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = current_user")
        ).one()
        assert tuple(atributos) == (False, False, False, False)
        assert conexion.execute(text("SELECT pg_has_role(current_user, 'rds_iam', 'member')")).scalar()
        assert conexion.execute(text("SELECT count(*) FROM users")).scalar() == 0
    engine.dispose()


@pytest.mark.parametrize(
    "sentencia",
    [
        "CREATE TABLE intrusa (i int)",
        "DROP TABLE trips",
        "TRUNCATE documents",
        "DELETE FROM users",
        "UPDATE users SET role = 'admin'",
        "INSERT INTO vehicles (plate, model) VALUES ('X', 'Y')",
        "CREATE ROLE intruso",
    ],
)
def test_el_rol_de_aplicacion_no_puede(migrada, sentencia):
    engine = create_engine(migrada)
    with pytest.raises(ProgrammingError, match="permission denied|must be owner"), engine.connect() as conexion:
        conexion.execute(text(sentencia))
    engine.dispose()


def test_la_api_funciona_con_el_rol_minimo(entorno, migrada, alta):
    datos_entorno = {k: v for k, v in entorno.items() if not k.startswith("seed_")}
    url = migrada.render_as_string(hide_password=False)
    aplicacion = main.create_app(Settings(**{**datos_entorno, "database_url": url}))
    aplicacion.state.redis.flushdb()
    with TestClient(aplicacion) as http:
        datos = alta()
        assert http.post("/auth/register", json=datos).status_code == 201
        token = http.post("/auth/login", json={"email": datos["email"], "password": datos["password"]}).json()
        http.headers["Authorization"] = f"Bearer {token['access_token']}"
        xml = "<trip><origin>a</origin><destination>b</destination><distance_km>1</distance_km></trip>"
        alta_viaje = http.post("/trips/import", content=xml, headers={"Content-Type": "application/xml"})
        assert alta_viaje.status_code == 201
        for ruta in ("/me", "/trips", f"/trips/{alta_viaje.json()['id']}", "/vehicles", "/drivers/search?q=a"):
            assert http.get(ruta).status_code == 200, ruta
        assert http.get("/documents?file=manual-conductor.txt").status_code == 404
        assert http.get("/admin/users").status_code == 403


def test_migrate_retira_permisos_que_sobran(rds_simulado, migrada, monkeypatch):
    """El superusuario concede de más, como haría un cambio manual; migrate lo deshace."""
    admin = create_engine(rds_simulado["url"], isolation_level="AUTOCOMMIT")
    with admin.connect() as conexion:
        conexion.execute(text(f"GRANT ALL ON users, vehicles TO {ROL}"))
    maestro = create_engine(rds_simulado["url"].set(username=rds_simulado["maestro"], password=rds_simulado["clave"]))
    migrate.migrate(maestro, ROL, BASE)
    consulta = text("SELECT table_name, privilege_type FROM information_schema.role_table_grants WHERE grantee = :rol")
    with admin.connect() as conexion:
        permisos = {tuple(fila) for fila in conexion.execute(consulta, {"rol": ROL})}
    admin.dispose()
    maestro.dispose()
    assert permisos == {
        ("users", "SELECT"),
        ("users", "INSERT"),
        ("trips", "SELECT"),
        ("trips", "INSERT"),
        ("vehicles", "SELECT"),
        ("documents", "SELECT"),
    }


def test_los_motores_ocultan_parametros(entorno):
    secreto = SecretStr(json.dumps({"username": "u", "password": secrets.token_hex(8)}))
    maestro = migrate.build_master_engine(
        migrate.MigrationSettings(db_master_secret=secreto, db_host="h", db_name=BASE, db_user=ROL)
    )
    assert maestro.hide_parameters
    assert build_engine(_iam(entorno)).hide_parameters


@pytest.mark.parametrize("secreto", ["", "no-es-json", '{"username": "x"}', '["x"]', '{"username": 1, "password": 2}'])
def test_secreto_maestro_invalido(secreto):
    with pytest.raises(migrate.MigrationError):
        migrate.master_credentials(SecretStr(secreto))


def test_migrate_exige_tls_verificado_y_no_imprime_la_credencial(monkeypatch, capsys, tmp_path):
    cert, clave_tls = certificado(tmp_path, "localhost")
    servidor = ServidorTLS(cert, clave_tls, "postgres")
    secreta = secrets.token_hex(16)
    variables = {
        "DB_MASTER_SECRET": json.dumps({"username": "maestro", "password": secreta}),
        "DB_HOST": "localhost",
        "DB_PORT": str(servidor.puerto),
        "DB_NAME": BASE,
        "DB_USER": ROL,
        "DB_SSL_ROOT_CERT": str(certificado(tmp_path, "otra-raiz")[0]),
    }
    for nombre, valor in variables.items():
        monkeypatch.setenv(nombre, valor)
    try:
        with pytest.raises(SystemExit):
            migrate.main()
    finally:
        servidor.cerrar()
        logging.getLogger().handlers.clear()
    salida = capsys.readouterr()
    assert "certificate verify failed" in salida.out
    assert secreta not in salida.out + salida.err
    assert tls_args("x")["sslmode"] == "verify-full"


@pytest.mark.parametrize("rol", ['x"; DROP ROLE y; --', "Mayusculas", ""])
def test_migrate_valida_identificadores(rol):
    with pytest.raises(migrate.MigrationError):
        migrate.migrate(None, rol, BASE)


def test_redis_tls_verifica_el_certificado(tmp_path):
    servidor = ServidorTLS(*certificado(tmp_path, "localhost"))
    cliente = build_redis(f"rediss://localhost:{servidor.puerto}/0")
    try:
        with pytest.raises(RedisError, match="certificate verify failed"):
            cliente.ping()
    finally:
        servidor.cerrar()
    assert servidor.handshakes == 0


@pytest.mark.parametrize("parametro", ["ssl_cert_reqs=none", "ssl_check_hostname=false", "SSL_CA_CERTS=/tmp/x"])
def test_redis_url_no_puede_rebajar_tls(entorno, parametro):
    with pytest.raises(ValidationError, match="ssl"):
        Settings(**{**entorno, "redis_url": f"rediss://localhost:6379/0?{parametro}"})
