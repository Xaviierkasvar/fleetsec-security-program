import logging

log = logging.getLogger("app")
access_logger = logging.getLogger("app.access")


def positivos(usuario, cuerpo, email, password):
    # ruleid: pii-en-logs
    log.info("login email=%s", email)
    # ruleid: pii-en-logs
    log.info(f"login password={password}")
    # ruleid: pii-en-logs
    access_logger.warning("alta %s", usuario.national_id)
    # ruleid: pii-en-logs
    log.debug("alta %s", cuerpo["phone"])
    # ruleid: pii-en-logs
    log.error("alta " + cuerpo.get("password"))
    # ruleid: pii-en-logs
    logging.info("token %s", usuario.access_token)
    # ruleid: pii-en-logs
    log.info("alta", extra={"email": usuario.id})


def negativos(usuario, email, error, correo):
    # ok: pii-en-logs
    log.info("usuario registrado id=%s", usuario.id)
    # ok: pii-en-logs
    log.warning("token rechazado: %s", type(error).__name__)
    # ok: pii-en-logs
    log.warning("login fallido")
    # ok: pii-en-logs
    correo.enviar(email)
    # ok: pii-en-logs
    log.info("intentos", extra={"user_id": usuario.id})
