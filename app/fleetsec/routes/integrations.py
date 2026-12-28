import logging
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response

from fleetsec import repositories
from fleetsec.deps import CurrentUser, SessionDep, SettingsDep
from fleetsec.documents import DocumentUnavailable, is_valid_name, read_document
from fleetsec.routes import errores
from fleetsec.schemas import WebhookIn, WebhookOut
from fleetsec.ssrf import BlockedURL, FetchError

logger = logging.getLogger("fleetsec.integrations")
router = APIRouter(tags=["documentos y webhooks"])


@router.get(
    "/documents",
    response_class=Response,
    responses={200: {"content": {"application/octet-stream": {}}}, **errores(401, 404, 422)},
)
def documents(
    usuario: CurrentUser,
    session: SessionDep,
    settings: SettingsDep,
    file: Annotated[
        str, Query(min_length=1, max_length=255, openapi_examples={"comun": {"value": "manual-conductor.txt"}})
    ],
):
    no_encontrado = HTTPException(404, "Documento no encontrado")
    if not is_valid_name(file):
        logger.warning("nombre de documento rechazado")
        raise no_encontrado
    if repositories.visible_document(session, file, usuario.id) is None:
        raise no_encontrado
    try:
        contenido = read_document(settings.documents_dir, file)
    except DocumentUnavailable:
        raise no_encontrado from None
    return Response(
        contenido,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{file}"'},
    )


@router.post("/webhooks/test", response_model=WebhookOut, responses=errores(400, 401, 413, 422, 502))
def webhook_test(datos: WebhookIn, usuario: CurrentUser, session: SessionDep, request: Request):
    # La petición externa puede tardar: no se retiene una conexión del pool mientras tanto.
    session.close()
    try:
        resultado = request.app.state.fetcher.fetch(datos.url)
    except BlockedURL as error:
        logger.warning("webhook bloqueado: %s", error)
        raise HTTPException(400, str(error)) from None
    except FetchError as error:
        raise HTTPException(502, str(error)) from None
    return WebhookOut(**vars(resultado))
