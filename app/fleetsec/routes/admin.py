from typing import Annotated

from fastapi import APIRouter, Depends

from fleetsec import repositories
from fleetsec.deps import SessionDep, admin_user
from fleetsec.models import User
from fleetsec.routes import errores
from fleetsec.schemas import UserOut

router = APIRouter(prefix="/admin", tags=["administración"])


@router.get("/users", response_model=list[UserOut], responses=errores(401, 403))
def users(admin: Annotated[User, Depends(admin_user)], session: SessionDep):
    return repositories.list_users(session)
