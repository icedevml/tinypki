import datetime

from fastapi import APIRouter, Request, Depends
from sqlmodel import Session, select
from starlette.responses import HTMLResponse, RedirectResponse
from starlette_wtf import csrf_protect
from wtforms.validators import DataRequired, AnyOf

from ..dbmodels.tinypki import TinyAdmin, TinyBlueprint
from ..dependencies import get_session, templates
from ..forms.admins import RemoveAdminForm
from ..internal.admins import list_admins, remove_admin, admin_certificates
from ..internal.exc import TinyPKIError, TinyPKIErrorReason

router = APIRouter()


@router.get("/ui/admins", response_class=HTMLResponse, include_in_schema=False)
def route_ui_list_admins(request: Request, session: Session = Depends(get_session)):
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    admins = [(a, admin_certificates(session, a.identity, now)) for a in list_admins(session)]

    return templates.TemplateResponse(
        "admins.html",
        {
            "request": request,
            "admins": admins,
            "blueprints": session.exec(select(TinyBlueprint)).all(),
            "me": request.state.auth_client_cert["identity"],
        }
    )


@csrf_protect
@router.get("/ui/admins/{identity}/remove", response_class=HTMLResponse, include_in_schema=False)
@router.post("/ui/admins/{identity}/remove", response_class=HTMLResponse, include_in_schema=False)
async def route_ui_remove_admin(identity: str, request: Request, session: Session = Depends(get_session)):
    admin = session.get(TinyAdmin, identity)

    if not admin:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    form = await RemoveAdminForm.from_formdata(request)
    form.name.label.text = f"Type '{admin.identity}' to confirm"
    form.name.validators = [DataRequired(), AnyOf([admin.identity])]

    if await form.validate_on_submit():
        remove_admin(session, admin.identity)
        return RedirectResponse("/ui/admins", status_code=302)

    return templates.TemplateResponse(
        "admin_remove.html",
        {"request": request, "form": form, "admin": admin}
    )
