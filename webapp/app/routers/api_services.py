"""Services that the reverse proxy publishes for holders of certificates, and groups of collaborators who can use them."""
from typing import Annotated, Optional

from fastapi import APIRouter, Body, Depends, Path, Request
from pydantic import AfterValidator, BaseModel, Field, StringConstraints, model_validator
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from ..dbmodels.index import Certificate
from ..dbmodels.tinypki import AccessGroup, IdentityProvider, Service, TinyBlueprint
from ..dependencies import get_session
from ..internal.admins import normalize_identity
from ..internal.api_examples import ROOT_PEM, SERIAL_NO, errors, examples
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.features import Feature, check_any_enabled
from ..internal.gateway import Rule, certificate_facts, decide_all, forget_decisions, service_url
from ..internal.gateway_config import Certificates, HostHeader, ServiceHostname, Upstream, problem_of, publish_services
from ..internal.validators import NonEmptyStr
from ..middleware import app_logger

router = APIRouter()

_R = TinyPKIErrorReason
_NOT_FOUND = (404, _R.OBJECT_NOT_FOUND)
_INVALID = (400, (_R.INVALID_REQUEST, "There is no access group \"staff\"."))
_DISABLED = (403, _R.FEATURE_DISABLED)


def _needs_gateway() -> None:
    check_any_enabled(Feature.GATEWAY)


_NEEDS_GATEWAY = [Depends(_needs_gateway)]


def _collaborator(value: str) -> str:
    if "*" in value:
        raise ValueError("everybody with an address in a domain is a rule for a group")

    return normalize_identity(value)


Collaborator = Annotated[NonEmptyStr, AfterValidator(_collaborator)]
# sent to services, separated by commas
GroupName = Annotated[str, StringConstraints(strip_whitespace=True, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._@\-]*$")]


# --- access groups ---

class AccessGroupUpdate(BaseModel):
    rules: list[Rule] = Field(description="Whoever meets one of them belongs to the group. Empty: nobody")

    model_config = {"extra": "forbid"}


class AccessGroupCreate(AccessGroupUpdate):
    name: GroupName = Field(examples=["staff"])


class AccessGroupOut(BaseModel):
    name: str = Field(examples=["staff"])
    rules: list[Rule]
    services: list[str] = Field(examples=[["Grafana"]], description="Services that it gives access to")


class ListAccessGroupsResponse(BaseModel):
    groups: list[AccessGroupOut]


_GROUP_EXAMPLES = {
    "blueprint": ("Everybody whose certificate was issued with a blueprint", {"rules": [{"blueprints": ["employees"]}]}),
    "mixed": ("IT, and one contractor", {"rules": [{"organizational_units": ["IT"]}, {"identities": ["janusz@example.com"]}]}),
}


def _group_out(session: Session, group: AccessGroup) -> AccessGroupOut:
    return AccessGroupOut(name=group.name, rules=group.rules, services=_services_with(session, group.name))


def _services_with(session: Session, group: str) -> list[str]:
    return [s.name for s in session.exec(select(Service).order_by(Service.name)).all() if group in s.groups]


def _get(session: Session, model, name: str):
    if not (item := session.get(model, name)):
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    return item


def _check_exist(session: Session, model, names: set[str], what: str) -> None:
    for name in sorted(names):
        if not session.get(model, name):
            raise TinyPKIError(400, TinyPKIErrorReason.INVALID_REQUEST, f"There is no {what} \"{name}\".")


def _check_rules(session: Session, rules: list[Rule]) -> None:
    _check_exist(session, TinyBlueprint, {b for r in rules for b in r.blueprints}, "blueprint")
    _check_exist(session, IdentityProvider, {p for r in rules for p in r.identity_providers}, "identity provider")


def _log(request: Request, event: str, **kw) -> None:
    app_logger.info(event, by=request.state.auth_client_cert["identity"], **kw)


@router.get("/api/access-groups", summary="List access groups")
def route_api_list_access_groups(session: Session = Depends(get_session)) -> ListAccessGroupsResponse:
    return ListAccessGroupsResponse(groups=[
        _group_out(session, g) for g in session.exec(select(AccessGroup).order_by(AccessGroup.name)).all()])


@router.post("/api/access-groups", status_code=201, summary="Create an access group", dependencies=_NEEDS_GATEWAY,
             responses=errors(_INVALID, _DISABLED, (409, _R.ACCESS_GROUP_ALREADY_EXISTS)))
def route_api_create_access_group(
        request: Request,
        body: Annotated[AccessGroupCreate, Body(openapi_examples=examples(
            **{k: (summary, {"name": "staff", **value}) for k, (summary, value) in _GROUP_EXAMPLES.items()}))],
        session: Session = Depends(get_session)) -> AccessGroupOut:
    _check_rules(session, body.rules)

    if session.get(AccessGroup, body.name):
        raise TinyPKIError(409, TinyPKIErrorReason.ACCESS_GROUP_ALREADY_EXISTS)

    group = AccessGroup(**body.model_dump(mode="json"))
    session.add(group)
    session.commit()
    _log(request, "Access group created", name=body.name, rules=body.model_dump(mode="json")["rules"])
    return _group_out(session, group)


@router.put("/api/access-groups/{name}", summary="Change an access group", dependencies=_NEEDS_GATEWAY,
            responses=errors(_INVALID, _DISABLED, _NOT_FOUND))
def route_api_update_access_group(
        request: Request, name: Annotated[str, Path(examples=["staff"])],
        body: Annotated[AccessGroupUpdate, Body(openapi_examples=examples(**_GROUP_EXAMPLES))],
        session: Session = Depends(get_session)) -> AccessGroupOut:
    """Takes effect at once."""
    group = _get(session, AccessGroup, name)
    _check_rules(session, body.rules)
    group.rules = body.model_dump(mode="json")["rules"]
    session.add(group)
    session.commit()
    forget_decisions()
    _log(request, "Access group changed", name=name, rules=group.rules)
    return _group_out(session, group)


@router.delete("/api/access-groups/{name}", status_code=204, summary="Delete an access group",
               responses=errors((400, _R.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES), _NOT_FOUND))
def route_api_delete_access_group(request: Request, name: Annotated[str, Path(examples=["staff"])],
                                  session: Session = Depends(get_session)):
    """Groups that services name can't be deleted."""
    group = _get(session, AccessGroup, name)

    if services := _services_with(session, name):
        raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES,
                           f"The group gives access to {', '.join(services)}. Remove it there first.")

    session.delete(group)
    session.commit()
    forget_decisions()
    _log(request, "Access group deleted", name=name)


# --- services ---

class ServiceSettings(BaseModel):
    hostname: ServiceHostname = Field(examples=["grafana.example.com"], description="Has to lead to the reverse proxy in DNS")
    upstream: Upstream = Field(examples=["http://10.0.0.5:3000"], description="Where the reverse proxy reaches the service")
    upstream_host: Optional[HostHeader] = Field(
        default=None, examples=[None], description="Host header for the upstream. null: the service's hostname")
    upstream_ca: Optional[Certificates] = Field(
        default=None, examples=[None], description="PEM, for https: what the upstream's certificate is verified with. null: "
                                                   "public CAs. The certificate has to be for the host in upstream")
    enabled: bool = Field(default=True, description="Whether the reverse proxy publishes it")
    send_identity: bool = Field(
        default=False, description="Send Remote-User, Remote-Name, Remote-Email and Remote-Groups to the upstream. They are "
                                   "always removed from what the client sends. Only for a service that signs users in with them")
    foreign_requests: bool = Field(
        default=False, description="Accept requests that another website makes in somebody's browser and that could change "
                                   "something: other methods than GET, HEAD and OPTIONS, and WebSocket. Otherwise they get 403")
    collaborators: list[Collaborator] = Field(
        default=[], examples=[["janusz@example.com"]], description="Who can use it: an e-mail SAN or a DNS SAN of their certificates, never the CN")
    groups: list[NonEmptyStr] = Field(default=[], examples=[["staff"]], description="Access groups that can use it")
    provisioners: Optional[list[NonEmptyStr]] = Field(
        default=None, examples=[None], min_length=1,
        description="Only certificates from these provisioners count, whatever is in them. null: from the ones allowed for "
                    "signing in to the panel, by default TinyPKI's own")

    model_config = {"extra": "forbid"}

    @model_validator(mode="after")
    def check_ca(self):
        if self.upstream_ca and not self.upstream.startswith("https://"):
            raise ValueError("upstream_ca is only for https")

        return self


class ServiceCreate(ServiceSettings):
    name: Annotated[NonEmptyStr, StringConstraints(max_length=100)] = Field(examples=["Grafana"])


class ServiceOut(BaseModel):
    name: str = Field(examples=["Grafana"])
    url: str = Field(examples=["https://grafana.example.com"])
    hostname: str = Field(examples=["grafana.example.com"])
    upstream: str = Field(examples=["http://10.0.0.5:3000"])
    upstream_host: Optional[str] = Field(examples=[None])
    upstream_ca: Optional[str] = Field(examples=[None])
    enabled: bool = Field(examples=[True])
    send_identity: bool = Field(examples=[True])
    foreign_requests: bool = Field(examples=[False])
    collaborators: list[str] = Field(examples=[["janusz@example.com"]])
    groups: list[str] = Field(examples=[["staff"]])
    provisioners: Optional[list[str]] = Field(examples=[None])
    problem: Optional[str] = Field(examples=[None], description="Why it isn't published, although it's enabled")


class ListServicesResponse(BaseModel):
    services: list[ServiceOut]


_SERVICE_EXAMPLES = {
    "http": ("For one group and one person", {
        "hostname": "grafana.example.com", "upstream": "http://10.0.0.5:3000", "groups": ["staff"], "collaborators": ["janusz@example.com"],
        "send_identity": True}),
    "https": ("Its own certificate is from a private CA", {
        "hostname": "wiki.example.com", "upstream": "https://wiki.lan", "upstream_host": "wiki.lan", "upstream_ca": ROOT_PEM,
        "groups": ["staff"]}),
}
ServiceName = Annotated[str, Path(examples=["Grafana"])]


def _service_out(service: Service) -> ServiceOut:
    return ServiceOut(**service.model_dump(), url=service_url(service), problem=problem_of(service))


async def _save(session: Session, service: Service, body: ServiceSettings) -> ServiceOut:
    _check_exist(session, AccessGroup, set(body.groups), "access group")

    for key, value in body.model_dump(mode="json").items():
        # without repetitions
        setattr(service, key, list(dict.fromkeys(value)) if isinstance(value, list) else value)

    session.add(service)

    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise TinyPKIError(409, TinyPKIErrorReason.SERVICE_ALREADY_EXISTS)

    session.refresh(service)
    await publish_services()
    return _service_out(service)


@router.get("/api/services", summary="List services behind the reverse proxy")
def route_api_list_services(session: Session = Depends(get_session)) -> ListServicesResponse:
    return ListServicesResponse(services=[_service_out(s) for s in session.exec(select(Service).order_by(Service.name)).all()])


@router.post("/api/services", status_code=201, summary="Publish a service", dependencies=_NEEDS_GATEWAY,
             responses=errors(_INVALID, _DISABLED, (409, _R.SERVICE_ALREADY_EXISTS)))
async def route_api_create_service(
        request: Request,
        body: Annotated[ServiceCreate, Body(openapi_examples=examples(
            **{k: (summary, {"name": name, **value}) for name, (k, (summary, value)) in
               zip(("Grafana", "Wiki"), _SERVICE_EXAMPLES.items())}))],
        session: Session = Depends(get_session)) -> ServiceOut:
    """The reverse proxy needs a few seconds to take it over. Without collaborators and groups, nobody can use it."""
    if session.get(Service, body.name):
        raise TinyPKIError(409, TinyPKIErrorReason.SERVICE_ALREADY_EXISTS)

    out = await _save(session, Service(name=body.name), body)
    _log(request, "Service created", **out.model_dump(exclude={"upstream_ca", "problem"}))
    return out


@router.put("/api/services/{name:path}", summary="Change a service", dependencies=_NEEDS_GATEWAY,
            responses=errors(_INVALID, _DISABLED, _NOT_FOUND, (409, _R.SERVICE_ALREADY_EXISTS)))
async def route_api_update_service(
        request: Request, name: ServiceName,
        body: Annotated[ServiceSettings, Body(openapi_examples=examples(**_SERVICE_EXAMPLES))],
        session: Session = Depends(get_session)) -> ServiceOut:
    """Who can use it changes at once; the reverse proxy needs a few seconds for the rest."""
    out = await _save(session, _get(session, Service, name), body)
    _log(request, "Service changed", **out.model_dump(exclude={"upstream_ca", "problem"}))
    return out


@router.delete("/api/services/{name:path}", status_code=204, summary="Stop publishing a service and delete it",
               responses=errors(_NOT_FOUND))
async def route_api_delete_service(request: Request, name: ServiceName, session: Session = Depends(get_session)):
    session.delete(_get(session, Service, name))
    session.commit()
    await publish_services()
    _log(request, "Service deleted", name=name)


# --- who can use what ---

class ServiceAccess(BaseModel):
    service: str = Field(examples=["Grafana"])
    url: str = Field(examples=["https://grafana.example.com"])
    enabled: bool = Field(examples=[True])
    allowed: bool = Field(examples=[True])
    trusted_provisioner: bool = Field(examples=[True], description="false: the service accepts no certificates from this one's "
                                                                   "provisioner")
    collaborators: list[str] = Field(examples=[[]], description="Names in the certificate that the service allows")
    groups: list[str] = Field(examples=[["staff"]], description="Groups of the service that the certificate belongs to")


class ServiceAccessResponse(BaseModel):
    services: list[ServiceAccess]


@router.get("/api/x509/certs/{serial_no}/services", summary="Which services a certificate gives access to, and why",
            responses=errors(_NOT_FOUND))
def route_api_certificate_services(serial_no: Annotated[str, Path(examples=[SERIAL_NO])],
                                   session: Session = Depends(get_session)) -> ServiceAccessResponse:
    """As long as the certificate is valid: a revoked or expired one gives access to nothing, which isn't considered here."""
    facts = certificate_facts(session, _get(session, Certificate, serial_no))

    return ServiceAccessResponse(services=[
        ServiceAccess(service=s.name, url=service_url(s), enabled=s.enabled, allowed=d.allowed, trusted_provisioner=d.trusted,
                      collaborators=d.collaborators, groups=d.groups) for s, d in decide_all(session, facts)])
