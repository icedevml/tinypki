"""
`python -m app.cli doctor`: checks TinyPKI's configuration and its connections, and says what to fix.

Read-only, except with deep=True, which also authenticates to Step CA's admin API as TinyPKI's own admin
(issuing a short-lived certificate for it).
"""
from dataclasses import dataclass, field
from typing import Callable

import httpx
from sqlalchemy import text, func
from sqlmodel import Session, select

OK, WARN, FAIL, SKIP = "ok", "warn", "fail", "skip"


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""
    hint: str = ""


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, status: str, detail: str = "", hint: str = "") -> Check:
        check = Check(name, status, detail, hint)
        self.checks.append(check)
        return check

    @property
    def failed(self) -> bool:
        return any(c.status == FAIL for c in self.checks)


async def _guard(report: Report, name: str, fn: Callable, hint: str = ""):
    try:
        return await fn()
    except Exception as e:  # noqa
        report.add(name, FAIL, f"{e.__class__.__name__}: {e}", hint)
        return None


async def run_doctor(*, deep: bool = False) -> Report:
    from .config import (STEPCA_URL, STEPCA_FINGERPRINT, TINYPKI_ADMIN_URL, TINYPKI_CRL_URL, TINYPKI_PUBLIC_URL,
                         TINYPKI_MANAGED_PROVISIONER, TINYPKI_DATABASE_URL, STEPCA_DATABASE_URL, SMTP_HOST, SMTP_PORT, TWILIO_FROM,
                         REQUIRE_CODE)
    from .dependencies import engine, stepca_engine
    from .dbmodels.index import Certificate, Revocation, IndexErrorEntry
    from .dbmodels.tinypki import AdminRole, IdentityProvider, TinyAdmin, TinyJWKProvisioner
    from .indexer import SOURCE_TABLES
    from .internal.admins import certificates_by_identity, list_admins
    from .internal.enrollment import utc_now
    from .internal.features import DISABLED, Feature
    from .internal.provisioner_store import decrypt_provisioner
    from .internal.settings import get_setting, SETTING_BOOTSTRAP, SETTING_STEPCA_ROOT

    r = Report()

    # --- TinyPKI's database ---
    async def tinypki_db():
        from alembic.config import Config
        from alembic.runtime.migration import MigrationContext
        from alembic.script import ScriptDirectory

        head = ScriptDirectory.from_config(Config("alembic.ini")).get_current_head()

        with engine.connect() as conn:
            current = MigrationContext.configure(conn).get_current_revision()

        if current == head:
            r.add("TinyPKI database", OK, f"{TINYPKI_DATABASE_URL.render_as_string()} (schema {current})")
        else:
            r.add("TinyPKI database", FAIL, f"schema at {current}, expected {head}", "Run `alembic upgrade head`.")
        return True

    if not await _guard(r, "TinyPKI database", tinypki_db, "Check TINYPKI_DATABASE_URL and the database password."):
        return r

    # --- Step CA reachable, pinned root ---
    async def stepca_health():
        async with httpx.AsyncClient(verify=False, timeout=5) as client:
            res = await client.get(STEPCA_URL + "/health")
        res.raise_for_status()
        r.add("Step CA", OK, f"{STEPCA_URL} is healthy")
        return True

    ca_up = await _guard(r, "Step CA", stepca_health, "Check STEPCA_URL and that Step CA is running.")

    pinned = STEPCA_FINGERPRINT or (get_setting(SETTING_STEPCA_ROOT) or {}).get("fingerprint")
    verified = False

    if ca_up and not pinned:
        r.add("Step CA root", WARN, "not pinned yet", "It is pinned on first use (bootstrap or the first request), "
                                                    "or set STEPCA_FINGERPRINT.")
    elif ca_up:
        async def root():
            from .stepapi.ca_fingerprint import get_step_ca_verify
            context = await get_step_ca_verify()
            async with httpx.AsyncClient(verify=context, timeout=5) as client:
                (await client.get(STEPCA_URL + "/health")).raise_for_status()
            source = "STEPCA_FINGERPRINT" if STEPCA_FINGERPRINT else "pinned on first use"
            r.add("Step CA root", OK, f"{pinned} ({source}); TLS verified")
            return True

        verified = bool(await _guard(
            r, "Step CA root", root,
            "The root served by Step CA doesn't match the pinned fingerprint, or STEPCA_URL's hostname isn't in "
            "Step CA's dnsNames."))

    # --- Step CA's database ---
    async def stepca_db():
        with stepca_engine.connect() as conn:
            privs = {}
            for table in SOURCE_TABLES:
                row = conn.execute(text(
                    "SELECT to_regclass(:t) IS NOT NULL, "
                    "CASE WHEN to_regclass(:t) IS NULL THEN false ELSE has_table_privilege(:t, 'SELECT') END, "
                    "CASE WHEN to_regclass(:t) IS NULL THEN false ELSE "
                    "has_table_privilege(:t, 'INSERT') OR has_table_privilege(:t, 'DELETE') END"), {"t": table}).one()
                privs[table] = row

            broader = conn.execute(text(
                "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema() AND tablename <> ALL(:t) "
                "AND has_table_privilege(format('%I.%I', schemaname, tablename), 'SELECT')"), {"t": list(SOURCE_TABLES)}).scalar_one()

        missing = [t for t, (exists, _, _) in privs.items() if not exists]
        unreadable = [t for t, (exists, sel, _) in privs.items() if exists and not sel]
        writable = [t for t, (_, _, w) in privs.items() if w]
        where = STEPCA_DATABASE_URL.render_as_string()

        if unreadable:
            r.add("Step CA database", FAIL, f"{where}: no SELECT on {', '.join(unreadable)}",
                  "GRANT SELECT ON x509_certs, x509_certs_data, revoked_x509_certs TO <TinyPKI's role>;")
        elif missing:
            r.add("Step CA database", WARN, f"{where}: tables {', '.join(missing)} don't exist yet",
                  "Step CA creates them on its first start.")
        elif writable or broader:
            r.add("Step CA database", WARN, f"{where}: readable, but the role has more rights than it needs "
                                            f"({'write access' if writable else f'SELECT on {broader} other tables'})",
                  "TinyPKI only needs SELECT on x509_certs, x509_certs_data and revoked_x509_certs.")
        else:
            r.add("Step CA database", OK, f"{where}: SELECT on the three indexed tables only")
        return True

    await _guard(r, "Step CA database", stepca_db, "Check STEPCA_DATABASE_URL and the database password.")

    # --- bootstrap, provisioner ---
    state = get_setting(SETTING_BOOTSTRAP)

    if not state:
        r.add("Bootstrap", WARN, "not done", "Run `python -m app.cli bootstrap`.")
    else:
        r.add("Bootstrap", OK, f"{state.get('mode')} mode, provisioner '{state.get('provisioner')}', "
                               f"completed {state.get('completed_at')}")

    async def provisioners():
        with Session(engine) as session:
            stored = session.exec(select(TinyJWKProvisioner)).all()

        if not stored:
            r.add("Provisioners", FAIL, "TinyPKI holds no provisioner", "Run bootstrap or add one in the panel.")
            return True

        if not any(p.allows_sign_in for p in stored):
            r.add("Panel sign-in", FAIL, "no provisioner is allowed for signing in",
                  "Run `python -m app.cli allow-sign-in <provisioner>`.")

        async with httpx.AsyncClient(verify=False, timeout=5) as client:
            listed, cursor = [], ""
            while True:
                page = (await client.get(STEPCA_URL + "/provisioners", params={"cursor": cursor})).json()
                listed += page.get("provisioners") or []
                cursor = page.get("nextCursor")
                if not cursor:
                    break
        remote = {(p.get("name"), (p.get("key") or {}).get("kid")) for p in listed if p.get("type") == "JWK"}

        for p in stored:
            try:
                key = decrypt_provisioner(p.provisioner_jwe)
            except Exception:  # noqa
                r.add(f"Provisioner '{p.name}'", FAIL, "can't be decrypted",
                      "TINYPKI_SECRET differs from the one the provisioner was stored with.")
                continue

            notes = [n for n, on in (("default", p.is_default), ("panel sign-in", p.allows_sign_in)) if on]
            default = f" ({', '.join(notes)})" if notes else ""

            if (p.name, key["jwk"]["kid"]) in remote:
                r.add(f"Provisioner '{p.name}'", OK, f"key matches Step CA{default}")
            else:
                r.add(f"Provisioner '{p.name}'", FAIL, f"not found in Step CA with the stored key{default}",
                      "Run bootstrap again (managed mode recreates it) or re-register the provisioner.")
        return True

    if ca_up:
        await _guard(r, "Provisioners", provisioners)

    if deep and verified and state and state.get("mode") == "managed":
        async def own_admin():
            from .internal.step_admin import tinypki_admin_client
            client = await tinypki_admin_client(validity="5m")
            if not client or not await client.get_provisioner(TINYPKI_MANAGED_PROVISIONER):
                raise RuntimeError("can't read its own provisioner")
            r.add("TinyPKI's Step CA admin", OK, "admin API access works")
            return True

        await _guard(r, "TinyPKI's Step CA admin", own_admin, "Run bootstrap again to recreate the admin.")

    # --- CRL ---
    async def crl():
        from .internal.x509_template import crl_idp_urls
        from .stepapi.ca_fingerprint import get_step_ca_verify
        async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=5) as client:
            res = await client.get(STEPCA_URL + "/1.0/crl")

        if res.status_code != 200:
            r.add("CRL", WARN, f"Step CA doesn't serve a CRL (HTTP {res.status_code})", "Enable crl in ca.json.")
            return True

        idp_urls = crl_idp_urls(res.content)

        if TINYPKI_CRL_URL and idp_urls and TINYPKI_CRL_URL not in idp_urls:
            r.add("CRL", WARN, f"IDP {', '.join(idp_urls)} differs from TINYPKI_CRL_URL {TINYPKI_CRL_URL}",
                  f"Set crl.idpURL in ca.json to {TINYPKI_CRL_URL} and run bootstrap again.")
        else:
            r.add("CRL", OK, f"IDP {', '.join(idp_urls) or '(none)'}")
        return True

    if verified:
        await _guard(r, "CRL", crl)

    # --- index ---
    async def index():
        with stepca_engine.connect() as conn:
            source = {t: conn.execute(text(f"SELECT count(*) FROM {t}")).scalar_one() for t in SOURCE_TABLES}

        with Session(engine) as session:
            indexed = {
                SOURCE_TABLES[0]: session.exec(select(func.count()).select_from(Certificate)).one(),
                SOURCE_TABLES[1]: session.exec(select(func.count()).select_from(Certificate)
                                               .where(Certificate.issuance_data.is_not(None))).one(),
                SOURCE_TABLES[2]: session.exec(select(func.count()).select_from(Revocation)).one(),
            }
            failed = session.exec(select(func.count()).select_from(IndexErrorEntry)).one()

        behind = {t: source[t] - indexed[t] for t in SOURCE_TABLES if source[t] - indexed[t] > 0}
        detail = ", ".join(f"{t} {indexed[t]}/{source[t]}" for t in SOURCE_TABLES)

        if failed:
            r.add("Index", WARN, f"{detail}; {failed} row(s) failed", "See the index_error table and the logs.")
        elif behind:
            r.add("Index", WARN, f"{detail}", "The indexer runs inside the webapp; check that it is running.")
        else:
            r.add("Index", OK, detail)
        return True

    await _guard(r, "Index", index)

    # --- administrators ---
    with Session(engine) as session:
        admins, operators = (session.exec(select(func.count()).select_from(TinyAdmin).where(TinyAdmin.role == role)).one()
                             for role in (AdminRole.ADMIN, AdminRole.OPERATOR))
        providers = session.exec(select(IdentityProvider)).all()
        # invited isn't enough: with invitations turned off, nobody else gets a certificate
        can_sign_in = any(certificates_by_identity(session, [a.identity for a in list_admins(session)
                                                             if a.role is AdminRole.ADMIN], utc_now()).values())

    if DISABLED:
        r.add("Turned off", OK, f"{', '.join(sorted(f.value for f in DISABLED))} (see docs/feature-switches.md)")

    if not can_sign_in and Feature.INVITATIONS in DISABLED:
        r.add("Administrators", FAIL, "none has a valid certificate, and invitations are turned off",
              "Unset TINYPKI_DISABLE_INVITATIONS until an administrator has redeemed an invitation.")
    elif admins:
        r.add("Administrators", OK, f"{admins} registered" + (f", and {operators} operator(s)" if operators else ""))
    else:
        r.add("Administrators", WARN, "none yet", "Redeem the first administrator invitation, or create one with "
                                                  "`python -m app.cli admin-link <name>`.")

    # --- names: only alternative names count, which wasn't so before version 4.1 ---
    async def names():
        from cryptography import x509
        from .dbmodels.tinypki import InvitationStatus, Service, TinyBlueprint, TinyInvitation
        from .internal.admins import cert_identities, cert_names
        from .internal.gateway import load_groups, matches_identity

        by_common_name: dict[str, list[str]] = {}

        with Session(engine) as session:
            wanted = {a.identity for a in list_admins(session)}
            wanted |= {c for s in session.exec(select(Service)).all() for c in s.collaborators}
            wanted |= {i for rules in load_groups(session).values() for rule in rules for i in rule.identities}

            for serial_no, pem in session.exec(
                    select(Certificate.serial_no, Certificate.cert_pem)
                    .outerjoin(Revocation, Revocation.serial_no == Certificate.serial_no)
                    .where(Revocation.serial_no.is_(None), Certificate.time_not_after > utc_now())).all():
                cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
                identities, every = cert_identities(cert), cert_names(cert)

                for name in wanted:
                    if matches_identity(name, every) and not matches_identity(name, identities):
                        by_common_name.setdefault(name, []).append(serial_no)

            blueprints = [b.name for b in session.exec(select(TinyBlueprint).order_by(TinyBlueprint.name)).all()
                          if b.self_service and not b.self_service.get("subject_alt_names")]
            invitations = [str(i.id) for i in session.exec(select(TinyInvitation).where(
                TinyInvitation.status.in_([InvitationStatus.CREATED, InvitationStatus.OPENED]),
                TinyInvitation.expires_at > utc_now()).order_by(TinyInvitation.id)).all() if not i.subject_alt_names]

        for name, serials in sorted(by_common_name.items()):
            r.add(f"Name '{name}'", WARN, f"only the common name of {len(serials)} valid certificate(s), which gives no access: "
                                          f"{', '.join(serials[:5])}{', ...' if len(serials) > 5 else ''}",
                  "If its owner should have access, name the e-mail address or DNS name in the certificate, or issue one that "
                  "has this name as an alternative name.")

        if blueprints:
            r.add("Blueprints", WARN, f"self-service without an alternative name: {', '.join(blueprints)}",
                  "Nobody gets a certificate with them. Add an alternative name, e.g. email:{email}.")

        if invitations:
            r.add("Invitations", WARN, f"can't be redeemed, because they have no alternative name: {', '.join(invitations)}",
                  "Delete them and invite these people again.")

        if not (by_common_name or blueprints or invitations):
            r.add("Names", OK, "everybody is recognized by alternative names")

    await _guard(r, "Names", names)

    # --- identity providers, messages ---
    for provider in providers:
        async def client_secret(provider=provider):
            from .internal.identity import decrypt_client_secret
            decrypt_client_secret(provider)
            r.add(f"Identity provider '{provider.name}'", OK, "client secret can be decrypted")

        await _guard(r, f"Identity provider '{provider.name}'", client_secret)

    if SMTP_HOST and deep:
        async def smtp():
            import asyncio
            from .internal.messages import smtp_connect
            from .internal.tls_trust import outbound_tls_context
            context = await outbound_tls_context()

            def connect():
                with smtp_connect(context) as server:
                    server.noop()

            await asyncio.to_thread(connect)
            r.add("E-mail", OK, f"{SMTP_HOST}:{SMTP_PORT} accepts the connection")

        await _guard(r, "E-mail", smtp, "Check the TINYPKI_SMTP_... settings.")
    elif SMTP_HOST:
        r.add("E-mail", OK, f"{SMTP_HOST}:{SMTP_PORT} (not contacted without --deep)")

    if TWILIO_FROM:
        r.add("SMS", OK, f"Twilio, from {TWILIO_FROM} (not contacted)")

    if REQUIRE_CODE:
        if SMTP_HOST or TWILIO_FROM:
            r.add("One-time codes", OK, "required for every certificate (TINYPKI_REQUIRE_CODE)")
        else:
            r.add("One-time codes", FAIL, "required for every certificate, but TinyPKI can't send any",
                  "Set TINYPKI_SMTP_... or TINYPKI_TWILIO_..., or unset TINYPKI_REQUIRE_CODE.")

    async def services():
        from .internal.gateway_config import unpublished
        enabled, missing = unpublished()

        if missing:
            r.add("Services", WARN, f"the reverse proxy doesn't get {', '.join(missing)}",
                  "The log of the webapp says why. Only the bundled reverse proxy can publish services.")
        elif enabled:
            r.add("Services", OK, f"{enabled} published through the reverse proxy")

    await _guard(r, "Services", services)

    if not TINYPKI_PUBLIC_URL:
        r.add("Public URL", WARN, "TINYPKI_PUBLIC_URL is not set", "Invitation links printed by the CLI are relative.")
    elif TINYPKI_ADMIN_URL == TINYPKI_PUBLIC_URL:
        r.add("Panel", WARN, "the panel has the same address as the extranet (TINYPKI_ADMIN_URL)",
              "Give it an address of its own that can't be reached from the Internet: docs/setup-guide.md#panel-and-extranet")
    else:
        r.add("Panel", OK, f"at {TINYPKI_ADMIN_URL}, apart from the extranet at {TINYPKI_PUBLIC_URL}")

    return r


def print_report(report: Report) -> None:
    marks = {OK: "[ OK ]", WARN: "[WARN]", FAIL: "[FAIL]", SKIP: "[SKIP]"}

    for c in report.checks:
        print(f"{marks[c.status]} {c.name}: {c.detail}")
        if c.hint and c.status != OK:
            print(f"       -> {c.hint}")

    print()
    print("Problems found." if report.failed else "No problems found.")
