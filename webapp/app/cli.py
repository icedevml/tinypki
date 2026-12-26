"""
TinyPKI command line.

    python -m app.cli gen-secrets /secrets
    python -m app.cli bootstrap --admin-provisioner admin --admin-password-file /run/secrets/password
    python -m app.cli bootstrap --provisioner my-jwk --provisioner-password-file ./pwd
    python -m app.cli admin-link tinyadmin
    python -m app.cli allow-sign-in tinypki
    python -m app.cli proxy-token
    python -m app.cli doctor
"""
import argparse
import asyncio
import os
import sys



def _read_secret(path: str | None) -> str | None:
    if not path:
        return None

    with open(path, "r") as f:
        return f.read().strip()


def _print_result(result) -> None:
    print()
    print("=" * 72)

    if result.actions:
        print("TinyPKI bootstrap finished:")
        for action in result.actions:
            print(f"  - {action}")
    else:
        print("TinyPKI bootstrap: everything was already in place.")

    for warning in result.warnings:
        print()
        print(f"WARNING: {warning}")

    print()
    print(f"Step CA root fingerprint (SHA-256): {result.root_fingerprint}")

    if result.admin_invitation:
        _print_admin_invitation(result.admin_invitation, "First administrator setup link:")

    print("=" * 72)
    print()


def _print_admin_invitation(inv: dict, title: str) -> None:
    from .config import TINYPKI_ADMIN_URL
    print()
    print(title)
    print(f"  1. Open {inv['url']}")
    print(f"  2. Enter the code: {inv['code']}")
    print(f"  3. Import the issued certificate (CN={inv['common_name']}) and Step CA's root into your browser,")
    print(f"     then open the TinyPKI panel{f' at {TINYPKI_ADMIN_URL}' if TINYPKI_ADMIN_URL else ''}.")
    print(f"  The code expires at {inv['expires_at']} UTC and works once.")


def cmd_admin_link(args) -> int:
    _setup_logging()
    from .bootstrap import create_admin_invitation, BootstrapError
    from .internal.exc import TinyPKIError, TinyPKIErrorReason
    from .internal.validators import validate_phone_number, validate_subject_alt_name

    try:
        inv = asyncio.run(create_admin_invitation(
            args.identity, created_by="cli",
            verify_email=validate_subject_alt_name(f"email:{args.email}").partition(":")[2] if args.email else None,
            verify_phone=validate_phone_number(args.phone) if args.phone else None))
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except (BootstrapError, TinyPKIError) as e:
        print(f"error: {e}", file=sys.stderr)

        if getattr(e, "reason", None) is TinyPKIErrorReason.FEATURE_DISABLED:
            print("Unset TINYPKI_DISABLE_INVITATIONS, restart TinyPKI and try again. The invitation has to be redeemed "
                  "before invitations are turned off again.", file=sys.stderr)

        if getattr(e, "reason", None) is TinyPKIErrorReason.CODE_REQUIRED:
            print("Say where to send it with --email or --phone.", file=sys.stderr)

        return 1

    print("=" * 72)
    _print_admin_invitation(inv, f"Administrator invitation for {inv['common_name']}:")
    print("=" * 72)
    return 0


def cmd_allow_sign_in(args) -> int:
    _setup_logging()
    from datetime import datetime, timezone
    from sqlmodel import Session
    from .dbmodels.tinypki import TinyJWKProvisioner
    from .dependencies import engine
    from .internal.admins import administrators_certificates, list_serials

    with Session(engine) as session:
        provisioner = session.get(TinyJWKProvisioner, args.provisioner)

        if not provisioner:
            print(f"error: provisioner '{args.provisioner}' isn't registered in TinyPKI", file=sys.stderr)
            return 1

        # unlike in the panel, not a reason to refuse: this is for when nobody can sign in to revoke them
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        existing = [] if provisioner.allows_sign_in else administrators_certificates(session, provisioner.name, now)
        provisioner.allows_sign_in = True
        session.add(provisioner)
        session.commit()

        print(f"Administrators can sign in with certificates issued through provisioner '{args.provisioner}'.")

        if existing:
            print("WARNING: these certificates with names of administrators can sign in now. Revoke the ones you don't "
                  f"recognize. {list_serials(existing)}")

    return 0


def _setup_logging() -> None:
    # importing the configuration requires TinyPKI's environment, so only commands that need it do so
    from .config import LOG_JSON_FORMAT, LOG_LEVEL
    from .custom_logger import setup_logging
    setup_logging(json_logs=LOG_JSON_FORMAT, log_level=LOG_LEVEL)


def cmd_gen_secrets(args) -> int:
    from .secrets_util import generate_secrets, give_to_tinypki

    created = generate_secrets(args.directory, attach=args.attach)

    for directory in args.writable_dir:
        give_to_tinypki(directory)

    if created:
        print(f"Generated secrets in {args.directory}: {', '.join(created)}")
    else:
        print(f"All secrets in {args.directory} already exist, nothing generated.")

    return 0


def cmd_proxy_token(args) -> int:
    _setup_logging()
    from . import secrets_util
    from .config import PROXY_AUTH_TOKEN, derive_token
    print(derive_token(secrets_util.PORTAL_AUTH_PURPOSE) if args.extranet else PROXY_AUTH_TOKEN)
    return 0


def cmd_doctor(args) -> int:
    _setup_logging()
    import logging
    for noisy in ("httpx", "alembic"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    from .doctor import run_doctor, print_report

    report = asyncio.run(run_doctor(deep=args.deep))
    print_report(report)
    return 1 if report.failed else 0


def cmd_bootstrap(args) -> int:
    _setup_logging()
    from .bootstrap import bootstrap, BootstrapOptions, BootstrapError, is_bootstrapped
    from .internal.exc import TinyPKIError

    if args.if_needed and is_bootstrapped():
        print("TinyPKI is already bootstrapped, nothing to do.")
        return 0

    opts = BootstrapOptions(
        admin_provisioner=args.admin_provisioner if not args.provisioner else None,
        admin_subject=args.admin_subject,
        admin_password=_read_secret(args.admin_password_file),
        rotate_admin_key=args.rotate_admin_key,
        provisioner=args.provisioner,
        provisioner_password=_read_secret(args.provisioner_password_file),
        max_duration=args.max_duration,
        first_admin=args.first_admin,
        wait_seconds=args.wait,
    )

    if opts.admin_provisioner and not opts.admin_password:
        print("error: --admin-password-file is required in managed mode", file=sys.stderr)
        return 2

    if opts.provisioner and not opts.provisioner_password:
        print("error: --provisioner-password-file is required with --provisioner", file=sys.stderr)
        return 2

    try:
        result = asyncio.run(bootstrap(opts))
    except (BootstrapError, TinyPKIError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    _print_result(result)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="tinypki")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("bootstrap", help="Set up Step CA and TinyPKI (idempotent)")
    p.add_argument("--admin-provisioner", default=os.environ.get("TINYPKI_BOOTSTRAP_ADMIN_PROVISIONER", "admin"),
                   help="JWK provisioner of a Step CA super admin (managed mode, default: admin)")
    p.add_argument("--admin-subject", default=os.environ.get("TINYPKI_BOOTSTRAP_ADMIN_SUBJECT", "step"),
                   help="Subject of that super admin (default: step)")
    p.add_argument("--admin-password-file", default=os.environ.get("TINYPKI_BOOTSTRAP_PASSWORD_FILE"),
                   help="File with the super admin provisioner's password; used once, never stored")
    p.add_argument("--rotate-admin-key", action="store_true",
                   default=os.environ.get("TINYPKI_BOOTSTRAP_ROTATE_ADMIN_KEY", "").lower() in ("1", "true", "yes"),
                   help="On the first run, replace the P-256 key of that provisioner with a P-384 one, encrypted with "
                        "the same password; for a new Step CA whose provisioner nobody uses yet")
    p.add_argument("--provisioner", help="Use this existing JWK provisioner instead (manual mode)")
    p.add_argument("--provisioner-password-file", help="File with that provisioner's password")
    p.add_argument("--max-duration", default="17520h",
                   help="Max certificate duration for the managed provisioner (default: 17520h, 2 years)")
    p.add_argument("--first-admin", default=os.environ.get("TINYPKI_BOOTSTRAP_FIRST_ADMIN", "tinyadmin"),
                   help="Identity (CN) of the first panel administrator (default: tinyadmin)")
    p.add_argument("--wait", type=float, default=120, help="Seconds to wait for Step CA (default: 120)")
    p.add_argument("--if-needed", action="store_true", help="Do nothing if bootstrap has completed before")
    p.set_defaults(func=cmd_bootstrap)

    p = sub.add_parser("gen-secrets", help="Generate missing secrets for the docker compose setup")
    p.add_argument("directory", help="Directory to write the secrets to, e.g. /secrets")
    p.add_argument("--attach", action="store_true",
                   help="Only TinyPKI's own secrets (Step CA and the databases are managed elsewhere)")
    p.add_argument("--writable-dir", action="append", default=[], metavar="DIR",
                   help="Also make this directory writable for the webapp's user (the volume shared with the proxy)")
    p.set_defaults(func=cmd_gen_secrets)

    p = sub.add_parser("doctor", help="Check the configuration and connections, and say what to fix")
    p.add_argument("--deep", action="store_true",
                   help="Also authenticate to Step CA's admin API as TinyPKI (issues a short-lived certificate)")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("proxy-token", help="Print the token that the reverse proxies send in the header X-TinyPKI-Proxy, for tests")
    p.add_argument("--extranet", action="store_true", help="The token for the portal, which the DMZ expects, instead of the panel's")
    p.set_defaults(func=cmd_proxy_token)

    p = sub.add_parser("admin-link", help="Create an administrator invitation (e.g. to regain access)")
    p.add_argument("identity", help="Identity (CN) of the administrator, e.g. tinyadmin")
    p.add_argument("--email", help="Also require a one-time code sent to this address")
    p.add_argument("--phone", help="Also require a one-time code sent by SMS to this number, e.g. +48123456789")
    p.set_defaults(func=cmd_admin_link)

    p = sub.add_parser("allow-sign-in", help="Let administrators sign in with certificates of a provisioner (to regain access)")
    p.add_argument("provisioner", help="A JWK provisioner registered in TinyPKI")
    p.set_defaults(func=cmd_allow_sign_in)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
