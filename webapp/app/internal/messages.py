"""One-time codes by e-mail (SMTP) and SMS (Twilio)."""
import asyncio
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from urllib.parse import urlsplit

import httpx
import structlog

from .exc import TinyPKIError, TinyPKIErrorReason
from .tls_trust import outbound_tls_context
from ..config import (LOG_NAME, SMTP_FROM, SMTP_HOST, SMTP_PASSWORD, SMTP_PORT, SMTP_SECURITY, SMTP_USERNAME,
                      TINYPKI_PUBLIC_URL, TWILIO_ACCOUNT_SID, TWILIO_API_URL, TWILIO_AUTH_TOKEN, TWILIO_FROM)

logger = structlog.stdlib.get_logger(LOG_NAME)

TIMEOUT_SECONDS = 15


def email_configured() -> bool:
    return bool(SMTP_HOST)


def sms_configured() -> bool:
    return bool(TWILIO_ACCOUNT_SID)


def _site() -> str:
    return (TINYPKI_PUBLIC_URL and urlsplit(TINYPKI_PUBLIC_URL).hostname) or "TinyPKI"


def smtp_connect(context: ssl.SSLContext) -> smtplib.SMTP:
    if SMTP_SECURITY == "tls":
        server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=TIMEOUT_SECONDS, context=context)
    else:
        server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=TIMEOUT_SECONDS)

    try:
        if SMTP_SECURITY == "starttls":
            # fails if the server doesn't offer it, so nothing is sent in the clear
            server.starttls(context=context)

        if SMTP_USERNAME:
            server.login(SMTP_USERNAME, SMTP_PASSWORD or "")
    except Exception:
        server.close()
        raise

    return server


def _send_email(context: ssl.SSLContext, address: str, code: str, minutes: int) -> None:
    message = EmailMessage()
    message["From"] = SMTP_FROM
    message["To"] = address

    # Python decodes the header, and by default sends to whomever it finds there. The code proves that this address is somebody's
    if [a.addr_spec for a in message["To"].addresses] != [address]:
        raise ValueError("the address can be read in more than one way")

    message["Subject"] = f"{code} is your code for {_site()}"
    message["Date"] = formatdate()
    message["Message-ID"] = make_msgid(domain=_site())
    message["Auto-Submitted"] = "auto-generated"
    message.set_content(
        f"Somebody, hopefully you, is getting a certificate from {_site()}.\n\n"
        f"Enter this code to confirm your e-mail address: {code}\n\n"
        f"It works for {minutes} minutes. If it wasn't you, ignore this message and don't give the code to anyone.\n")

    with smtp_connect(context) as server:
        server.send_message(message, to_addrs=[address])


async def _send_sms(number: str, code: str, minutes: int) -> None:
    sender = {"MessagingServiceSid": TWILIO_FROM} if TWILIO_FROM.startswith("MG") else {"From": TWILIO_FROM}

    async with httpx.AsyncClient(verify=await outbound_tls_context(), timeout=TIMEOUT_SECONDS) as client:
        response = await client.post(
            f"{TWILIO_API_URL}/2010-04-01/Accounts/{TWILIO_ACCOUNT_SID}/Messages.json",
            auth=(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN),
            data={"To": number, **sender,
                  "Body": f"{code} is your code for {_site()}. It works for {minutes} minutes. Don't give it to anyone."})

    if response.status_code != 201:
        try:
            problem = response.json().get("message")
        except ValueError:
            problem = None

        raise RuntimeError(f"Twilio answered HTTP {response.status_code}: {problem or response.text[:200]}")


async def send_code(destination: str, code: str, minutes: int) -> None:
    """destination: email:<address> or phone:<number>"""
    channel, _, address = destination.partition(":")

    if not (email_configured() if channel == "email" else sms_configured()):
        raise TinyPKIError(400, TinyPKIErrorReason.CHANNEL_NOT_CONFIGURED)

    try:
        if channel == "email":
            await asyncio.to_thread(_send_email, await outbound_tls_context(), address, code, minutes)
        else:
            await _send_sms(address, code, minutes)
    except (OSError, smtplib.SMTPException, httpx.HTTPError, RuntimeError, ValueError) as e:
        # the administrator finds the reason here; the user can't do anything about it
        logger.error("Unable to send a code", channel=channel, error=f"{e.__class__.__name__}: {e}")
        raise TinyPKIError(502, TinyPKIErrorReason.MESSAGE_NOT_SENT)
