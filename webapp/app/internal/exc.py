from enum import Enum

from starlette.responses import JSONResponse


class TinyPKIErrorReason(Enum):
    OBJECT_NOT_FOUND = "Object not found."
    REDEEM_CODE_EXPIRED = "Incorrect or expired redeem code."
    NO_SUCH_JWK_PROVISIONER = "Failed to find the designated JWK provisioner to perform the task."
    CERT_ISSUANCE_ERROR = "Failed to issue certificate due to a runtime error. Please contact administrator."
    NO_DEFAULT_PROVISIONER = "This feature requires a default JWK provisioner to be registered."
    REVOKE_NO_CERT_FOUND = "The certificate to be revoked was not found."
    REVOKE_ALREADY_REVOKED = "The certificate is already revoked."
    REVOKE_REQ_STALLED = "The certificate revocation was successfully requested, although it doesn't appear in Step CA's database. This might be a bug."
    REVOKE_GENERIC_ERR = "Generic error when trying to revoke."
    INVITATION_ALREADY_CREATED = "The requested invitation was already created."
    PROVISIONER_FAILED_LOGIN = "Failed to obtain JWK provisioner using the provided details."
    PROVISIONER_ALREADY_EXISTS = "This provisioner is already registered."
    BLUEPRINT_ALREADY_EXISTS = "A blueprint with this name already exists."
    UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES = "Unable to delete. Other resources depend on that resource."
    CLIENT_CERT_INVALID = "The presented client certificate is malformed or doesn't allow client authentication."
    CLIENT_CERT_UNKNOWN = "The presented client certificate was not issued by this Step CA."
    CLIENT_CERT_REVOKED = "The presented client certificate is revoked."
    CLIENT_CERT_EXPIRED = "The presented client certificate is expired or not yet valid."
    CLIENT_CERT_FOREIGN_PROVISIONER = "The presented client certificate was not issued through a provisioner that is allowed for signing in to TinyPKI."
    PROXY_AUTH_INVALID = "The request didn't come through TinyPKI's reverse proxy: the X-TinyPKI-Proxy header is missing or its token is wrong."
    RATE_LIMITED = "Too many requests. Try again in a minute."
    PORTAL_BUSY = "Too many users are using this page at the moment. Try again in a few seconds."
    FEATURE_DISABLED = "This feature is turned off in this installation of TinyPKI."
    CODE_REQUIRED = "This installation of TinyPKI issues certificates only after a one-time code sent by e-mail or SMS has been entered, and this invitation has no address or phone number to send one to."
    INVALID_REQUEST = "The request is invalid."
    ADMIN_NAME_HAS_CERTIFICATES = "Valid certificates with this name exist already and would become administrator certificates. Revoke them first."
    PROVISIONER_WITHOUT_SIGN_IN = "Certificates of the blueprint's provisioner can't sign in to TinyPKI, so it can't be used for administrators. Choose another provisioner, or allow signing in with this one first."
    LAST_SIGN_IN_PROVISIONER = "Nobody could sign in to TinyPKI any more: all valid administrator certificates were issued through this provisioner."
    STEP_ADMIN_NAME_HAS_CERTIFICATES = "Certificates with this name were issued through this provisioner already, and whoever has them would become the administrator. Revoking them doesn't help, because Step CA doesn't check it for administrators. Use another name or provisioner, or wait until they expire."
    INDEX_STALE = "Signing in is disabled, because TinyPKI's index of Step CA's database is not up to date and recent revocations may be missing. Try again in a moment; if it persists, check TinyPKI's logs and its connection to Step CA's database."
    AUTH_NO_CLIENT_CERT = "A client certificate is required to use TinyPKI, but none was presented."
    AUTH_NOT_ADMIN = "The presented client certificate doesn't give access to the TinyPKI panel."
    ADMIN_ROLE_REQUIRED = "Only administrators can do this, and you are an operator."
    BLUEPRINT_NOT_FOR_OPERATORS = "Operators can't use this blueprint."
    PANEL_USER_PROTECTED = "This belongs to a user of the TinyPKI panel, so only an administrator can do it."
    PANEL_ROLE_DIFFERS = "This name belongs to a panel user with another role already. Change the user's role instead."
    CROSS_SITE_REQUEST = "The request was refused because it comes from another website."
    LAST_ADMIN = "The last administrator can't be removed."
    NAME_RESERVED = "The requested name is reserved (an administrator of Step CA or TinyPKI's own identity)."
    NAME_IS_ADMIN = "The requested name belongs to a user of the TinyPKI panel. Use a blueprint for panel users instead."
    NAME_TAKEN = "Somebody else has a certificate or an invitation with this name. Contact the administrator."
    CERTIFICATE_LIMIT = "You have the largest number of valid certificates already. Ask the administrator to revoke one you don't use."
    ACCOUNT_BLOCKED = "This account can't get certificates any more. Contact the administrator."
    ACCOUNT_REFUSED = "The invitation is for another account than the one you signed in with"
    NOT_ELIGIBLE = "Your account can't get this certificate."
    ENROLLMENT_EXPIRED = "It took too long. Start over."
    STEPS_MISSING = "Something else has to be confirmed first."
    SIGN_IN_FAILED = "Signing in with the identity provider failed."
    IDENTITY_PROVIDER_EXISTS = "An identity provider with this name already exists."
    NO_SUCH_IDENTITY_PROVIDER = "There is no such identity provider."
    CHANNEL_NOT_CONFIGURED = "TinyPKI isn't configured to send these messages."
    MESSAGE_NOT_SENT = "The message with the code couldn't be sent. Try again later or contact the administrator."
    CODE_WRONG = "This code is wrong."
    CODE_EXPIRED = "This code isn't valid any more. Request a new one."
    TOO_MANY_WRONG_CODES = "Too many wrong codes were entered. This invitation can't be used any more: ask for a new one."
    CODE_TOO_SOON = "A code was sent a moment ago. Wait a minute before requesting another one."
    CODE_LIMIT = "Too many codes were sent today. Try again tomorrow or contact the administrator."
    ALT_NAME_REQUIRED = "At least one Subject Alternative Name is required. The Common Name is only for showing."
    ADMIN_INVITATION_WITHOUT_IDENTITY = "An invitation to the panel needs a DNS or e-mail SAN to use as the user's identity."
    NOT_ON_EXTRANET = "This isn't available on the extranet. Use the address of the panel."
    SERVICE_ACCESS_DENIED = "Your certificate doesn't give access to this service."
    SERVICE_ALREADY_EXISTS = "A service with this name or hostname already exists."
    ACCESS_GROUP_ALREADY_EXISTS = "An access group with this name already exists."
    STEPCA_ERROR = "Step CA refused the request."
    STEPCA_NOT_MANAGED = "TinyPKI doesn't manage this Step CA. Enable remote provisioner management and run TinyPKI's bootstrap in the managed mode."
    STEPCA_LOGIN_FAILED = "Unable to act as this Step CA super administrator: wrong provisioner, password or subject."
    STEPCA_CHANGE_REVERTED = "The change was reverted, because it would lock TinyPKI out of Step CA."
    PROVISIONER_CHANGED = "The provisioner has been changed in the meantime. Reload it and try again."
    PROVISIONER_IN_USE = "TinyPKI or a Step CA administrator depends on this provisioner."
    UNSUPPORTED_PROVISIONER = "Only JWK and ACME provisioners can be managed in TinyPKI."
    UNSUPPORTED_PROVISIONER_KEY = "TinyPKI can only use JWK provisioners with an EC key (P-256, P-384 or P-521), an RSA key of at least 2048 bits or an Ed25519 key."
    UNACCEPTABLE_CERT_DURATION = "The specified certificate validity duration is unacceptable by the selected JWK provisioner's policy."


class NoCertificateToRevoke(RuntimeError):
    pass


class NoDefaultProvisioner(RuntimeError):
    pass


class RevokeReqStalledError(RuntimeError):
    pass


class ProvisionerNotFound(RuntimeError):
    pass


class RedeemRequestError(RuntimeError):
    """A request to redeem an invitation that can't be used with it; the invitation itself stays redeemable."""


class InvalidCSR(RedeemRequestError):
    pass


class TinyPKIError(RuntimeError):
    def __init__(self, status_code: int, reason: TinyPKIErrorReason, message: str | None = None, *,
                 headers: dict[str, str] | None = None):
        """`message` replaces the reason's generic one, when there is something more specific to say."""
        super().__init__(message or reason.value)
        self.headers = headers
        self.status_code = status_code
        self.message = message or reason.value
        self.reason = reason

    def to_response(self) -> JSONResponse:
        return JSONResponse({
            "error": {
                "code": self.reason.name,
                "message": self.message
            }
        }, status_code=self.status_code, headers=self.headers)
