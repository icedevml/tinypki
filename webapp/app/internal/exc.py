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
    CLIENT_CERT_FOREIGN_PROVISIONER = "The presented client certificate was not issued through a provisioner registered in TinyPKI."
    AUTH_NO_CLIENT_CERT = "A client certificate is required to use TinyPKI, but none was presented."
    AUTH_NOT_ADMIN = "The presented client certificate doesn't belong to a TinyPKI administrator."
    CROSS_SITE_REQUEST = "The request was refused because it comes from another website."
    LAST_ADMIN = "The last administrator can't be removed."
    NAME_RESERVED = "The requested name is reserved (an administrator of Step CA or TinyPKI's own identity)."
    NAME_IS_ADMIN = "The requested name belongs to a TinyPKI administrator. Create an administrator invitation instead."
    ADMIN_INVITATION_WITHOUT_IDENTITY = "An administrator invitation needs a Common Name, DNS or e-mail SAN to use as the administrator's identity."
    UNACCEPTABLE_CERT_DURATION = "The specified certificate validity duration is unacceptable by the selected JWK provisioner's policy."


class NoCertificateToRevoke(RuntimeError):
    pass


class NoDefaultProvisioner(RuntimeError):
    pass


class RevokeReqStalledError(RuntimeError):
    pass


class ProvisionerNotFound(RuntimeError):
    pass


class InvalidCSR(RuntimeError):
    pass


class TinyPKIError(RuntimeError):
    def __init__(self, status_code: int, reason: TinyPKIErrorReason):
        super().__init__(reason.value)
        self.status_code = status_code
        self.message = reason.value
        self.reason = reason

    def to_response(self) -> JSONResponse:
        return JSONResponse({
            "error": {
                "code": self.reason.name,
                "message": self.message
            }
        }, status_code=self.status_code)
