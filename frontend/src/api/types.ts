export type KeygenFlow = "CLIENT_SIDE" | "SERVER_SIDE";
export type SubjectMode = "DEFAULT" | "SIMPLE_DNS" | "SIMPLE_EMAIL";
export type InvitationStatus = "CREATED" | "OPENED" | "LOCKED" | "EXCEPTION" | "ISSUED" | "DELETED";

/** Timestamps are in UTC, without a time zone designator; see lib/time.ts. */
export type Timestamp = string;

/** OPERATOR: only certificates, invitations and accounts. */
export type PanelRole = "ADMIN" | "OPERATOR";

/** What an installation can turn off with TINYPKI_DISABLE_...; the first two are kinds of identity providers. */
export type Feature = "OIDC" | "OAUTH2" | "INVITATIONS" | "SELF_SERVICE" | "GATEWAY";

export interface Me {
    identity: string;
    common_name: string | null;
    serial_no: string | null;
    /** null: the certificate is valid, but doesn't give access to the panel. */
    role: PanelRole | null;
    landing_url: string | null;
    /** Where collaborators get certificates and find their services. */
    portal_url: string | null;
    /** null for those without access to the panel. */
    panel_url: string | null;
    /** Services behind the reverse proxy that the certificate gives access to. */
    services: { name: string; url: string }[];
    disabled_features: Feature[];
    /** No certificate is issued without a one-time code sent by e-mail or SMS. */
    code_required: boolean;
    /** TinyPKI's version; null for those without access to the panel. */
    version: string | null;
    is_debug: boolean;
}

export interface IndexStatus {
    state: "starting" | "waiting_for_stepca" | "indexing" | "healthy" | "error";
    stale: boolean;
    last_success_at: string | null;
    last_error: string | null;
    source_counts: Record<string, number>;
    indexed_counts: Record<string, number>;
    failed_rows: number;
}

export interface Revocation {
    provisioner_id: string;
    reason_code: number;
    reason: string;
    revoked_at: Timestamp;
    expires_at: Timestamp;
    token_id: string;
    mtls: boolean;
    acme: boolean;
}

export interface Certificate {
    serial_no: string;
    subject_name: string | null;
    subject_alt_names: string[] | null;
    key_usage: string[] | null;
    ext_key_usage: string[] | null;
    issuer_name: string;
    fingerprint_sha256: string;
    time_not_before: Timestamp;
    time_not_after: Timestamp;
    cert_pem: string;
    provisioner_id: string | null;
    provisioner_name: string | null;
    provisioner_type: string | null;
    issuance_data: Record<string, unknown> | null;
    revocation: Revocation | null;
}

/** What `openssl x509 -text` shows; see webapp/app/internal/x509_text.py. */
export interface CertificateContents {
    version: number;
    serial_hex: string;
    signature_algorithm: { name: string; oid: string; parameters: string[] };
    public_key: { algorithm: string; oid: string; size: number | null; parameters: { name: string; value: string }[] };
    extensions: { oid: string; name: string; critical: boolean; value: string[] }[];
    signature: string;
}

export interface CertificateDetails extends Certificate {
    /** null: TinyPKI can't read the certificate. */
    details: CertificateContents | null;
}

/** A certificate of Step CA itself. */
export interface Authority extends Pick<CertificateDetails, "serial_no" | "issuer_name" | "fingerprint_sha256" | "time_not_before"
    | "time_not_after" | "cert_pem" | "details"> {
    type: "ROOT" | "INTERMEDIATE";
    subject_name: string;
}

export interface CertificateList {
    pages: { page_no: number; page_count: number; page_size: number; cursor: string | null };
    result: { count: number; data: Certificate[] };
}

/** E.g. 12h, 90d or 1y; see lib/duration.ts. */
export type Duration = string;

export interface Condition {
    attribute: string;
    operator: "ONE_OF" | "EMAIL_DOMAIN";
    values: string[];
}

/** Certificates without an invitation; see webapp/app/internal/self_service.py. */
export interface SelfService {
    provider: string;
    conditions: Condition[];
    common_name: string | null;
    subject_alt_names: string[];
    max_certificates: number;
}

export interface BlueprintSettings {
    provisioner_name: string;
    not_before: string;
    not_after: Duration;
    invitation_validity: Duration;
    key_algorithm: string;
    keygen_flow: KeygenFlow;
    subject_mode: SubjectMode;
    /** Whoever is invited with it becomes a panel user with this role. */
    grants_role: PanelRole | null;
    available_to_operators: boolean;
    self_service: SelfService | null;
}

export interface Blueprint extends BlueprintSettings {
    name: string;
}

export interface Provisioner {
    name: string;
    is_default: boolean;
    allows_sign_in: boolean;
    registered_at: Timestamp;
}

export interface Admin {
    identity: string;
    role: PanelRole;
    created_at: Timestamp;
    created_by: string | null;
    valid_certificates: string[];
}

export interface RequiredSignIn {
    provider: string;
    username: string | null;
    email: string | null;
}

/** What invitations can require besides their code. */
export interface InvitationOptions {
    identity_providers: string[];
    /** Their protocol is turned off in this installation. */
    disabled_identity_providers: string[];
    email: boolean;
    phone: boolean;
}

export interface Invitation {
    id: number;
    blueprint_name: string;
    subject_common_name: string | null;
    subject_alt_names: string[];
    not_after: Duration;
    grants_role: PanelRole | null;
    created_by: string | null;
    verify_email: string | null;
    verify_phone: string | null;
    sign_in: RequiredSignIn | null;
    self_service: boolean;
    account: string | null;
    status: InvitationStatus;
    created_at: Timestamp;
    expires_at: Timestamp;
    serial_no: string | null;
    keygen_flow: KeygenFlow | null;
    error_message: string | null;
}

export interface InvitationCreate {
    subject_mode: SubjectMode;
    req_simple_dns?: { name: string };
    req_simple_email?: { name: string };
    req_default?: { subject_common_name: string; subject_alt_names: string[] };
    not_after: Duration;
    invitation_validity: Duration;
    verify_email: string | null;
    verify_phone: string | null;
    sign_in: RequiredSignIn | null;
}

export interface CreatedInvitation {
    id: number;
    subject_common_name: string | null;
    subject_alt_names: string[];
    grants_role: PanelRole | null;
    redeem_code: string;
    expires_at: Timestamp;
}

export interface EnrollmentStep {
    type: "SIGN_IN" | "EMAIL" | "PHONE";
    id: string;
    provider: string | null;
    hint: string | null;
}

export interface Offer {
    blueprint: string;
    common_name: string | null;
    subject_alt_names: string[];
    not_after: Duration;
    steps: EnrollmentStep[];
    problem: string | null;
}

/** Progress of this browser towards a certificate; see webapp/app/internal/enrollment.py. */
export interface Enrollment {
    active: boolean;
    kind: "INVITATION" | "SELF_SERVICE" | null;
    provider: string | null;
    account: { username: string | null; name: string | null; email: string | null } | null;
    error: string | null;
    steps: EnrollmentStep[];
    offers: Offer[];
}

export type ProviderKind = "OIDC" | "OAUTH2";

export interface IdentityProviderSettings {
    kind: ProviderKind;
    client_id: string;
    scopes: string;
    issuer: string | null;
    authorization_url: string | null;
    token_url: string | null;
    data_urls: Record<string, string>;
    /** Attribute -> JMESPath expression. */
    mapping: Record<string, string>;
}

export interface IdentityProvider extends IdentityProviderSettings {
    name: string;
}

/** What deleting the provider affects. */
export interface IdentityProviderUsage {
    blueprints: string[];
    pending_invitations: number;
    valid_certificates: number;
    panel_certificates: number;
}

export interface IdentityProviderTest {
    provider: string;
    error: string | null;
    profile: Record<string, unknown> | null;
    data: Record<string, unknown> | null;
}

export interface Account {
    id: number;
    provider_name: string;
    subject: string;
    username: string | null;
    name: string | null;
    email: string | null;
    blocked: boolean;
    wrong_codes: number;
    created_at: Timestamp;
    last_sign_in_at: Timestamp;
    valid_certificates: string[];
}

/** The answer to an invitation code that is all the recipient needs. */
export interface RedeemInit {
    steps: EnrollmentStep[];
    requirements: {
        keygen_flow: KeygenFlow;
        key_algorithm: string;
        cn: string | null;
        sans: string[];
        not_after: Duration;
    };
    pkcs12_password: string | null;
    token: string;
}

/** Step CA's own configuration; see webapp/app/routers/api_step_ca.py. */
export interface StepCAStatus {
    version: string;
    managed: boolean;
    ssh_enabled: boolean;
    url: string;
}

export type ProvisionerType = "JWK" | "ACME";

export interface StepProvisioner {
    name: string;
    /** ProvisionerType, or another type that TinyPKI only lists. */
    type: string;
    in_step_ca: boolean;
    registered: boolean;
    is_default: boolean;
    /** Administrators can sign in to TinyPKI with certificates issued through it. */
    allows_sign_in: boolean;
    is_own: boolean;
    max_duration: string | null;
    step_admins: string[];
}

export interface Durations {
    min: string | null;
    default: string | null;
    max: string | null;
}

export interface Claims {
    x509: Durations;
    disable_renewal: boolean;
    allow_renewal_after_expiry: boolean;
    disable_smallstep_extensions: boolean;
    ssh_enabled: boolean;
    ssh_user: Durations;
    ssh_host: Durations;
}

export interface Template {
    template: string;
    data: string;
}

export type CertificateUsage = "server" | "client";

/** Certificate settings that don't need a template to be written. */
export interface SimpleX509Template {
    usages: CertificateUsage[];
    /** With any of these, only the Common Name is taken from the CSR's subject. */
    organization: string | null;
    organizational_unit: string | null;
    country: string | null;
    crl_url: string | null;
}

export interface CRLStatus {
    available: boolean;
    url: string | null;
    /** If there are any, certificates have to point to one of them. */
    idp_urls: string[];
}

export interface ACMESettings {
    force_cn: boolean;
    require_eab: boolean;
    challenges: string[];
    attestation_formats: string[];
    attestation_roots: string;
    terms_of_service: string | null;
    website: string | null;
    caa_identities: string[];
}

export interface ProvisionerSettings {
    name: string;
    claims: Claims | null;
    x509_template: Template | null;
    ssh_template: Template | null;
    acme: ACMESettings | null;
}

/** The same as in webapp/app/internal/step_ca_config.py. */
export type ProvisionerKeyAlgorithm =
    "EC P-384" | "RSA 2048" | "RSA 3072" | "RSA 4096" | "EC P-256" | "EC P-521" | "Ed25519";

export type ProvisionerKey =
    | { mode: "generate"; algorithm: ProvisionerKeyAlgorithm; password: string | null }
    | { mode: "import"; public_key: string; encrypted_key: string }
    | { mode: "unpublish" };

export interface ProvisionerCreate extends Partial<ProvisionerSettings> {
    name: string;
    type: ProvisionerType;
    key?: ProvisionerKey;
    register_in_tinypki?: boolean;
}

export interface Webhook {
    name: string;
    url: string;
    kind: string;
    cert_type: "ALL" | "X509" | "SSH";
    disable_tls_client_auth: boolean;
    auth: "none" | "bearer" | "basic";
    username: string | null;
}

export type WebhookAuth =
    | { type: "none" }
    | { type: "bearer"; token: string }
    | { type: "basic"; username: string; password: string };

export interface WebhookSettings {
    url: string;
    kind: string;
    cert_type: string;
    disable_tls_client_auth: boolean;
    /** null keeps the current credentials. */
    auth: WebhookAuth | null;
}

export interface ProvisionerUpdate extends ProvisionerSettings {
    key?: ProvisionerKey;
    /** Instead of x509_template. */
    x509_simple?: SimpleX509Template | null;
    /** The one the settings are based on; the update is refused if it's outdated. */
    revision?: string;
}

export interface StepProvisionerDetails extends StepProvisioner, ProvisionerSettings {
    revision: string;
    /** null: the template was written by hand, here or with any other tool. */
    x509_simple: SimpleX509Template | null;
    /** Can't be removed from the simple settings. */
    required_usages: CertificateUsage[];
    x509_base_template: string;
    ssh_base_template: string;
    type: ProvisionerType;
    jwk: { key_id: string | null; algorithm: string; public_key: string; has_encrypted_key: boolean } | null;
    /** null for JWK, and for the provisioner that the bundled Caddy keeps to itself. */
    acme_directory: string | null;
    webhooks: Webhook[];
    /** The key can't be changed in TinyPKI. */
    key_locked: boolean;
}

export interface NameRules<Names> {
    allow: Names;
    deny: Names;
}

export interface NamePolicy {
    x509: NameRules<Record<"dns" | "ips" | "emails" | "uris" | "common_names", string[]>>
        & { allow_wildcard_names: boolean };
    ssh: {
        host: NameRules<Record<"dns" | "ips" | "principals", string[]>>;
        user: NameRules<Record<"emails" | "principals", string[]>>;
    };
}

export interface NamePolicyResponse {
    policy: NamePolicy | null;
    required_names: { name: string; reason: "STEP_ADMIN" | "TINYPKI" | "SERVICE" }[];
}

export type StepAdminType = "ADMIN" | "SUPER_ADMIN";

export interface StepAdmin {
    id: string;
    subject: string;
    provisioner: string | null;
    type: StepAdminType;
    is_own: boolean;
}

export interface SuperAdminLogin {
    subject: string;
    provisioner: string;
    password: string;
}

/** Services behind the reverse proxy; see webapp/app/internal/gateway.py. */
export interface AccessRule {
    identities: string[];
    blueprints: string[];
    identity_providers: string[];
    provisioners: string[];
    organizations: string[];
    organizational_units: string[];
}

export interface AccessGroup {
    name: string;
    rules: AccessRule[];
    services: string[];
}

export interface ServiceSettings {
    hostname: string;
    upstream: string;
    upstream_host: string | null;
    upstream_ca: string | null;
    enabled: boolean;
    send_identity: boolean;
    /** Whether other websites can change something in it through the browser of somebody with access. */
    foreign_requests: boolean;
    collaborators: string[];
    groups: string[];
    /** null: the ones allowed for signing in to the panel. */
    provisioners: string[] | null;
}

export interface Service extends ServiceSettings {
    name: string;
    url: string;
    /** Why it isn't published, although it's enabled. */
    problem: string | null;
}

export interface ServiceAccess {
    service: string;
    url: string;
    enabled: boolean;
    allowed: boolean;
    trusted_provisioner: boolean;
    collaborators: string[];
    groups: string[];
}
