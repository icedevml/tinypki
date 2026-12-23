export type KeygenFlow = "CLIENT_SIDE" | "SERVER_SIDE";
export type SubjectMode = "DEFAULT" | "SIMPLE_DNS" | "SIMPLE_EMAIL";
export type InvitationStatus = "CREATED" | "OPENED" | "LOCKED" | "EXCEPTION" | "ISSUED" | "DELETED";

/** Timestamps are in UTC, without a time zone designator; see lib/time.ts. */
export type Timestamp = string;

export interface Me {
    identity: string;
    common_name: string | null;
    serial_no: string | null;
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

export interface CertificateList {
    pages: { page_no: number; page_count: number; page_size: number; cursor: string | null };
    result: { count: number; data: Certificate[] };
}

export interface BlueprintSettings {
    provisioner_name: string;
    not_before: string;
    not_after_days: number;
    invitation_validity_days: number;
    key_algorithm: string;
    keygen_flow: KeygenFlow;
    subject_mode: SubjectMode;
}

export interface Blueprint extends BlueprintSettings {
    name: string;
}

export interface Provisioner {
    name: string;
    is_default: boolean;
    registered_at: Timestamp;
}

export interface Admin {
    identity: string;
    created_at: Timestamp;
    created_by: string | null;
    valid_certificates: string[];
}

export interface Invitation {
    id: number;
    blueprint_name: string;
    subject_common_name: string | null;
    subject_alt_names: string[];
    not_after_days: number;
    grants_admin: boolean;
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
    not_after_days: number;
    invitation_validity_days: number;
    grants_admin: boolean;
}

export interface CreatedInvitation {
    id: number;
    subject_common_name: string | null;
    subject_alt_names: string[];
    grants_admin: boolean;
    redeem_code: string;
    expires_at: Timestamp;
}

export interface RedeemInit {
    requirements: {
        keygen_flow: KeygenFlow;
        key_algorithm: string;
        cn: string | null;
        sans: string[];
        not_after_days: number;
    };
    pkcs12_password: string | null;
    token: string;
}
