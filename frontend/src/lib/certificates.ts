import type {Certificate, Invitation} from "../api/types";
import {parseTimestamp} from "./time";

export interface StatusLabel {
    text: string;
    color: "success" | "error" | "warning" | "default" | "processing";
}

type Validity = Pick<Certificate, "time_not_before" | "time_not_after"> & Partial<Pick<Certificate, "revocation">>;

export function certificateStatus(cert: Validity, now = Date.now()): StatusLabel {
    if (cert.revocation) {
        return {text: "Revoked", color: "error"};
    }

    if (now > parseTimestamp(cert.time_not_after).valueOf()) {
        return {text: "Expired", color: "default"};
    }

    if (now < parseTimestamp(cert.time_not_before).valueOf()) {
        return {text: "Not yet valid", color: "warning"};
    }

    return {text: "Valid", color: "success"};
}

export function invitationStatus(invitation: Invitation, now = Date.now()): StatusLabel {
    switch (invitation.status) {
        case "ISSUED":
            return {text: "Issued", color: "success"};
        case "LOCKED":
            return {text: "Locked", color: "warning"};
        case "EXCEPTION":
            return {text: "Failed", color: "error"};
        case "DELETED":
            return {text: "Deleted", color: "default"};
    }

    if (now >= parseTimestamp(invitation.expires_at).valueOf()) {
        return {text: "Expired", color: "default"};
    }

    return invitation.status === "OPENED"
        ? {text: "Opened", color: "processing"}
        : {text: "Created", color: "processing"};
}

/** A short name for a certificate: its CN, or else the whole subject, or else the first SAN. */
export function certificateTitle(
    cert: Pick<Certificate, "subject_name" | "serial_no"> & Partial<Pick<Certificate, "subject_alt_names">>,
): string {
    // an escaped comma belongs to the value
    const cn = cert.subject_name?.match(/(?:^|,)CN=((?:\\.|[^,\\])+)/)?.[1].replace(/\\(.)/g, "$1");
    return cn ?? (cert.subject_name || cert.subject_alt_names?.[0] || cert.serial_no);
}

/** {a: {b: 1}} -> [["a.b", "1"]] */
export function flatten(value: unknown, prefix = ""): [string, string][] {
    if (value && typeof value === "object" && !Array.isArray(value)) {
        return Object.entries(value).flatMap(([key, child]) => flatten(child, prefix ? `${prefix}.${key}` : key));
    }

    return [[prefix, typeof value === "string" ? value : JSON.stringify(value)]];
}

/** The bytes of the first certificate in it. */
export function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
    const base64 = pem.match(/-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----/)![1];
    return Uint8Array.from(atob(base64.replace(/\s/g, "")), (c) => c.charCodeAt(0));
}

/** "Example Ltd Root CA" -> "example-ltd-root-ca" */
export const fileName = (title: string) =>
    title.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-+|-+$/g, "") || "certificate";
