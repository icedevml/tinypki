import {describe, expect, it} from "vitest";

import {parseError} from "../api/client";
import type {Certificate, Invitation} from "../api/types";
import {certificateStatus, certificateTitle, flatten, invitationStatus} from "./certificates";
import {generatePKCS12Password, normalizeRedeemCode, parseKeyAlgorithm} from "./redeem";
import {sanProblem} from "./san";

const NOW = Date.UTC(2026, 5, 1);

const cert = (fields: Partial<Certificate>) => ({
    serial_no: "123", subject_name: "CN=alice", subject_alt_names: [], revocation: null,
    time_not_before: "2026-01-01T00:00:00", time_not_after: "2027-01-01T00:00:00", ...fields,
}) as Certificate;

describe("API errors", () => {
    it("reads TinyPKI errors", () => {
        expect(parseError(400, {error: {code: "LAST_ADMIN", message: "No."}}))
            .toMatchObject({status: 400, code: "LAST_ADMIN", message: "No."});
    });

    it("reads plain and validation details", () => {
        expect(parseError(404, {detail: "Blueprint not found"}).message).toBe("Blueprint not found");
        expect(parseError(422, {detail: [{loc: ["body", "not_before"], msg: "Value error, invalid"}]}).message)
            .toBe("not_before: invalid");
    });

    it("copes with anything else", () => {
        expect(parseError(502, null).message).toContain("502");
        expect(parseError(500, {error: "Internal Server Error"}).message).toContain("500");
    });
});

describe("certificates", () => {
    it("treats timestamps as UTC and revocation as final", () => {
        expect(certificateStatus(cert({}), NOW).text).toBe("Valid");
        expect(certificateStatus(cert({time_not_after: "2026-06-01T00:00:00"}), NOW + 1).text).toBe("Expired");
        expect(certificateStatus(cert({time_not_after: "2026-06-01T00:00:00"}), NOW - 1).text).toBe("Valid");
        expect(certificateStatus(cert({time_not_before: "2026-06-02T00:00:00"}), NOW).text).toBe("Not yet valid");
        expect(certificateStatus(cert({revocation: {} as Certificate["revocation"]}), NOW).text).toBe("Revoked");
    });

    it("finds a title", () => {
        expect(certificateTitle(cert({subject_name: "O=Example,CN=alice"}))).toBe("alice");
        expect(certificateTitle(cert({subject_name: "CN=Doe\\, Jane,O=Example"}))).toBe("Doe, Jane");
        expect(certificateTitle(cert({subject_name: "", subject_alt_names: ["dns:a.lan"]}))).toBe("dns:a.lan");
    });

    it("expires only invitations that are still pending", () => {
        const invitation = {status: "CREATED", expires_at: "2026-05-01T00:00:00"} as Invitation;
        expect(invitationStatus(invitation, NOW).text).toBe("Expired");
        expect(invitationStatus({...invitation, status: "ISSUED"}, NOW).text).toBe("Issued");
    });

    it("flattens issuance data", () => {
        expect(flatten({a: {b: 1, c: ["x"]}, d: "y"})).toEqual([["a.b", "1"], ["a.c", '["x"]'], ["d", "y"]]);
    });
});

describe("redeeming", () => {
    it("maps every kind of key algorithm to Web Crypto", () => {
        expect(parseKeyAlgorithm("ECDSA/P-256/SHA-256")).toEqual(
            {name: "ECDSA", namedCurve: "P-256", hash: "SHA-256"});
        expect(parseKeyAlgorithm("RSA-PSS/3072/SHA-384")).toMatchObject(
            {name: "RSA-PSS", modulusLength: 3072, hash: "SHA-384", saltLength: 48});
        expect(parseKeyAlgorithm("Ed25519")).toEqual({name: "Ed25519"});
        expect(() => parseKeyAlgorithm("DSA/1024")).toThrow();
        expect(() => parseKeyAlgorithm("RSA-PSS/2048/MD5")).toThrow();
    });

    it("normalizes codes", () => {
        expect(normalizeRedeemCode(" wxfb adtm-e8lef3eez73r ")).toBe("WXFB-ADTM-E8LE-F3EE-Z73R");
        expect(normalizeRedeemCode("wxfba")).toBe("WXFB-A");
        expect(normalizeRedeemCode("")).toBe("");
    });

    it("generates passwords", () => {
        expect(generatePKCS12Password()).toMatch(/^[a-z0-9]{12}$/);
    });
});

describe("SANs", () => {
    it.each([
        ["dns", "*.example.com"], ["dns", "tinyadmin"], ["email", "a@example.com"], ["ip", "10.0.0.1"],
        ["ip", "fd00::1"], ["uri", "https://example.com"], ["uri", "spiffe://a/b"],
    ] as const)("accepts %s:%s", (type, value) => expect(sanProblem(type, value)).toBeNull());

    it.each([
        ["dns", "exa mple.com"], ["dns", "-a.com"], ["email", "a@example"], ["ip", "example.com"], ["uri", "example"],
    ] as const)("rejects %s:%s", (type, value) => expect(sanProblem(type, value)).not.toBeNull());
});
