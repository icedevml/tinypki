import {afterEach, describe, expect, it, vi} from "vitest";

import {parseError} from "../api/client";
import type {Certificate, Invitation} from "../api/types";
import {certificateStatus, certificateTitle, fileName, flatten, invitationStatus, pemToDer} from "./certificates";
import {formatDuration, parseDuration, splitDuration} from "./duration";
import {EMAIL_DOMAIN, fromSelfServiceForm, PRESETS, toSelfServiceForm, usernameSan} from "./identityProviders";
import {describeRule, fromRuleForm, toRuleForm, toServiceSettings} from "./gateway";
import {generatePKCS12Password, normalizeRedeemCode, parseKeyAlgorithm} from "./redeem";
import {sanProblem} from "./san";
import {recall, remember} from "./storage";
import {
    cleanClaims, cleanSimple, cleanTemplate, crlMismatch, durationProblem, emptyPolicy, NEW_CLAIMS, provisionerUrl, refusedNames,
    renderTemplate, withDefaults,
} from "./stepca";

const NOW = Date.UTC(2026, 5, 1);

const cert = (fields: Partial<Certificate>) => ({
    serial_no: "123", subject_name: "CN=alice", subject_alt_names: [], revocation: null,
    time_not_before: "2026-01-01T00:00:00", time_not_after: "2027-01-01T00:00:00", ...fields,
}) as Certificate;

describe("remembered settings", () => {
    afterEach(() => vi.unstubAllGlobals());

    it("are kept in the browser", () => {
        const kept = new Map<string, string>();
        vi.stubGlobal("localStorage", {getItem: (k: string) => kept.get(k) ?? null, setItem: (k: string, v: string) => kept.set(k, v)});
        expect(recall("a")).toBeNull();
        remember("a", "b");
        expect(recall("a")).toBe("b");
    });

    it("are only lost if the browser stores nothing", () => {
        const refuse = () => {
            throw new Error("The operation is insecure.");
        };
        vi.stubGlobal("localStorage", {getItem: refuse, setItem: refuse});
        expect(recall("a")).toBeNull();
        expect(() => remember("a", "b")).not.toThrow();
    });
});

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

describe("durations", () => {
    it("reads Go's notation, days and years", () => {
        expect(["1h30m", "90d", "1y", "0.5s", "2160h0m0s"].map(parseDuration)).toEqual([5400, 7776000, 31536000, 0.5, 7776000]);
        expect(["", "5", "1w", "-1m", "1h x"].map(parseDuration)).toEqual([null, null, null, null, null]);
    });

    it("finds the largest unit that fits, but keeps a chosen one", () => {
        expect(splitDuration("2160h0m0s")).toEqual({amount: 90, unit: "d"});
        expect(splitDuration("24h")).toEqual({amount: 24, unit: "h"});
        expect(splitDuration("8760h")).toEqual({amount: 1, unit: "y"});
        expect(splitDuration("365d")).toEqual({amount: 365, unit: "d"});
        expect(splitDuration("1d")).toEqual({amount: 1, unit: "d"});
        expect(splitDuration("1h30m0s")).toEqual({amount: 90, unit: "m"});
    });

    it("writes them out", () => {
        expect(["17760h0m0s", "24h", "5m0s", "30s", "1y", "2y", "?"].map(formatDuration))
            .toEqual(["740 days", "24 hours", "5 minutes", "30 seconds", "1 year", "2 years", "?"]);
    });
});

describe("Step CA name policy", () => {
    const x509 = (allow: string[], deny: string[] = [], ips: string[] = []) => {
        const rules = emptyPolicy().x509;
        return {...rules, allow: {...rules.allow, dns: allow, ips}, deny: {...rules.deny, dns: deny}};
    };

    it("allows everything without allow rules", () => {
        expect(refusedNames(x509([]), ["step", "a.example.com"])).toEqual([]);
        expect(refusedNames(x509([], ["step"]), ["step", "a.example.com"])).toEqual(["step"]);
    });

    it("needs a matching rule once there is any", () => {
        expect(refusedNames(x509(["Step"]), ["step", "tinypki-admin"])).toEqual(["tinypki-admin"]);
        expect(refusedNames(x509([], [], ["10.0.0.0/8"]), ["step"])).toEqual(["step"]);
    });

    it("matches exactly one label with a wildcard", () => {
        expect(refusedNames(x509(["*.lan"]), ["a.lan", "a.b.lan", "lan"])).toEqual(["a.b.lan", "lan"]);
    });
});

describe("Step CA provisioner settings", () => {
    it("shows what empty ACME lists mean", () => {
        const acme = withDefaults({
            force_cn: false, require_eab: false, challenges: [], attestation_formats: ["TPM"], attestation_roots: "",
            terms_of_service: null, website: null, caa_identities: [],
        });
        expect(acme.challenges).toEqual(["HTTP_01", "DNS_01", "TLS_ALPN_01"]);
        expect(acme.attestation_formats).toEqual(["TPM"]);
    });

    it("sends emptied fields as inherited", () => {
        const claims = cleanClaims({...NEW_CLAIMS, x509: {min: "", default: " 24h ", max: null}});
        expect(claims.x509).toEqual({min: null, default: "24h", max: null});
        expect(cleanTemplate({template: " ", data: ""})).toBeNull();
        expect(cleanTemplate({template: "{}"})).toEqual({template: "{}", data: ""});
    });

    it("generates templates from simple settings", () => {
        const base = '{\n\t"subject": {{ toJson .Subject }},\n\t"extKeyUsage": ["serverAuth", "clientAuth"]\n}';
        expect(renderTemplate(base, cleanSimple({usages: ["client", "server"], organization: " ", crl_url: ""}))).toBe(base);
        expect(renderTemplate(base, cleanSimple({
            usages: ["client"], organization: 'Żółw "$&"', country: "pl", crl_url: "http://a/$&crl",
        }))).toBe('{\n\t"subject": {"commonName": {{ toJson .Subject.CommonName }}, "organization": "Żółw \\"$&\\"", '
            + '"country": "PL"},\n\t"extKeyUsage": ["clientAuth"],\n\t"crlDistributionPoints": ["http://a/$&crl"]\n}');
    });

    it("notices a CRL that is published elsewhere", () => {
        const crl = {available: true, url: "http://a/crl", idp_urls: ["http://a/crl"]};
        expect(crlMismatch("http://b/crl", crl)).toBe(true);
        expect(crlMismatch('["http://a/crl"]', crl)).toBe(false);
        expect(crlMismatch("http://b/crl", {...crl, idp_urls: []})).toBe(false);
    });

    it("notices durations that contradict each other or inherited ones", () => {
        const problem = (field: "min" | "default" | "max", d: object, kind: "x509" | "ssh_host" = "x509") =>
            durationProblem(kind, field, d);

        expect(problem("default", {default: "48h"})).toBe("Longer than the longest one, which is 24 hours by default. Set it too.");
        expect(problem("default", {default: "48h", max: "90d"})).toBeNull();
        expect(problem("default", {default: "1m"})).toContain("Shorter than the shortest one, which is 5 minutes");
        expect(problem("max", {max: "1h"})).toContain("Shorter than the default one");
        expect(problem("min", {min: "2h", default: "1h"})).toBe("Longer than the default one.");
        expect(problem("default", {min: "2h", default: "1h"})).toBeNull();
        expect(problem("default", {default: "20d"}, "ssh_host")).toBeNull();
        expect(problem("max", {})).toBeNull();
    });

    it("escapes names in addresses", () => {
        expect(provisionerUrl("My ACME @1")).toBe("/provisioners/My%20ACME%20%401");
    });
});

describe("identity providers", () => {
    it("shows a condition on the e-mail domain as an attribute", () => {
        const settings = {
            provider: "GitHub", common_name: null, subject_alt_names: ["email:{email}"], max_certificates: 3,
            conditions: [
                {attribute: "email", operator: "EMAIL_DOMAIN" as const, values: ["example.com"]},
                {attribute: "groups", operator: "ONE_OF" as const, values: ["staff"]},
            ],
        };
        const form = toSelfServiceForm(settings);

        expect(form.conditions[0].attribute).toBe(EMAIL_DOMAIN);
        expect(fromSelfServiceForm(form as Parameters<typeof fromSelfServiceForm>[0])).toEqual(settings);
    });

    it("suggests a DNS name for usernames below the portal's hostname", () => {
        expect(usernameSan("https://pki.example.com:8443")).toBe("dns:{username}.users.pki.example.com");
        expect(usernameSan("https://tinypki.localhost:8443")).toBe("dns:{username}.users.tinypki.localhost");

        for (const other of [null, undefined, "https://10.0.0.1:8443", "https://[::1]:8443", "https://[fe80::a]"]) {
            expect(usernameSan(other)).toBe("dns:{username}.users.tinypki.localhost");
        }
    });

    it("has presets that the API accepts", () => {
        for (const {settings} of Object.values(PRESETS)) {
            expect("id" in settings.mapping).toBe(settings.kind === "OAUTH2");
            expect(settings.issuer === null).toBe(settings.kind === "OAUTH2");
        }
    });

    it("asks GitHub for organizations only with an OAuth app", () => {
        expect(PRESETS.github.settings.scopes).toBe("user:email read:org");
        expect(Object.keys(PRESETS.github.settings.data_urls)).toEqual(["user", "emails", "orgs"]);
        expect(PRESETS.github_app.settings.scopes).toBe("");
        expect(Object.keys(PRESETS.github_app.settings.data_urls)).toEqual(["user", "emails", "membership"]);
    });
});

describe("downloads of certificates", () => {
    it("converts PEM to DER", () => {
        const pem = "-----BEGIN CERTIFICATE-----\nMIIB\nAP8=\n-----END CERTIFICATE-----\n";
        expect([...pemToDer(pem)]).toEqual([0x30, 0x82, 0x01, 0x00, 0xff]);
    });

    it("names files after the certificate", () => {
        expect(fileName("Example Ltd. Root CA")).toBe("example-ltd-root-ca");
        expect(fileName("Łódź / CA")).toBe("łódź-ca");
        expect(fileName("../")).toBe("certificate");
    });
});

describe("services behind the reverse proxy", () => {
    const rule = {
        identities: ["*@example.com"], blueprints: ["employees", "guests"], identity_providers: [], provisioners: [],
        organizations: [], organizational_units: [],
    };

    it("turns rules into forms and back", () => {
        expect(toRuleForm(rule).conditions.map(({field}) => field)).toEqual(["blueprints", "identities"]);
        expect(fromRuleForm(toRuleForm(rule))).toEqual(rule);
        expect(describeRule(rule)).toBe("blueprint employees or guests, and name *@example.com");
    });

    it("cleans the settings of a service", () => {
        const settings = {
            hostname: " a.example.com ", upstream: "http://10.0.0.5", upstream_host: " ", upstream_ca: "PEM", enabled: true,
            send_identity: true, foreign_requests: true, collaborators: [], groups: ["staff"], provisioners: [],
        };
        expect(toServiceSettings(settings)).toMatchObject({
            hostname: "a.example.com", upstream_host: null, upstream_ca: null, provisioners: null, send_identity: true,
            foreign_requests: true,
        });
        expect(toServiceSettings({...settings, upstream: "HTTPS://wiki.lan"}).upstream_ca).toBe("PEM");
    });
});
