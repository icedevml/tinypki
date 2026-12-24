import type {
    ACMESettings, CertificateUsage, Claims, CRLStatus, Durations, NamePolicy, SimpleX509Template, Template,
} from "../api/types";
import {formatDuration, parseDuration} from "./duration";

export const CHALLENGES = [
    {value: "HTTP_01", label: "http-01"},
    {value: "DNS_01", label: "dns-01"},
    {value: "TLS_ALPN_01", label: "tls-alpn-01"},
    {value: "DEVICE_ATTEST_01", label: "device-attest-01"},
];

export const ATTESTATION_FORMATS = [
    {value: "APPLE", label: "Apple"},
    {value: "STEP", label: "Step (YubiKey PIV)"},
    {value: "TPM", label: "TPM"},
    {value: "ANDROID_KEY", label: "Android Key"},
];

const DEFAULT_CHALLENGES = ["HTTP_01", "DNS_01", "TLS_ALPN_01"];

const NO_DURATIONS: Durations = {min: null, default: null, max: null};

export const NEW_CLAIMS: Claims = {
    x509: NO_DURATIONS, disable_renewal: false, allow_renewal_after_expiry: false, disable_smallstep_extensions: false,
    ssh_enabled: false, ssh_user: NO_DURATIONS, ssh_host: NO_DURATIONS,
};

/** Replace empty lists, which Step CA understands as its defaults, with what they mean. */
export const withDefaults = (acme: ACMESettings): ACMESettings => ({
    ...acme,
    challenges: acme.challenges.length ? acme.challenges : DEFAULT_CHALLENGES,
    attestation_formats: acme.attestation_formats.length
        ? acme.attestation_formats : ATTESTATION_FORMATS.map((f) => f.value),
});

const text = (value: string | null | undefined) => value?.trim() || null;

const cleanDurations = (value: Partial<Durations> | undefined): Durations => ({
    min: text(value?.min), default: text(value?.default), max: text(value?.max),
});

/** Values of the form, in which emptied fields are "", as the API expects them. */
export const cleanClaims = (claims: Claims): Claims => ({
    ...claims,
    x509: cleanDurations(claims.x509), ssh_user: cleanDurations(claims.ssh_user), ssh_host: cleanDurations(claims.ssh_host),
});

/** Used by Step CA for what neither the provisioner nor the CA's own configuration file sets. */
export const DEFAULT_DURATIONS = {
    x509: {min: "5m", default: "24h", max: "24h"},
    ssh_user: {min: "5m", default: "16h", max: "24h"},
    ssh_host: {min: "5m", default: "720h", max: "720h"},
};

const DURATION_FIELDS = [["min", "shortest"], ["default", "default"], ["max", "longest"]] as const;

/** Why one of the durations can't be used with the others; the same check as in webapp/app/internal/step_ca_config.py. */
export function durationProblem(
    kind: keyof typeof DEFAULT_DURATIONS, field: keyof Durations, durations: Partial<Durations> | undefined,
): string | null {
    const seconds = (value: string) => parseDuration(value) ?? 0;
    const value = durations?.[field];
    const position = DURATION_FIELDS.findIndex(([name]) => name === field);

    if (!value) {
        return null;
    }

    for (const [i, [other, label]] of DURATION_FIELDS.entries()) {
        const set = durations[other];
        const inherited = DEFAULT_DURATIONS[kind][other];
        const wrong = i > position ? seconds(value) > seconds(set || inherited)
            // a contradiction of two values is reported once, at the shorter one
            : i < position && !set && seconds(value) < seconds(inherited);

        if (wrong) {
            const comparison = `${i > position ? "Longer" : "Shorter"} than the ${label} one`;
            return set ? `${comparison}.` : `${comparison}, which is ${formatDuration(inherited)} by default. Set it too.`;
        }
    }

    return null;
}

export const cleanTemplate = (template: Partial<Template> | null | undefined): Template | null =>
    text(template?.template) || text(template?.data)
        ? {template: template?.template ?? "", data: template?.data ?? ""}
        : null;

export const cleanACME = (acme: ACMESettings): ACMESettings => ({
    ...acme,
    attestation_roots: acme.attestation_roots ?? "",
    terms_of_service: text(acme.terms_of_service),
    website: text(acme.website),
});

export const emptyPolicy = (): NamePolicy => {
    const x509 = () => ({dns: [], ips: [], emails: [], uris: [], common_names: []});
    const host = () => ({dns: [], ips: [], principals: []});
    const user = () => ({emails: [], principals: []});

    return {
        x509: {allow: x509(), deny: x509(), allow_wildcard_names: false},
        ssh: {host: {allow: host(), deny: host()}, user: {allow: user(), deny: user()}},
    };
};

const ruleMatches = (rule: string, name: string) => {
    const r = rule.trim().toLowerCase();

    if (r.startsWith("*.")) {
        // a wildcard stands for exactly one label
        return name.includes(".") && name.slice(name.indexOf(".") + 1) === r.slice(2);
    }

    return r === name;
};

/** Which of the DNS names the X.509 rules don't allow. Step CA allows any name until there's an "allow" rule. */
export function refusedNames(x509: NamePolicy["x509"], names: string[]): string[] {
    const hasAllowRules = Object.values(x509.allow).some((rules) => rules.length > 0);

    return names.filter((name) => {
        const dns = name.toLowerCase();
        return x509.deny.dns.some((rule) => ruleMatches(rule, dns))
            || (hasAllowRules && !x509.allow.dns.some((rule) => ruleMatches(rule, dns)));
    });
}

export const provisionerUrl = (name: string) => `/provisioners/${encodeURIComponent(name)}`;

export const USAGES: { value: CertificateUsage; label: string }[] = [
    {value: "server", label: "Server"}, {value: "client", label: "Client"},
];

/** Form values as the API expects them. */
export const cleanSimple = (s: Partial<SimpleX509Template> | undefined): SimpleX509Template => ({
    usages: USAGES.map((u) => u.value).filter((u) => s?.usages?.includes(u)),
    organization: text(s?.organization),
    organizational_unit: text(s?.organizational_unit),
    country: text(s?.country)?.toUpperCase() ?? null,
    crl_url: text(s?.crl_url),
});

/** The template that simple settings stand for; the same as in webapp/app/internal/x509_template.py. */
export function renderTemplate(base: string, s: SimpleX509Template): string {
    const fixed = ([["organization", s.organization], ["organizationalUnit", s.organizational_unit], ["country", s.country]])
        .filter(([, value]) => value).map(([key, value]) => `, "${key}": ${JSON.stringify(value)}`).join("");
    const usages = s.usages.map((u) => `"${u}Auth"`).join(", ");
    const crl = s.crl_url ? `,\n\t"crlDistributionPoints": [${JSON.stringify(s.crl_url)}]` : "";

    return base
        .replace(/"subject": \{\{ toJson (\S+) }}/, (all, source: string) =>
            fixed ? `"subject": {"commonName": {{ toJson ${source}.CommonName }}${fixed}}` : all)
        .replace(/"extKeyUsage": \[.*]/, () => `"extKeyUsage": [${usages}]${crl}`);
}

/** Whether clients would refuse the CRL, because it names other addresses than certificates do. */
export function crlMismatch(certificates: string, crl: CRLStatus | undefined): boolean {
    return !!crl?.idp_urls.length && !crl.idp_urls.some((url) => certificates.includes(url));
}
