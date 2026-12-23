export const SAN_TYPES = ["dns", "email", "ip", "uri"] as const;
export type SanType = (typeof SAN_TYPES)[number];

export const SAN_PLACEHOLDERS: Record<SanType, string> = {
    dns: "example.com",
    email: "janusz@example.com",
    ip: "127.0.0.1",
    uri: "https://example.com",
};

const DNS_LABEL = "[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?";
const DNS_RE = new RegExp(`^(\\*\\.)?${DNS_LABEL}(\\.${DNS_LABEL})*$`);
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

/**
 * Problem with a SAN value, or null. Only catches mistakes early: the API validates the value again, and is the only
 * one to check IP addresses in detail.
 */
export function sanProblem(type: SanType, value: string): string | null {
    switch (type) {
        case "dns":
            return DNS_RE.test(value) ? null : "Enter a DNS name, e.g. example.com or *.example.com";
        case "email":
            return EMAIL_RE.test(value) ? null : "Enter an e-mail address, e.g. janusz@example.com";
        case "ip":
            return /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:.]*:[0-9a-fA-F:.]*)$/.test(value)
                ? null : "Enter an IPv4 or IPv6 address";
        case "uri":
            return /^[a-zA-Z][a-zA-Z0-9+.-]*:.+$/.test(value) ? null : "Enter a URI, e.g. https://example.com";
    }
}
