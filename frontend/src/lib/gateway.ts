import type {AccessRule, Service, ServiceSettings} from "../api/types";

export type RuleField = keyof AccessRule;

export const RULE_FIELDS: Record<RuleField, { label: string; short: string; placeholder: string }> = {
    blueprints: {label: "Blueprint", short: "blueprint", placeholder: "Issued with…"},
    identities: {label: "E-mail or DNS name", short: "name", placeholder: "janusz@example.com, *@example.com"},
    identity_providers: {label: "Identity provider", short: "signed in with", placeholder: "Signed in with…"},
    organizational_units: {label: "Organizational unit (OU)", short: "OU", placeholder: "IT"},
    organizations: {label: "Organization (O)", short: "O", placeholder: "Example Ltd"},
    provisioners: {label: "Provisioner", short: "provisioner", placeholder: "Issued through…"},
};
export const FIELD_ORDER = Object.keys(RULE_FIELDS) as RuleField[];

const EMPTY_RULE: AccessRule = {
    identities: [], blueprints: [], identity_providers: [], provisioners: [], organizations: [], organizational_units: [],
};

/** In the form, a rule is a list of conditions. */
export interface RuleForm {
    conditions: { field: RuleField; values: string[] }[];
}

export const toRuleForm = (rule: AccessRule): RuleForm => ({
    conditions: FIELD_ORDER.filter((field) => rule[field].length).map((field) => ({field, values: rule[field]})),
});

export const fromRuleForm = ({conditions}: RuleForm): AccessRule =>
    conditions.reduce((rule, {field, values}) => ({...rule, [field]: values}), EMPTY_RULE);

/** E.g. "blueprint employees or guests, and OU IT". */
export const describeRule = (rule: AccessRule) => FIELD_ORDER.filter((field) => rule[field].length)
    .map((field) => `${RULE_FIELDS[field].short} ${rule[field].join(" or ")}`).join(", and ");

const optional = (value?: string | null) => value?.trim() || null;

/** The settings of a service as its form has them. */
export const toServiceSettings = (values: ServiceSettings): ServiceSettings => {
    const https = values.upstream.trim().toLowerCase().startsWith("https://");

    return {
        hostname: values.hostname.trim(),
        upstream: values.upstream.trim(),
        upstream_host: optional(values.upstream_host),
        // the field is hidden otherwise
        upstream_ca: https ? optional(values.upstream_ca) : null,
        enabled: values.enabled,
        send_identity: values.send_identity,
        foreign_requests: values.foreign_requests,
        collaborators: values.collaborators,
        groups: values.groups,
        provisioners: values.provisioners?.length ? values.provisioners : null,
    };
};

export const settingsOf = ({name: _name, url: _url, problem: _problem, ...settings}: Service): ServiceSettings => settings;
