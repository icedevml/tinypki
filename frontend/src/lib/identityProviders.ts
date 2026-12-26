import type {Condition, IdentityProviderSettings, SelfService} from "../api/types";

export interface Preset {
    label: string;
    /** Suggested name of the provider. */
    name: string;
    /** Where the client id and secret come from. */
    hint: string;
    settings: Omit<IdentityProviderSettings, "client_id">;
}

const NO_OAUTH2 = {authorization_url: null, token_url: null, data_urls: {}};

const OIDC_MAPPING = {
    username: "preferred_username", name: "name", email: "email", email_verified: "email_verified", groups: "groups",
};

const GITHUB = {
    kind: "OAUTH2" as const,
    issuer: null,
    authorization_url: "https://github.com/login/oauth/authorize",
    token_url: "https://github.com/login/oauth/access_token",
    data_urls: {
        user: "https://api.github.com/user",
        emails: "https://api.github.com/user/emails",
    },
    mapping: {
        id: "user.id",
        username: "user.login",
        name: "user.name",
        email: "emails[?primary].email | [0]",
        email_verified: "emails[?primary].verified | [0]",
    },
};

export const PRESETS: Record<string, Preset> = {
    github: {
        label: "GitHub OAuth",
        name: "GitHub",
        hint: "Create an OAuth app in GitHub: Settings → Developer settings → OAuth Apps. Groups are all the user's organizations; an organization may have to approve the app before it's visible. If you don't need them, remove the scope read:org, the address orgs and the expression for groups: GitHub then doesn't ask collaborators for access to their organizations.",
        settings: {
            ...GITHUB,
            scopes: "user:email read:org",
            data_urls: {...GITHUB.data_urls, orgs: "https://api.github.com/user/orgs?per_page=100"},
            mapping: {...GITHUB.mapping, groups: "orgs[].login"},
        },
    },
    github_app: {
        label: "GitHub App in an organization",
        name: "GitHub",
        hint: "TinyPKI only learns whether the user is a member of this one organization. Create the app in the organization's settings: Developer settings → GitHub Apps, without a webhook, with read-only access to Members (organization permissions) and Email addresses (account permissions). Install it in the organization, and replace <organization> in the address membership below.",
        settings: {
            ...GITHUB,
            // the app's permissions apply instead
            scopes: "",
            data_urls: {...GITHUB.data_urls, membership: "https://api.github.com/user/memberships/orgs/<organization>"},
            // without those who haven't accepted their invitation to the organization yet
            mapping: {...GITHUB.mapping, groups: "[membership][?state=='active'].organization.login"},
        },
    },
    google: {
        label: "Google",
        name: "Google",
        hint: "Create an OAuth client in Google Cloud Console. Google has no usernames. For a condition on a Google Workspace domain, the attribute \"workspace\" is mapped.",
        settings: {
            kind: "OIDC",
            ...NO_OAUTH2,
            issuer: "https://accounts.google.com",
            scopes: "openid profile email",
            mapping: {name: "name", email: "email", email_verified: "email_verified", workspace: "hd"},
        },
    },
    entra: {
        label: "Microsoft Entra ID",
        name: "Microsoft",
        hint: "Replace <tenant id> in the issuer. Entra doesn't say whether an e-mail address is verified, so TinyPKI sends a code to it. Groups are object ids and have to be turned on in the app's token configuration.",
        settings: {
            kind: "OIDC",
            ...NO_OAUTH2,
            issuer: "https://login.microsoftonline.com/<tenant id>/v2.0",
            scopes: "openid profile email",
            mapping: OIDC_MAPPING,
        },
    },
    keycloak: {
        label: "Keycloak",
        name: "Keycloak",
        hint: "Create a client with client authentication. The groups are the user's realm roles, which Keycloak puts into the access token only, unless the mapper \"realm roles\" adds them to the ID token.",
        settings: {
            kind: "OIDC",
            ...NO_OAUTH2,
            issuer: "https://sso.example.com/realms/example",
            scopes: "openid profile email",
            mapping: {...OIDC_MAPPING, groups: "realm_access.roles"},
        },
    },
    oidc: {
        label: "Other (OpenID Connect)",
        name: "",
        hint: "Any provider with a discovery document at <issuer>/.well-known/openid-configuration.",
        settings: {kind: "OIDC", ...NO_OAUTH2, issuer: "", scopes: "openid profile email", mapping: OIDC_MAPPING},
    },
    oauth2: {
        label: "Other (OAuth 2.0)",
        name: "",
        hint: "For providers without OpenID Connect: the user's data are read from their API.",
        settings: {
            kind: "OAUTH2", issuer: null, scopes: "", authorization_url: "", token_url: "", data_urls: {user: ""},
            mapping: {id: "user.id"},
        },
    },
};

export const BUILT_IN_ATTRIBUTES = ["id", "username", "name", "email", "email_verified", "groups"];

/** Attributes that conditions can use. */
export const conditionAttributes = (mapping: Record<string, string>) =>
    [...new Set(["id", ...Object.keys(mapping)])].filter((name) => name !== "email_verified");

/** In forms, a condition on the domain of the e-mail address is an attribute of its own. */
export const EMAIL_DOMAIN = "email-domain";

export interface SelfServiceForm extends Omit<SelfService, "conditions" | "common_name"> {
    common_name?: string | null;
    conditions: { attribute: string; values: string[] }[];
}

export const NEW_SELF_SERVICE = {
    provider: undefined, conditions: [], common_name: "{username}", subject_alt_names: ["email:{email}"], max_certificates: 3,
};

/** A DNS name for usernames, below the portal's hostname, where they can't be mistaken for a server. */
export function usernameSan(portalUrl?: string | null): string {
    const hostname = portalUrl ? new URL(portalUrl).hostname : "";
    // an IP address has no names below it
    const domain = /[a-z][a-z0-9-]*$/i.test(hostname) ? hostname : "tinypki.localhost";

    return `dns:{username}.users.${domain}`;
}

export const toSelfServiceForm = ({conditions, ...rest}: SelfService | typeof NEW_SELF_SERVICE) => ({
    ...rest,
    conditions: (conditions as Condition[]).map(({attribute, operator, values}) => (
        {attribute: operator === "EMAIL_DOMAIN" ? EMAIL_DOMAIN : attribute, values})),
});

export const fromSelfServiceForm = ({conditions, common_name, ...rest}: SelfServiceForm): SelfService => ({
    ...rest,
    common_name: common_name?.trim() || null,
    conditions: conditions.map(({attribute, values}) => attribute === EMAIL_DOMAIN
        ? {attribute: "email", operator: "EMAIL_DOMAIN", values}
        : {attribute, operator: "ONE_OF", values}),
});
