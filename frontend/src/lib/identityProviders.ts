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

export const PRESETS: Record<string, Preset> = {
    github: {
        label: "GitHub",
        name: "GitHub",
        hint: "Create an OAuth app in GitHub: Settings → Developer settings → OAuth Apps. Groups are the user's organizations; an organization may have to approve the app before it's visible.",
        settings: {
            kind: "OAUTH2",
            issuer: null,
            scopes: "read:user user:email read:org",
            authorization_url: "https://github.com/login/oauth/authorize",
            token_url: "https://github.com/login/oauth/access_token",
            data_urls: {
                user: "https://api.github.com/user",
                emails: "https://api.github.com/user/emails",
                orgs: "https://api.github.com/user/orgs?per_page=100",
            },
            mapping: {
                id: "user.id",
                username: "user.login",
                name: "user.name",
                email: "emails[?primary].email | [0]",
                email_verified: "emails[?primary].verified | [0]",
                groups: "orgs[].login",
            },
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
