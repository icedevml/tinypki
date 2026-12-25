import {keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {request} from "./client";
import type {
    AccessGroup, AccessRule, Account, Admin, Authority, Blueprint, BlueprintSettings, CertificateDetails, CertificateList, CreatedInvitation, CRLStatus,
    IdentityProvider, IdentityProviderSettings, IdentityProviderTest, IdentityProviderUsage, IndexStatus, Invitation, InvitationCreate,
    InvitationOptions, Me, NamePolicy, NamePolicyResponse, PanelRole, Provisioner, ProvisionerCreate, ProvisionerUpdate,
    Service, ServiceAccess, ServiceSettings,
    StepAdmin, StepAdminType, StepCAStatus, StepProvisioner, StepProvisionerDetails, SuperAdminLogin, WebhookSettings,
} from "./types";

const REFRESH_INTERVAL_MS = 15_000;
/** Page size of GET /api/invitations. */
const INVITATIONS_PER_PAGE = 100;

const enc = encodeURIComponent;

export const useMe = () => useQuery({
    queryKey: ["me"],
    queryFn: () => request<Me>("GET", "/api/me"),
});

export const useIndexStatus = () => useQuery({
    queryKey: ["index-status"],
    queryFn: () => request<IndexStatus>("GET", "/api/index/status"),
    refetchInterval: REFRESH_INTERVAL_MS,
});

export function useCertificates(params: { search: string; page: number; cursor: string | null }) {
    const query = new URLSearchParams({page_no: String(params.page)});

    if (params.search) {
        query.set("search", params.search);
    }

    if (params.cursor) {
        query.set("cursor", params.cursor);
    }

    return useQuery({
        queryKey: ["certificates", query.toString()],
        queryFn: () => request<CertificateList>("GET", `/api/x509/certs?${query}`),
        placeholderData: keepPreviousData,
        refetchInterval: REFRESH_INTERVAL_MS,
    });
}

export const useCertificate = (serialNo: string) => useQuery({
    queryKey: ["certificate", serialNo],
    queryFn: () => request<CertificateDetails>("GET", `/api/x509/certs/${enc(serialNo)}`),
});

export const useAuthorities = () => useQuery({
    queryKey: ["authorities"],
    queryFn: async () => (await request<{ authorities: Authority[] }>("GET", "/api/x509/authorities")).authorities,
});

export const useInvitations = () => useInfiniteQuery({
    queryKey: ["invitations"],
    queryFn: async ({pageParam}) => (await request<{ invitations: Invitation[] }>(
        "GET", `/api/invitations${pageParam === null ? "" : `?before_id=${pageParam}`}`,
    )).invitations,
    initialPageParam: null as number | null,
    getNextPageParam: (last) => last.length < INVITATIONS_PER_PAGE ? undefined : last[last.length - 1].id,
    refetchInterval: REFRESH_INTERVAL_MS,
});

export const useBlueprints = () => useQuery({
    queryKey: ["blueprints"],
    queryFn: async () => (await request<{ blueprints: Blueprint[] }>("GET", "/api/blueprints")).blueprints,
});

export const useKeyAlgorithms = () => useQuery({
    queryKey: ["key-algorithms"],
    queryFn: async () =>
        (await request<{ key_algorithms: string[] }>("GET", "/api/key-algorithms")).key_algorithms,
    staleTime: Infinity,
});

export const useProvisioners = () => useQuery({
    queryKey: ["provisioners"],
    queryFn: async () => (await request<{ provisioners: Provisioner[] }>("GET", "/api/provisioners")).provisioners,
});

export const useAdmins = () => useQuery({
    queryKey: ["admins"],
    queryFn: async () => (await request<{ admins: Admin[] }>("GET", "/api/admins")).admins,
});

export const useInvitationOptions = () => useQuery({
    queryKey: ["invitation-options"],
    queryFn: () => request<InvitationOptions>("GET", "/api/invitation-options"),
});

export const useIdentityProviders = () => useQuery({
    queryKey: ["identity-providers"],
    queryFn: () => request<{ redirect_uri: string; providers: IdentityProvider[] }>("GET", "/api/identity-providers"),
});

export const useIdentityProviderUsage = (name: string) => useQuery({
    queryKey: ["identity-provider-usage", name],
    queryFn: () => request<IdentityProviderUsage>("GET", `/api/identity-providers/${enc(name)}/usage`),
    // it's what the administrator confirms
    gcTime: 0,
});

/** The result of the test that the browser has just come back from. */
export const useIdentityProviderTest = (enabled: boolean) => useQuery({
    queryKey: ["identity-provider-test"],
    queryFn: () => request<IdentityProviderTest>("GET", "/api/identity-provider-test"),
    enabled,
});

/** Page size of GET /api/accounts. */
export const ACCOUNTS_PER_PAGE = 100;

export const useAccounts = ({search, page}: { search: string; page: number }) => useQuery({
    queryKey: ["accounts", search, page],
    queryFn: () => request<{ count: number; accounts: Account[] }>(
        "GET", `/api/accounts?${new URLSearchParams({search, page_no: String(page)})}`),
    placeholderData: keepPreviousData,
});

/** A mutation that refreshes the given lists once it succeeds. */
function useApiMutation<Variables, Result>(run: (variables: Variables) => Promise<Result>, refresh: string[]) {
    const client = useQueryClient();

    return useMutation({
        mutationFn: run,
        onSuccess: () => {
            for (const key of refresh) {
                void client.invalidateQueries({queryKey: [key]});
            }
        },
    });
}

export const useRevokeCertificate = () => useApiMutation(
    (body: { serial_no: string; reason: string }) => request("POST", "/api/x509/revoke", body),
    ["certificate", "certificates", "admins", "accounts"],
);

export const useCreateInvitation = () => useApiMutation(
    ({blueprint, body}: { blueprint: string; body: InvitationCreate }) =>
        request<CreatedInvitation>("POST", `/api/invitations/${enc(blueprint)}`, body),
    ["invitations", "admins"],
);

export const useDeleteInvitation = () => useApiMutation(
    (id: number) => request<void>("DELETE", `/api/invitations/${id}`),
    // deleting an administrator invitation may remove its identity
    ["invitations", "admins"],
);

export const useSaveBlueprint = () => useApiMutation(
    ({name, isNew, settings}: { name: string; isNew: boolean; settings: BlueprintSettings }) => isNew
        ? request<Blueprint>("POST", "/api/blueprints", {name, ...settings})
        : request<Blueprint>("PUT", `/api/blueprints/${enc(name)}`, settings),
    ["blueprints"],
);

// --- services behind the reverse proxy ---

export const useServices = () => useQuery({
    queryKey: ["services"],
    queryFn: async () => (await request<{ services: Service[] }>("GET", "/api/services")).services,
    // a problem may go away by itself
    refetchInterval: REFRESH_INTERVAL_MS,
});

export const useAccessGroups = () => useQuery({
    queryKey: ["access-groups"],
    queryFn: async () => (await request<{ groups: AccessGroup[] }>("GET", "/api/access-groups")).groups,
});

export const useCertificateServices = (serialNo: string) => useQuery({
    queryKey: ["certificate-services", serialNo],
    queryFn: async () => (await request<{ services: ServiceAccess[] }>("GET", `/api/x509/certs/${enc(serialNo)}/services`)).services,
});

const ACCESS = ["services", "access-groups", "certificate-services", "me"];

export const useSaveService = () => useApiMutation(
    ({name, isNew, settings}: { name: string; isNew: boolean; settings: ServiceSettings }) => isNew
        ? request<Service>("POST", "/api/services", {name, ...settings})
        : request<Service>("PUT", `/api/services/${enc(name)}`, settings),
    ACCESS,
);

export const useDeleteService = () => useApiMutation(
    (name: string) => request<void>("DELETE", `/api/services/${enc(name)}`),
    ACCESS,
);

export const useSaveAccessGroup = () => useApiMutation(
    ({name, isNew, rules}: { name: string; isNew: boolean; rules: AccessRule[] }) => isNew
        ? request<AccessGroup>("POST", "/api/access-groups", {name, rules})
        : request<AccessGroup>("PUT", `/api/access-groups/${enc(name)}`, {rules}),
    ACCESS,
);

export const useDeleteAccessGroup = () => useApiMutation(
    (name: string) => request<void>("DELETE", `/api/access-groups/${enc(name)}`),
    ACCESS,
);

export const useDeleteBlueprint = () => useApiMutation(
    (name: string) => request<void>("DELETE", `/api/blueprints/${enc(name)}`),
    ["blueprints"],
);

export const useCreateProvisioner = () => useApiMutation(
    (body: { name: string; password: string; make_default: boolean }) =>
        request<Provisioner>("POST", "/api/provisioners", body),
    ["provisioners"],
);

export const useDeleteProvisioner = () => useApiMutation(
    (name: string) => request<void>("DELETE", `/api/provisioners/${enc(name)}`),
    ["provisioners"],
);

export const useSetSignIn = () => useApiMutation(
    ({name, allowed}: { name: string; allowed: boolean }) =>
        request<void>("PUT", `/api/provisioners/${enc(name)}/sign-in`, {allowed}),
    ["provisioners", "admins"],
);

export const useSetRole = () => useApiMutation(
    ({identity, role}: { identity: string; role: PanelRole }) =>
        request<void>("PUT", `/api/admins/${enc(identity)}/role`, {role}),
    ["admins", "me"],
);

export const useSaveIdentityProvider = () => useApiMutation(
    ({name, isNew, settings}: {
        name: string; isNew: boolean; settings: IdentityProviderSettings & { client_secret: string | null };
    }) => isNew
        ? request<IdentityProvider>("POST", "/api/identity-providers", {name, ...settings})
        : request<IdentityProvider>("PUT", `/api/identity-providers/${enc(name)}`, settings),
    ["identity-providers", "invitation-options"],
);

export const useDeleteIdentityProvider = () => useApiMutation(
    ({name, revoke}: { name: string; revoke: boolean }) =>
        request<void>("DELETE", `/api/identity-providers/${enc(name)}?revoke_certificates=${revoke}`),
    ["identity-providers", "invitation-options", "blueprints", "invitations", "accounts", "certificates", "certificate", "admins"],
);

/** Returns the address to open. */
export const useTestIdentityProvider = () => useApiMutation(
    async (name: string) =>
        (await request<{ url: string }>("POST", `/api/identity-providers/${enc(name)}/test`)).url,
    [],
);

export const useSetAccountBlocked = () => useApiMutation(
    ({id, blocked}: { id: number; blocked: boolean }) =>
        request<void>("POST", `/api/accounts/${id}/${blocked ? "block" : "unblock"}`),
    ["accounts", "certificate", "certificates", "invitations", "admins"],
);

export const useRemoveAdmin = () => useApiMutation(
    (identity: string) => request<void>("DELETE", `/api/admins/${enc(identity)}`),
    ["admins", "invitations"],
);

// --- Step CA's configuration ---

const STEP_CA = "/api/step-ca";
const provisionerPath = (name: string) => `${STEP_CA}/provisioners/${enc(name)}`;

export const useStepCA = () => useQuery({
    queryKey: ["step-ca"],
    queryFn: () => request<StepCAStatus>("GET", STEP_CA),
});

export const useCRL = () => useQuery({
    queryKey: ["step-ca", "crl"],
    queryFn: () => request<CRLStatus>("GET", `${STEP_CA}/crl`),
});

/** All provisioners of Step CA, not only those registered in TinyPKI. */
export const useStepProvisioners = () => useQuery({
    queryKey: ["provisioners", "step-ca"],
    queryFn: async () =>
        (await request<{ provisioners: StepProvisioner[] }>("GET", `${STEP_CA}/provisioners`)).provisioners,
});

export const useStepProvisioner = (name: string) => useQuery({
    queryKey: ["provisioners", "step-ca", name],
    queryFn: () => request<StepProvisionerDetails>("GET", provisionerPath(name)),
    // it may be changed with Step CLI too
    refetchInterval: REFRESH_INTERVAL_MS,
});

export const useCreateStepProvisioner = () => useApiMutation(
    (body: ProvisionerCreate) => request<StepProvisionerDetails>("POST", `${STEP_CA}/provisioners`, body),
    ["provisioners"],
);

export const useUpdateStepProvisioner = () => useApiMutation(
    ({name, body}: { name: string; body: ProvisionerUpdate }) =>
        request<StepProvisionerDetails>("PUT", provisionerPath(name), body),
    ["provisioners"],
);

export const useDeleteStepProvisioner = () => useApiMutation(
    (name: string) => request<void>("DELETE", provisionerPath(name)),
    ["provisioners"],
);

/** Returns the signing secret of a new webhook. */
export const useSaveWebhook = () => useApiMutation(
    async ({provisioner, name, isNew, settings}: {
        provisioner: string; name: string; isNew: boolean; settings: WebhookSettings;
    }) => {
        const path = `${provisionerPath(provisioner)}/webhooks`;

        if (isNew) {
            return (await request<{ secret: string }>("POST", path, {name, ...settings})).secret;
        }

        await request<void>("PUT", `${path}/${enc(name)}`, settings);
        return null;
    },
    ["provisioners"],
);

export const useDeleteWebhook = () => useApiMutation(
    ({provisioner, name}: { provisioner: string; name: string }) =>
        request<void>("DELETE", `${provisionerPath(provisioner)}/webhooks/${enc(name)}`),
    ["provisioners"],
);

export const useNamePolicy = () => useQuery({
    queryKey: ["name-policy"],
    queryFn: () => request<NamePolicyResponse>("GET", `${STEP_CA}/policy`),
});

export const useSaveNamePolicy = () => useApiMutation(
    (policy: NamePolicy) => request<NamePolicyResponse>("PUT", `${STEP_CA}/policy`, policy),
    ["name-policy"],
);

export const useDeleteNamePolicy = () => useApiMutation(
    () => request<void>("DELETE", `${STEP_CA}/policy`),
    ["name-policy"],
);

export const useStepAdmins = () => useQuery({
    queryKey: ["step-admins"],
    queryFn: async () => (await request<{ admins: StepAdmin[] }>("GET", `${STEP_CA}/admins`)).admins,
});

export type StepAdminChange =
    | { action: "add"; subject: string; provisioner: string; type: StepAdminType }
    | { action: "type"; admin: StepAdmin; type: StepAdminType }
    | { action: "remove"; admin: StepAdmin };

export const useChangeStepAdmin = () => useApiMutation(
    ({change, login}: { change: StepAdminChange; login: SuperAdminLogin }) => {
        if (change.action === "add") {
            const {subject, provisioner, type} = change;
            return request<unknown>("POST", `${STEP_CA}/admins`, {subject, provisioner, type, login});
        }

        const path = `${STEP_CA}/admins/${enc(change.admin.id)}`;
        return change.action === "type"
            ? request<unknown>("POST", `${path}/type`, {type: change.type, login})
            : request<unknown>("POST", `${path}/remove`, {login});
    },
    ["step-admins", "provisioners", "name-policy"],
);
