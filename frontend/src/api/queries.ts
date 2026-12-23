import {keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {request} from "./client";
import type {
    Admin, Blueprint, BlueprintSettings, Certificate, CertificateList, CreatedInvitation, IndexStatus, Invitation,
    InvitationCreate, Me, Provisioner,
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
    queryFn: () => request<Certificate>("GET", `/api/x509/certs/${enc(serialNo)}`),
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
    ["certificate", "certificates", "admins"],
);

export const useCreateInvitation = () => useApiMutation(
    ({blueprint, body}: { blueprint: string; body: InvitationCreate }) =>
        request<CreatedInvitation>("POST", `/api/invitations/${enc(blueprint)}`, body),
    ["invitations", "admins"],
);

export const useDeleteInvitation = () => useApiMutation(
    (id: number) => request<void>("DELETE", `/api/invitations/${id}`),
    ["invitations"],
);

export const useSaveBlueprint = () => useApiMutation(
    ({name, isNew, settings}: { name: string; isNew: boolean; settings: BlueprintSettings }) => isNew
        ? request<Blueprint>("POST", "/api/blueprints", {name, ...settings})
        : request<Blueprint>("PUT", `/api/blueprints/${enc(name)}`, settings),
    ["blueprints"],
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

export const useRemoveAdmin = () => useApiMutation(
    (identity: string) => request<void>("DELETE", `/api/admins/${enc(identity)}`),
    ["admins"],
);
