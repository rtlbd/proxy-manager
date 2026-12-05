import i18n from "@/i18n";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { toast } from "sonner";

export interface AccessList {
  id: number;
  name: string;
  clients: AccessListClient[];
  ips: AccessListIp[];
}

export interface AccessListClient {
  username: string;
  // password_hash is not sent to frontend
}

export interface AccessListIp {
  ip: string;
  action: "allow" | "deny";
}

export function useAccessLists() {
  return useQuery<AccessList[]>({
    queryKey: ["accessLists"],
    queryFn: () => api.request("/access-lists"),
  });
}

/** Looks up the name of an access list, for tables. */
export function useAccessListName() {
  const { data: lists } = useAccessLists();
  return (id: number | null) => (id === null ? null : lists?.find(l => l.id === id)?.name ?? `#${id}`);
}

export function useAddAccessList() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (name: string) => 
      api.request("/access-lists", { method: "POST", body: JSON.stringify({ name }) }),
    onSuccess: () => {
      toast.success(i18n.t("messages.accessListCreated"));
      queryClient.invalidateQueries({ queryKey: ["accessLists"] });
    },
    onError: () => toast.error(i18n.t("messages.accessListCreateFailed")),
  });
}

export function useDeleteAccessList() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => 
      api.request(`/access-lists/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success(i18n.t("messages.accessListDeleted"));
      queryClient.invalidateQueries({ queryKey: ["accessLists"] });
    },
    onError: () => toast.error(i18n.t("messages.accessListDeleteFailed")),
  });
}

export function useAddClient() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, client }: { id: number, client: {username: string, password: string} }) => 
      api.request(`/access-lists/${id}/clients`, { method: "POST", body: JSON.stringify(client) }),
    onSuccess: () => {
      toast.success(i18n.t("messages.clientAdded"));
      queryClient.invalidateQueries({ queryKey: ["accessLists"] });
    },
    onError: () => toast.error(i18n.t("messages.clientAddFailed")),
  });
}

export function useRemoveClient() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, username }: { id: number, username: string }) => 
      api.request(`/access-lists/${id}/clients/${username}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success(i18n.t("messages.clientRemoved"));
      queryClient.invalidateQueries({ queryKey: ["accessLists"] });
    },
    onError: () => toast.error(i18n.t("messages.clientRemoveFailed")),
  });
}

export function useAddIp() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ipRule }: { id: number, ipRule: AccessListIp }) => 
      api.request(`/access-lists/${id}/ips`, { method: "POST", body: JSON.stringify(ipRule) }),
    onSuccess: () => {
      toast.success(i18n.t("messages.ipRuleAdded"));
      queryClient.invalidateQueries({ queryKey: ["accessLists"] });
    },
    onError: () => toast.error(i18n.t("messages.ipRuleAddFailed")),
  });
}

export function useRemoveIp() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ip }: { id: number, ip: string }) => 
      api.request(`/access-lists/${id}/ips/${encodeURIComponent(ip)}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success(i18n.t("messages.ipRuleRemoved"));
      queryClient.invalidateQueries({ queryKey: ["accessLists"] });
    },
    onError: () => toast.error(i18n.t("messages.ipRuleRemoveFailed")),
  });
}
