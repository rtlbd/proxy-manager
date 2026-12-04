import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";

export interface Cert {
  id: number;
  domain: string;
  expires_at: number;
}

export interface CreateCertReq {
  domain: string;
  email: string;
  provider_id?: number;
}

export function useCertificates() {
  const queryClient = useQueryClient();

  const query = useQuery({
    queryKey: ["certs"],
    queryFn: async () => {
      return (await api.request("/certs")) as Cert[];
    },
  });

  const createMutation = useMutation({
    mutationFn: async (data: CreateCertReq) => {
      return api.request("/certs", {
        method: "POST",
        body: JSON.stringify(data),
      });
    },
    onSuccess: () => {
      // Certificate issuance runs as an async background job, so it may not show up immediately.
      // Show the user a "requested" notice and have them refresh later, or consider polling.
      // For now, just invalidate the query.
      queryClient.invalidateQueries({ queryKey: ["certs"] });
    },
  });

  return {
    certs: query.data || [],
    isLoading: query.isLoading,
    isError: query.isError,
    requestCert: createMutation.mutateAsync,
  };
}
