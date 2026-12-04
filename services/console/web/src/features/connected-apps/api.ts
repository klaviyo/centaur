// The signed-in user's session OAuth grants: apps they authorized to act for
// them. Any active Console user may list and revoke their own.
import { useQuery, type QueryClient } from "@tanstack/react-query";

import { api } from "@/lib/api";
import type { OauthGrantList } from "@/lib/oauth-grants";
import { createQueryKeys } from "@/lib/query-keys";

export const connectedAppsKeys = createQueryKeys("connected-apps");

const grantsBase = "/api/v1/console/oauth_grants";
const grantsKey = connectedAppsKeys.list({ resource: "oauth_grants" });

export function useMyOauthGrants() {
  return useQuery({
    queryKey: grantsKey,
    queryFn: ({ signal }) => api.get<OauthGrantList>(grantsBase, undefined, signal),
    select: (body) => body.data,
  });
}

export async function revokeMyOauthGrant(queryClient: QueryClient, id: string) {
  await api.delete(`${grantsBase}/${id}`);
  await queryClient.invalidateQueries({ queryKey: grantsKey });
}
