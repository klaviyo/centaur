// Session OAuth: a grant is one user's consent for one OAuth client (an MCP
// client or an admin-registered connected app) to act for them. The user page
// (connected apps) and the admin pages share this payload and its wording.

export type OauthRegistrationSource = "dynamic" | "admin";

export interface OauthGrant {
  id: string;
  client: { id: string; name: string; registration_source: OauthRegistrationSource; disabled: boolean };
  user: { id: string; email: string };
  scopes: string[];
  resource: string;
  /** True when the scopes include sessions:write. */
  high_privilege: boolean;
  live: boolean;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  revoked_reason: string | null;
}

export interface OauthGrantList {
  data: OauthGrant[];
  meta: { total: number };
}

const SCOPE_LABELS: Record<string, string> = {
  "mcp:tools": "Use Centaur tools through MCP",
  "sessions:read": "Read your sessions and their live events",
  "sessions:write": "Start and run your sessions, send messages, interrupt turns, and release sandboxes",
};

/** Plain-language description of an OAuth scope; unknown scopes show as-is. */
export function scopeLabel(scope: string): string {
  return SCOPE_LABELS[scope] ?? scope;
}

/** "live", "revoked", or "expired", for admin status columns. */
export function grantStatus(grant: Pick<OauthGrant, "live" | "revoked_at">): "live" | "revoked" | "expired" {
  if (grant.live) return "live";
  return grant.revoked_at ? "revoked" : "expired";
}
