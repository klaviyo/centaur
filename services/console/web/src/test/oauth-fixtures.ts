import type { OauthGrant } from "@/lib/oauth-grants";

/** A session OAuth grant payload as the Console API returns it. */
export function oauthGrant(overrides: Partial<OauthGrant> = {}): OauthGrant {
  return {
    id: "mog_read",
    client: { id: "moc_reader", name: "Session Reader", registration_source: "admin", disabled: false },
    user: { id: "usr_operator", email: "operator@example.test" },
    scopes: ["sessions:read"],
    resource: "https://console.example.test/api/v1/sessions",
    high_privilege: false,
    live: true,
    created_at: "2026-11-01T10:00:00Z",
    last_used_at: null,
    expires_at: null,
    revoked_at: null,
    revoked_reason: null,
    ...overrides,
  };
}
