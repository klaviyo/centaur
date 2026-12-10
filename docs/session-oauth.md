# Session OAuth

Session OAuth lets a Console user connect an app, such as a desktop bridge, to
their own Centaur sessions. The app gets a short-lived access token for the
api-rs session API that acts as the user's console-user principal, and only on
sessions in that user's namespace. It reuses Console's OAuth authorization
server (`/mcp/oauth/*`) with a second resource and two new scopes.

It is off by default. Turn it on with `CENTAUR_SESSION_OAUTH_ENABLED=true` on
api-rs, after an admin has registered the client.

## Scopes and resource

| Scope | Grants |
| --- | --- |
| `sessions:read` | `GET`/`HEAD /api/session/{key}` and `/api/session/{key}/events` |
| `sessions:write` | also `POST /api/session/{key}` (create or get), `/messages`, `/execute`, `/interrupt`, `/pause`, and `DELETE /api/session/{key}/sandbox` |

`POST /api/session/{key}/pause` suspends an idle sandbox and tears down its
egress proxy (`paused: true` indicates suspension was applied; backing pod
termination completes asynchronously, and workflow-owned sessions return `409`).
Preserving workspace files and native conversation state across pause requires
`sandbox.stateVolume.enabled: true` (native resume is supported for Codex,
Claude Code, Pi, and OMP; without a state volume or for other harnesses such as
Amp and Hermes, recent durable conversation is recovered via transcript
fallback). These scopes are limited to the session routes above; no scope
reaches sandbox drain, workflows, Slack, the Console API, or `/mcp`.

The resource (the access token audience) is
`CENTAUR_MCP_PUBLIC_URL` with `/mcp` replaced by `/api/session`, for example
`https://api.example.test/api/session`. api-rs serves its RFC 9728 metadata at
`/.well-known/oauth-protected-resource/api/session` while the feature is on.

## Registering a client

Session scopes are high privilege, so dynamic client registration cannot grant
them: `POST /mcp/oauth/register` still creates only public `mcp:tools` clients.
An admin registers a session client in the Console under **Control > OAuth
Clients** (`/console/mcp_oauth_clients`):

- **Redirect URIs** are matched exactly. Each must be an absolute `https://`
  URL with no fragment, userinfo, or wildcard. Loopback `http` is not allowed.
- **Scopes** are `sessions:read`, `sessions:write`, or both.
- The client authenticates at the token and revocation endpoints with
  `client_secret_basic`. The secret (`mcpcs_…`) is shown once, at creation and
  after each rotation, and stored only as a SHA-256 digest.

The database enforces the same rule: a `mcp_oauth_clients` row may hold a
session scope only when it is `client_secret_basic` and `registration_source =
'admin'`, and a public client never has a secret digest.

## The flow

1. The app sends the user to `GET /mcp/oauth/authorize` on the Console host
   with `response_type=code`, its `client_id`, a registered `redirect_uri`,
   `scope=sessions:read sessions:write` (session scopes only, never mixed with
   `mcp:tools`), `resource=<session resource>` exactly, and an S256 PKCE
   challenge. Every requested scope must be one the client is registered for;
   an omitted `scope` means the client's registered scopes, so a client
   registered only for `sessions:*` can never obtain `mcp:tools`.
2. The user must be signed in to the Console **with SSO**. A password session,
   or a cookie issued before the sign-in method was recorded, sees a "Single
   sign-on required" page. `CENTAUR_SESSION_OAUTH_REQUIRE_SSO=false` lifts this
   for deployments without SSO.
3. The consent page lists what the app may do in plain language. For
   `sessions:write` it shows a high-privilege warning (`role="alert"`) and a
   required checkbox; approving without ticking it is a `422`.
4. The app exchanges the code at `POST /mcp/oauth/token` with HTTP Basic
   client authentication and the PKCE verifier. A missing or wrong secret is
   `401 invalid_client` with `WWW-Authenticate: Basic`. The exchange locks the
   client and user rows and re-checks them: a code whose client was disabled,
   or whose redirect URI or scopes the client no longer has, is refused, and so
   is a user disabled in the meantime. Editing a client's redirect URIs or
   scopes also spends its pending codes.
5. The response carries a 15-minute access token and a refresh token. The
   access token is an HS256 JWT with `aud` (exactly the session resource),
   `sub` (`usr_…`), `principal_id` (`prn_…`), `client_id` (`moc_…`), and `gid`
   (`mog_…`, the grant).

The token and revocation endpoints answer on both the public Console host and
internal hosts, so an in-cluster service can refresh without leaving the
cluster. The authorize page is public-host only.

## Grants, rotation, and replay

Each code exchange creates a grant (`mcp_oauth_grants`), the family of refresh
tokens one consent produces.

- **Rotation.** Every refresh returns a new refresh token and revokes the one
  presented, in one transaction.
- **Replay detection.** Presenting a refresh token that was already rotated
  revokes the whole grant (`revoked_reason = replay`), including the token
  issued in its place, logs a warning, and answers `invalid_grant`. Two
  concurrent refreshes with the same token count as a replay: one succeeds,
  then both clients lose the grant. A client must serialize its refreshes.
- **Lifetimes.** A session refresh token dies after 14 days without a refresh
  (`CENTAUR_SESSION_OAUTH_REFRESH_IDLE_SECONDS`). The grant ends 30 days after
  consent however often it refreshes (`CENTAUR_SESSION_OAUTH_GRANT_MAX_SECONDS`).
  Access tokens live 15 minutes (`CENTAUR_SESSION_OAUTH_ACCESS_TOKEN_TTL_SECONDS`)
  and never outlive the grant: `exp` is `min(now + ttl, grant expires_at)` at
  signing time. `mcp:tools` grants keep their existing lifetimes, and only they
  read `CENTAUR_MCP_ACCESS_TOKEN_TTL_SECONDS`.

## Revocation

A grant stops working, and every access token from it is refused on the next
request, when any of these happens:

| Event | `revoked_reason` |
| --- | --- |
| The user revokes it in **Connected Apps** (`/console/connected_apps`) | `user` |
| An admin revokes it (Users page, OAuth grants tab, or the client page) | `admin` |
| The client calls `POST /mcp/oauth/revoke` (RFC 7009) with the refresh or access token | `client` |
| A rotated refresh token is replayed | `replay` |
| The client is disabled, or deleted | `client_disabled`, `client_deleted` |
| The client's redirect URIs or scopes are edited | `redirect_uris_changed`, `scopes_changed` |
| The user is disabled | `account_disabled` |

The revocation endpoint answers `200 {}` with `Cache-Control: no-store` for any
token, known or not, and revokes only grants issued to the authenticated
client. Rotating a client secret does not revoke grants.

Revocation also ends the work the grant started. Every `/execute` a session
token makes is tagged with its grant (`oauth_grant_id` in the execution
metadata); once a revocation commits, each queued or running execution of that
grant fails with a `session.execution_failed` event (`reason:
access_revoked`) and its session's sandbox is released. This is best effort: a
failure is logged and never undoes or fails the revocation.

The same applies to `/mcp`: an `/mcp` access token that names a grant (`gid`)
is admitted only while that grant is live, its user active, and its client
enabled, so revoking it blocks the token at once. Tokens issued before grants
existed carry no `gid` and keep their signature-and-expiry check.

## How api-rs enforces it

For every request with a session token, api-rs:

1. refuses it while `CENTAUR_SESSION_OAUTH_ENABLED` is off;
2. verifies the HS256 signature, issuer (`CENTAUR_CONSOLE_PUBLIC_URL`), expiry,
   and that `aud` is one JSON string equal to the session resource byte for
   byte (an array or a normalized match is refused, so an MCP token is never a
   session token);
3. checks the grant live in the Console database: not revoked or past its cap,
   for this user, client, and principal; the user active; the client enabled,
   admin-registered, and confidential;
4. allows only the routes in the scope table above, only for thread keys
   `user:<principal oid>:<rest>`, and only for a session whose persisted
   `iron_control_principal` is exactly that principal. An existing session
   without an owner, or owned by anyone else, is refused even inside the
   namespace;
5. on create, rejects a `principal` in the body, binds the session to the
   token's principal, never restarts an existing session onto another harness,
   and nests caller metadata under `user_metadata` beside `console_user_id`,
   `oauth_client_id`, and `oauth_grant_id`;
6. on `/execute`, caps `max_duration_ms` at
   `CENTAUR_SESSION_OAUTH_MAX_EXECUTION_DURATION_MS` (one hour by default),
   using the cap when none is given, and caps `idle_timeout_ms` the same way.

An open event stream is cut exactly at the access token's expiry, and within
15 seconds of the grant being revoked, with a final `session.stream_error`
event whose `error` is `token_expired` or `access_revoked`. The expiry is kept
to sub-second precision. A recheck that fails (for example, the database is
unreachable) also ends the stream with `access_revoked`: it fails closed. The
client refreshes its token and reconnects with `after_event_id`. API client
streams follow the same rule.

## Configuration

| Variable | Default | Effect |
| --- | --- | --- |
| `CENTAUR_SESSION_OAUTH_ENABLED` | `false` | The kill switch. Off, Console refuses session-scope authorize and token requests and api-rs refuses session tokens. Revocation keeps working. |
| `CENTAUR_SESSION_OAUTH_REQUIRE_SSO` | `true` | Consent needs an SSO-signed-in Console session. |
| `CENTAUR_SESSION_OAUTH_REFRESH_IDLE_SECONDS` | `1209600` (14 days) | Refresh-token idle lifetime. |
| `CENTAUR_SESSION_OAUTH_GRANT_MAX_SECONDS` | `2592000` (30 days) | Grant absolute lifetime. |
| `CENTAUR_SESSION_OAUTH_ACCESS_TOKEN_TTL_SECONDS` | `900` | Access-token lifetime. |
| `CENTAUR_SESSION_OAUTH_MAX_EXECUTION_DURATION_MS` | `3600000` (1 hour) | The longest a session-token `/execute` turn may run; longer requests are capped. |
| `CENTAUR_MCP_PUBLIC_URL` | none | Required; the session resource is derived from it. |

## Rolling out

Migration `9003` keeps `mcp_oauth_refresh_tokens.mcp_oauth_grant_id`
nullable, so api-rs pods still on the previous release keep issuing and
rotating `mcp:tools` refresh tokens during a rolling deploy. The new release
always sets it and adopts a token that arrives without one into its own grant
on first use. A follow-up migration enforces `NOT NULL` once no older pod
remains.

## Turning it off in an incident

Set `CENTAUR_SESSION_OAUTH_ENABLED=false` and restart api-rs. Every session
token is refused at once and open streams end within 15 seconds. To revoke
specific access instead, disable the client (revokes all of its grants) or the
user, or revoke individual grants from the admin grants list.
