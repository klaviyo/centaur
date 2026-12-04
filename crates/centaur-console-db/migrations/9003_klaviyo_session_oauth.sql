-- Per-user delegated Console OAuth for the api-rs session API.
--
-- 1. `mcp_oauth_clients` learns confidential clients: an admin-registered
--    client authenticates at the token endpoint with HTTP Basic, and only such
--    a client may hold the high-privilege `sessions:*` scopes. Dynamic client
--    registration keeps creating public (`none`) `mcp:tools` clients.
-- 2. `mcp_oauth_grants` is the refresh-token family a consent creates. Every
--    refresh token belongs to one grant; rotating a token keeps the grant, a
--    replayed (already rotated) token revokes the whole grant, and the grant's
--    `expires_at` caps how long rotation may extend it.
--
-- Rolling upgrades: `mcp_oauth_refresh_tokens.mcp_oauth_grant_id` stays
-- nullable here. api-rs pods still on the previous release insert refresh
-- tokens without it while this release rolls out, and a NOT NULL column would
-- fail their existing MCP OAuth flows. The current code always sets it, adopts
-- a token that arrives without one into a fresh grant on first use, and a
-- follow-up migration enforces NOT NULL once no older pod remains.

ALTER TABLE mcp_oauth_clients
    ADD COLUMN IF NOT EXISTS token_endpoint_auth_method character varying DEFAULT 'none' NOT NULL,
    ADD COLUMN IF NOT EXISTS client_secret_digest character varying,
    ADD COLUMN IF NOT EXISTS secret_rotated_at timestamp(6) without time zone,
    ADD COLUMN IF NOT EXISTS registration_source character varying DEFAULT 'dynamic' NOT NULL,
    ADD COLUMN IF NOT EXISTS created_by_id bigint REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS disabled_at timestamp(6) without time zone;

-- No dynamically registered client may keep a session scope: only an admin
-- confidential client can be granted one from here on.
UPDATE mcp_oauth_clients
SET scopes = scopes - 'sessions:read' - 'sessions:write', updated_at = now()
WHERE scopes ?| ARRAY['sessions:read', 'sessions:write']
  AND NOT (token_endpoint_auth_method = 'client_secret_basic' AND registration_source = 'admin');

ALTER TABLE mcp_oauth_clients
    DROP CONSTRAINT IF EXISTS mcp_oauth_clients_token_endpoint_auth_method_check,
    ADD CONSTRAINT mcp_oauth_clients_token_endpoint_auth_method_check
        CHECK (token_endpoint_auth_method IN ('none', 'client_secret_basic')),
    DROP CONSTRAINT IF EXISTS mcp_oauth_clients_registration_source_check,
    ADD CONSTRAINT mcp_oauth_clients_registration_source_check
        CHECK (registration_source IN ('dynamic', 'admin')),
    -- A public client has no secret and a confidential client always has one.
    DROP CONSTRAINT IF EXISTS mcp_oauth_clients_secret_matches_auth_method,
    ADD CONSTRAINT mcp_oauth_clients_secret_matches_auth_method
        CHECK ((token_endpoint_auth_method = 'none') = (client_secret_digest IS NULL)),
    -- Session scopes are reserved for admin-registered confidential clients.
    DROP CONSTRAINT IF EXISTS mcp_oauth_clients_session_scopes_require_admin_confidential,
    ADD CONSTRAINT mcp_oauth_clients_session_scopes_require_admin_confidential
        CHECK (
            NOT (scopes ?| ARRAY['sessions:read', 'sessions:write'])
            OR (token_endpoint_auth_method = 'client_secret_basic' AND registration_source = 'admin')
        );

CREATE TABLE IF NOT EXISTS mcp_oauth_grants (
    id bigserial PRIMARY KEY,
    mcp_oauth_client_id bigint NOT NULL REFERENCES mcp_oauth_clients(id) ON DELETE CASCADE,
    user_id bigint NOT NULL REFERENCES users(id),
    principal_id bigint NOT NULL REFERENCES principals(id),
    resource character varying NOT NULL,
    scopes jsonb DEFAULT '[]'::jsonb NOT NULL,
    -- The absolute cap: no refresh token of this grant outlives it. NULL keeps
    -- the uncapped lifetime `mcp:tools` grants had before grants existed.
    expires_at timestamp(6) without time zone,
    last_used_at timestamp(6) without time zone,
    revoked_at timestamp(6) without time zone,
    revoked_reason character varying,
    revoked_by_id bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT mcp_oauth_grants_revocation_complete
        CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
    CONSTRAINT mcp_oauth_grants_revoked_reason_check
        CHECK (revoked_reason IS NULL OR revoked_reason IN (
            'user', 'admin', 'replay', 'client_disabled', 'client_deleted',
            'account_disabled', 'redirect_uris_changed', 'scopes_changed', 'client', 'legacy'
        ))
);

CREATE INDEX IF NOT EXISTS index_mcp_oauth_grants_on_user_id ON mcp_oauth_grants (user_id);
CREATE INDEX IF NOT EXISTS index_mcp_oauth_grants_on_mcp_oauth_client_id
    ON mcp_oauth_grants (mcp_oauth_client_id);
CREATE INDEX IF NOT EXISTS index_mcp_oauth_grants_live
    ON mcp_oauth_grants (user_id, mcp_oauth_client_id) WHERE revoked_at IS NULL;

ALTER TABLE mcp_oauth_refresh_tokens
    ADD COLUMN IF NOT EXISTS mcp_oauth_grant_id bigint,
    ADD COLUMN IF NOT EXISTS replaced_by_id bigint,
    ADD COLUMN IF NOT EXISTS revoked_reason character varying;

-- Existing refresh tokens carry no lineage, so each becomes its own grant. The
-- grant reuses the token's id, which keeps the backfill a pair of set-style
-- statements; the sequence then moves past them.
INSERT INTO mcp_oauth_grants (
    id, mcp_oauth_client_id, user_id, principal_id, resource, scopes, expires_at,
    last_used_at, revoked_at, revoked_reason, created_at, updated_at
)
SELECT
    t.id, t.mcp_oauth_client_id, t.user_id, t.principal_id, t.resource, t.scopes, NULL,
    t.last_used_at, t.revoked_at, CASE WHEN t.revoked_at IS NULL THEN NULL ELSE 'legacy' END,
    t.created_at, t.updated_at
FROM mcp_oauth_refresh_tokens t
WHERE t.mcp_oauth_grant_id IS NULL
ON CONFLICT (id) DO NOTHING;

UPDATE mcp_oauth_refresh_tokens
SET mcp_oauth_grant_id = id,
    revoked_reason = CASE WHEN revoked_at IS NULL THEN revoked_reason ELSE COALESCE(revoked_reason, 'legacy') END
WHERE mcp_oauth_grant_id IS NULL;

SELECT setval(
    pg_get_serial_sequence('mcp_oauth_grants', 'id'),
    GREATEST(
        (SELECT COALESCE(MAX(id), 0) FROM mcp_oauth_grants),
        (SELECT COALESCE(MAX(id), 0) FROM mcp_oauth_refresh_tokens),
        1
    )
);

-- A backfilled grant that names a session scope through a client that may no
-- longer hold one is dead on arrival; record that instead of leaving it live.
UPDATE mcp_oauth_grants g
SET revoked_at = now(), revoked_reason = 'legacy', updated_at = now()
FROM mcp_oauth_clients c
WHERE c.id = g.mcp_oauth_client_id
  AND g.revoked_at IS NULL
  AND g.scopes ?| ARRAY['sessions:read', 'sessions:write']
  AND NOT (c.token_endpoint_auth_method = 'client_secret_basic' AND c.registration_source = 'admin');

UPDATE mcp_oauth_refresh_tokens t
SET revoked_at = now(), revoked_reason = 'grant_revoked', updated_at = now()
FROM mcp_oauth_grants g
WHERE g.id = t.mcp_oauth_grant_id AND g.revoked_at IS NOT NULL AND t.revoked_at IS NULL;

ALTER TABLE mcp_oauth_refresh_tokens
    DROP CONSTRAINT IF EXISTS mcp_oauth_refresh_tokens_grant_fk,
    ADD CONSTRAINT mcp_oauth_refresh_tokens_grant_fk
        FOREIGN KEY (mcp_oauth_grant_id) REFERENCES mcp_oauth_grants(id) ON DELETE CASCADE,
    DROP CONSTRAINT IF EXISTS mcp_oauth_refresh_tokens_replaced_by_fk,
    ADD CONSTRAINT mcp_oauth_refresh_tokens_replaced_by_fk
        FOREIGN KEY (replaced_by_id) REFERENCES mcp_oauth_refresh_tokens(id) ON DELETE SET NULL,
    DROP CONSTRAINT IF EXISTS mcp_oauth_refresh_tokens_revoked_reason_check,
    ADD CONSTRAINT mcp_oauth_refresh_tokens_revoked_reason_check
        CHECK (revoked_reason IS NULL OR revoked_reason IN (
            'rotated', 'grant_revoked', 'replay', 'user', 'admin', 'client_disabled',
            'client_deleted', 'account_disabled', 'redirect_uris_changed', 'scopes_changed', 'client',
            'legacy'
        ));

CREATE INDEX IF NOT EXISTS index_mcp_oauth_refresh_tokens_on_mcp_oauth_grant_id
    ON mcp_oauth_refresh_tokens (mcp_oauth_grant_id);
