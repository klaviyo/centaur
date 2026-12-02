-- Per-principal controls for `sessions.spawn_peer`: whether the principal's
-- sandboxes may start peer sessions, how many of its peers may be active at
-- once (across all of its parent sessions), and how many peers one parent
-- session may create in its lifetime. Disabled by default; the limits are the
-- values the Console pre-fills when an operator enables spawning.
ALTER TABLE principals
    ADD COLUMN IF NOT EXISTS sandbox_peer_spawns_enabled boolean DEFAULT false NOT NULL,
    ADD COLUMN IF NOT EXISTS sandbox_peer_spawns_max_active integer DEFAULT 4 NOT NULL,
    ADD COLUMN IF NOT EXISTS sandbox_peer_spawns_max_per_parent integer DEFAULT 10 NOT NULL;

ALTER TABLE principals
    DROP CONSTRAINT IF EXISTS principals_sandbox_peer_spawns_max_active_range,
    ADD CONSTRAINT principals_sandbox_peer_spawns_max_active_range
        CHECK (sandbox_peer_spawns_max_active BETWEEN 1 AND 100),
    DROP CONSTRAINT IF EXISTS principals_sandbox_peer_spawns_max_per_parent_range,
    ADD CONSTRAINT principals_sandbox_peer_spawns_max_per_parent_range
        CHECK (sandbox_peer_spawns_max_per_parent BETWEEN 1 AND 1000);
