-- Peer spawns: sessions that a sandboxed turn starts for its own principal
-- (`sessions.spawn_peer`). One row per admitted request, keyed by the parent
-- session and the caller's idempotency key, so a replay finds the same peer.
--
-- The row is written in `reserved` before the peer session exists, inside a
-- transaction that holds the principal's peer-spawn advisory lock and checks
-- the limits. It becomes `started` once the peer's first execution is
-- enqueued, or `failed` when creating the peer fails, which releases its
-- reservation. A peer occupies a concurrency slot while it has a queued or
-- running execution, or while a fresh reservation is still being carried out;
-- finishing, failing or cancelling the peer's execution frees the slot without
-- any write here.
create table if not exists session_peer_spawns (
    id bigserial primary key,
    principal text not null,
    parent_thread_key text not null,
    child_thread_key text not null,
    idempotency_key text not null,
    request_digest text not null,
    state text not null,
    execution_id text,
    error text,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint session_peer_spawns_state_supported
        check (state in ('reserved', 'started', 'failed')),
    constraint session_peer_spawns_idempotency_key_len
        check (octet_length(idempotency_key) between 1 and 200),
    constraint session_peer_spawns_parent_idempotency_key
        unique (parent_thread_key, idempotency_key),
    constraint session_peer_spawns_child_thread_key unique (child_thread_key)
);

create index if not exists session_peer_spawns_principal_idx
    on session_peer_spawns (principal);

create index if not exists session_peer_spawns_parent_idx
    on session_peer_spawns (parent_thread_key);
