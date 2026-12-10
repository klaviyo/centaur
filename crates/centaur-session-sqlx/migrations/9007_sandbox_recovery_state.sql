-- Durable conversation continuity and crash-recovery state per session, plus
-- monotonic insertion sequence for session_messages so transcript recovery
-- never relies on transaction-level now() + random UUID tie-breaking.

alter table sessions
    add column if not exists continuity_sandbox_id text,
    add column if not exists continuity_instance_id text,
    add column if not exists continuity_epoch_at timestamptz not null default now(),
    add column if not exists continuity_has_history boolean not null default false,
    add column if not exists sandbox_recovery_failures integer not null default 0;

-- Preserve history eligibility for sessions created before this migration.
update sessions
set continuity_epoch_at = created_at,
    continuity_sandbox_id = sandbox_id,
    continuity_has_history = exists (
        select 1
        from session_executions e
        where e.thread_key = sessions.thread_key
    )
where continuity_epoch_at > created_at;

alter table session_messages
    add column if not exists seq bigint generated always as identity;

create index if not exists session_messages_thread_seq_idx
    on session_messages (thread_key, created_at desc, seq desc);
