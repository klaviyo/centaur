-- Peer spawns are now admitted and started in one transaction: the spawn row
-- and the peer's first execution are written together, under the principal's
-- peer-spawn lock, so every row names a real execution. Reservations
-- (`reserved`) and released attempts (`failed`) are no longer written.
--
-- Rows left by the earlier two-step admission are reconciled:
-- - a reservation or failed attempt whose peer execution does exist (an
--   ambiguous failure after the enqueue) becomes `started` with that execution;
-- - any other `reserved` or `failed` row named no real peer and is removed, so it
--   stops holding a slot or a parent's lifetime allowance.
--
-- The columns are kept, so the previous release can still run against this
-- schema if it is rolled back.
update session_peer_spawns spawn
set state = 'started',
    execution_id = execution.execution_id,
    error = null,
    updated_at = now()
from session_executions execution
where spawn.state <> 'started'
  and execution.thread_key = spawn.child_thread_key
  and execution.idempotency_key = 'peer-spawn';

delete from session_peer_spawns
where state <> 'started' or execution_id is null;

alter table session_peer_spawns
    alter column state set default 'started';

-- The active-peer count looks up live executions per peer thread.
create index if not exists session_executions_live_thread_idx
    on session_executions (thread_key)
    where status in ('queued', 'running');
