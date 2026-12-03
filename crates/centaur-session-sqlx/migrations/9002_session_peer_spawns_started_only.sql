-- Peer spawns are now admitted and started in one transaction: the spawn row,
-- the peer's brief and its first execution are written together, under the
-- principal's peer-spawn lock, so a new row always names a real execution.
-- Reservations (`reserved`) and released attempts (`failed`) are no longer
-- written.
--
-- Rows left by the earlier two-step admission are reconciled:
-- - a row whose peer execution does exist (an ambiguous failure after the
--   enqueue, or a start that never recorded its execution) becomes `started`
--   with that execution;
-- - any other `reserved` or `failed` row named no real peer and is removed, so
--   it stops holding a slot or a parent's lifetime allowance;
-- - a `started` row is never removed, even one whose execution cannot be found:
--   it keeps counting against its parent and its key stays refused.
--
-- Data only: the schema is unchanged, so the previous release's queries still
-- run against it. (Its migrator refuses to start while this migration is
-- recorded as applied; the PR describes the rollback.)
update session_peer_spawns spawn
set state = 'started',
    execution_id = execution.execution_id,
    error = null,
    updated_at = now()
from session_executions execution
where (spawn.state <> 'started' or spawn.execution_id is null)
  and execution.thread_key = spawn.child_thread_key
  and execution.idempotency_key = 'peer-spawn';

delete from session_peer_spawns
where state <> 'started';
