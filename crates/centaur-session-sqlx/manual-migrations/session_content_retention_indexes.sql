-- Run separately from application startup, outside a transaction.
-- If an earlier build failed, drop or repair the invalid index before retrying.
create index concurrently session_events_content_created_at_idx
    on session_events (created_at)
    where event_type not in (
        'session.execution_started',
        'session.execution_completed',
        'session.execution_cancelled',
        'session.execution_adopted',
        'session.execution_adoption_deferred',
        'session.first_token',
        'session.harness_switched',
        'session.persona_resolved',
        'session.sandbox_ready',
        'session.sandbox_paused',
        'session.sandbox_resumed',
        'session.sandbox_released',
        'session.warm_sandbox_claimed',
        'session.workflow_sandbox_stopped',
        'session.stdout_eof',
        'session.stdout_owner_released',
        'session.stdout_pump_reattached',
        'session.stdout_pump_recovered',
        'session.stdout_stalled',
        'session.steering_delivered',
        'session.interrupt_delivered'
    )
    or (event_type = 'session.execution_completed' and payload ? 'result_text')
    or (event_type = 'session.interrupt_delivered' and payload ? 'reason');

create index concurrently session_messages_created_at_idx
    on session_messages (created_at);

create index concurrently session_executions_content_completed_at_idx
    on session_executions (completed_at)
    where request <> '{}'::jsonb or error is not null;
