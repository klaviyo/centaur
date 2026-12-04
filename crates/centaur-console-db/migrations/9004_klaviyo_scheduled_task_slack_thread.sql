-- Whether a channel task's run first posts a top-level message and then runs
-- in that Slack thread, so the agent can coordinate there (for example as a
-- swarm board root). Only Slack channel tasks may enable it; off by default.
ALTER TABLE public.scheduled_tasks
    ADD COLUMN IF NOT EXISTS slack_thread boolean DEFAULT false NOT NULL;

ALTER TABLE public.scheduled_tasks
    DROP CONSTRAINT IF EXISTS scheduled_tasks_slack_thread_channel_only,
    ADD CONSTRAINT scheduled_tasks_slack_thread_channel_only
        CHECK (NOT slack_thread OR principal_id IS NOT NULL);
