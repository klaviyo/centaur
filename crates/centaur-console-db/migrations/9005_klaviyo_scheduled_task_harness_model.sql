-- Optional per-task harness and model overrides forwarded to console_workflow.
-- NULL leaves the deployment's default harness/model in place.
ALTER TABLE public.scheduled_tasks
    ADD COLUMN IF NOT EXISTS harness_type text,
    ADD COLUMN IF NOT EXISTS model text;

ALTER TABLE public.scheduled_tasks
    DROP CONSTRAINT IF EXISTS scheduled_tasks_harness_type_valid,
    ADD CONSTRAINT scheduled_tasks_harness_type_valid
        CHECK (
            harness_type IS NULL
            OR harness_type IN ('codex', 'amp', 'claudecode', 'nanocode', 'hermes', 'pi', 'omp')
        );

ALTER TABLE public.scheduled_tasks
    DROP CONSTRAINT IF EXISTS scheduled_tasks_model_nonblank,
    ADD CONSTRAINT scheduled_tasks_model_nonblank
        CHECK (model IS NULL OR length(btrim(model)) > 0);
