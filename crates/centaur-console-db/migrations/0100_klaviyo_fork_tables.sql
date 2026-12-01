-- Klaviyo fork: tables the fork's Rails Console created before the Console
-- moved to api-rs (Rails migrations 20261027183903 and 20261029162508).
-- Databases the fork's Rails Console migrated already have them, so every
-- statement is idempotent; a new database gets them here.

CREATE TABLE IF NOT EXISTS public.skill_readers (
    id bigserial PRIMARY KEY,
    skill_id bigint NOT NULL REFERENCES public.skills (id) ON DELETE CASCADE,
    user_id bigint NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS index_skill_readers_on_skill_id_and_user_id
    ON public.skill_readers USING btree (skill_id, user_id);
CREATE INDEX IF NOT EXISTS index_skill_readers_on_skill_id
    ON public.skill_readers USING btree (skill_id);
CREATE INDEX IF NOT EXISTS index_skill_readers_on_user_id
    ON public.skill_readers USING btree (user_id);

-- Kept so the schema matches databases that already have it; nothing reads it.
CREATE TABLE IF NOT EXISTS public.ssh_connections (
    id bigserial PRIMARY KEY,
    user_id bigint NOT NULL REFERENCES public.users (id),
    name character varying NOT NULL,
    destination character varying,
    username character varying,
    host_key text,
    public_key text NOT NULL,
    private_key text,
    generation character varying NOT NULL,
    expires_at timestamp(6) without time zone,
    revoked_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS index_ssh_connections_on_user_id
    ON public.ssh_connections USING btree (user_id);

INSERT INTO public.schema_migrations (version) VALUES
    ('20261027183903'),
    ('20261029162508')
ON CONFLICT DO NOTHING;
