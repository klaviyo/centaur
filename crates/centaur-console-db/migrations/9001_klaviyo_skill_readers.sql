-- Klaviyo fork: explicit read access to private skills.
--
-- Production databases already have this table: the fork's Rails migration
-- 20261027183903 (create_skill_readers) created it before the Console moved to
-- api-rs. Every statement is idempotent so this adopts that table unchanged and
-- builds the same schema on a fresh database. The numeric prefix sorts after
-- upstream's migrations and leaves room for the ones that follow.
CREATE TABLE IF NOT EXISTS public.skill_readers (
    id bigserial PRIMARY KEY,
    created_at timestamp(6) without time zone NOT NULL,
    skill_id bigint NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    user_id bigint NOT NULL
);

CREATE INDEX IF NOT EXISTS index_skill_readers_on_skill_id ON public.skill_readers USING btree (skill_id);

CREATE UNIQUE INDEX IF NOT EXISTS index_skill_readers_on_skill_id_and_user_id ON public.skill_readers USING btree (skill_id, user_id);

CREATE INDEX IF NOT EXISTS index_skill_readers_on_user_id ON public.skill_readers USING btree (user_id);

-- Rails names foreign keys fk_rails_ plus a hash of the table and column.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_rails_18b8386bf8') THEN
        ALTER TABLE ONLY public.skill_readers
            ADD CONSTRAINT fk_rails_18b8386bf8 FOREIGN KEY (skill_id) REFERENCES public.skills(id) ON DELETE CASCADE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_rails_b8d6e088c1') THEN
        ALTER TABLE ONLY public.skill_readers
            ADD CONSTRAINT fk_rails_b8d6e088c1 FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;
    END IF;
END
$$;
