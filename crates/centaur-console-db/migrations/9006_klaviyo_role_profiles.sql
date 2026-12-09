-- Role profiles, dynamic default roles, and canonical Slack channel principals.

CREATE TABLE public.role_settings (
    role_id bigint PRIMARY KEY REFERENCES public.roles(id) ON DELETE CASCADE,
    description text,
    harness text,
    model text,
    reasoning_effort text,
    repos jsonb NOT NULL DEFAULT '[]'::jsonb,
    updated_by_id bigint REFERENCES public.users(id) ON DELETE SET NULL,
    created_at timestamp(6) without time zone NOT NULL DEFAULT now(),
    updated_at timestamp(6) without time zone NOT NULL DEFAULT now(),
    CONSTRAINT role_settings_repos_is_array CHECK (jsonb_typeof(repos) = 'array')
);

CREATE TABLE public.role_skills (
    id bigserial PRIMARY KEY,
    role_id bigint NOT NULL REFERENCES public.roles(id) ON DELETE CASCADE,
    skill_id bigint NOT NULL REFERENCES public.skills(id) ON DELETE CASCADE,
    created_by_id bigint REFERENCES public.users(id) ON DELETE SET NULL,
    created_at timestamp(6) without time zone NOT NULL DEFAULT now(),
    UNIQUE (role_id, skill_id)
);

CREATE INDEX idx_role_skills_skill_id ON public.role_skills (skill_id);

-- Append-only history; `role_id` carries no FK so history outlives deletion.
CREATE TABLE public.role_revisions (
    id bigserial PRIMARY KEY,
    role_id bigint NOT NULL,
    actor_user_id bigint REFERENCES public.users(id) ON DELETE SET NULL,
    action text NOT NULL,
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamp(6) without time zone NOT NULL DEFAULT now()
);

CREATE INDEX idx_role_revisions_role_id ON public.role_revisions (role_id, id DESC);

-- Role-owned skills stay out of the global catalog and return to their author
-- as ordinary private skills if the role is deleted.
ALTER TABLE public.skills
    ADD COLUMN role_id bigint REFERENCES public.roles(id) ON DELETE SET NULL;

CREATE INDEX idx_skills_role_id ON public.skills (role_id) WHERE role_id IS NOT NULL;

-- Keep the combined release's schema names while preserving memberships
-- created by the Teams release.
ALTER TABLE public.teams
    ADD CONSTRAINT teams_slug_key UNIQUE USING INDEX idx_teams_slug;

ALTER INDEX public.idx_teams_lower_name RENAME TO idx_teams_normalized_name;

ALTER TABLE public.team_members RENAME COLUMN added_by_id TO created_by_id;

ALTER TABLE public.team_members
    RENAME CONSTRAINT team_members_added_by_id_fkey TO team_members_created_by_id_fkey;

ALTER TABLE public.team_members
    ADD CONSTRAINT team_members_team_id_user_id_key UNIQUE USING INDEX idx_team_members_team_user,
    ADD COLUMN updated_at timestamp(6) without time zone;

UPDATE public.team_members SET updated_at = created_at;

ALTER TABLE public.team_members
    ALTER COLUMN updated_at SET DEFAULT now(),
    ALTER COLUMN updated_at SET NOT NULL;

-- Canonical Slack channel principals: one `slack_channel` row per channel id.
CREATE UNIQUE INDEX idx_principals_slack_channel_id
    ON public.principals (slack_channel_id)
    WHERE kind = 'slack_channel' AND NULLIF(trim(slack_channel_id), '') IS NOT NULL;

-- Effective roles per principal: explicit assignments plus dynamic default roles.
CREATE VIEW public.effective_principal_roles AS
SELECT principal_id, role_id FROM public.principal_roles
UNION
SELECT p.id AS principal_id, r.id AS role_id
FROM public.principals p
CROSS JOIN public.roles r
WHERE r.assign_by_default;
