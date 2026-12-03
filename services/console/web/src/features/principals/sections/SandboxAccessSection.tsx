import { useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { useController, useForm, useWatch, type Control } from "react-hook-form";
import { toast } from "sonner";

import { CheckboxField, FieldShell, SelectField, fieldId } from "@/components/form/fields";
import { SectionHeading } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { errorMessage } from "@/lib/api";

import { updateSandboxAccess, type SandboxAccess, type SandboxAccessUpdate } from "../api";
import type { SectionProps } from "./types";

const REPO_CACHE_OPTIONS = [
  { value: "none", label: "None" },
  { value: "public", label: "Public" },
  { value: "all", label: "All" },
];

type FlagName =
  | "sandbox_observability_enabled"
  | "sandbox_sessions_read_enabled"
  | "sandbox_workflows_read_enabled"
  | "sandbox_workflows_write_enabled";

const FLAGS: { name: FlagName; label: string; hint: string }[] = [
  { name: "sandbox_observability_enabled", label: "Observability", hint: "Allow sandbox access to logs and metrics surfaces." },
  { name: "sandbox_sessions_read_enabled", label: "Read sessions", hint: "Allow sandbox API tokens to read sessions and session events." },
  { name: "sandbox_workflows_read_enabled", label: "Read workflows", hint: "Allow sandbox API tokens to list workflow schedules and inspect runs." },
  { name: "sandbox_workflows_write_enabled", label: "Write workflows", hint: "Allow sandbox API tokens to create and cancel workflow runs." },
];

/** The limits the Console fills in when an operator turns peer spawning on. */
export const DEFAULT_PEER_LIMITS = { maxActive: 4, maxPerParent: 10 } as const;
/** The ceilings the server enforces. */
const PEER_LIMIT_CEILINGS = { maxActive: 100, maxPerParent: 1000 } as const;

type PeerLimitName = "sandbox_peer_spawns_max_active" | "sandbox_peer_spawns_max_per_parent";

function accessOf(principal: SectionProps["principal"]): SandboxAccess {
  return {
    sandbox_repo_cache: principal.sandbox_repo_cache,
    sandbox_observability_enabled: principal.sandbox_observability_enabled,
    sandbox_sessions_read_enabled: principal.sandbox_sessions_read_enabled,
    sandbox_workflows_read_enabled: principal.sandbox_workflows_read_enabled,
    sandbox_workflows_write_enabled: principal.sandbox_workflows_write_enabled,
    sandbox_peer_spawns_enabled: principal.sandbox_peer_spawns_enabled,
    sandbox_peer_spawns_max_active: principal.sandbox_peer_spawns_max_active,
    sandbox_peer_spawns_max_per_parent: principal.sandbox_peer_spawns_max_per_parent,
  };
}

function validLimit(value: unknown, max: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= max;
}

function PeerLimitField({
  control,
  name,
  label,
  hint,
  max,
}: {
  control: Control<SandboxAccess>;
  name: PeerLimitName;
  label: string;
  hint: string;
  max: number;
}) {
  const {
    field: { name: fieldName, ref, onBlur, onChange, value },
    fieldState,
  } = useController({
    control,
    name,
    // A hidden limit (spawning off) is not validated; the stored value is saved.
    rules: {
      validate: (value, values) =>
        !values.sandbox_peer_spawns_enabled || validLimit(value, max) || `Enter a whole number from 1 to ${max}.`,
    },
  });
  const id = fieldId(name);
  return (
    <FieldShell id={id} label={label} hint={hint} error={fieldState.error?.message}>
      <Input
        id={id}
        type="number"
        inputMode="numeric"
        min={1}
        max={max}
        step={1}
        aria-invalid={fieldState.invalid || undefined}
        aria-describedby={fieldState.error ? `${id}-error` : undefined}
        name={fieldName}
        ref={ref}
        onBlur={onBlur}
        value={Number.isFinite(value) ? value : ""}
        onChange={(event) => onChange(event.target.value === "" ? Number.NaN : Number(event.target.value))}
      />
    </FieldShell>
  );
}

export function SandboxAccessSection({ principal }: SectionProps) {
  const queryClient = useQueryClient();
  const form = useForm<SandboxAccess>({ defaultValues: accessOf(principal) });
  const { reset, getValues, setValue } = form;
  useEffect(() => reset(accessOf(principal)), [principal, reset]);

  const peersEnabled = useWatch({ control: form.control, name: "sandbox_peer_spawns_enabled" });
  // Turning spawning on fills in the defaults for any limit that is not set.
  useEffect(() => {
    if (!peersEnabled) return;
    if (!validLimit(getValues("sandbox_peer_spawns_max_active"), PEER_LIMIT_CEILINGS.maxActive)) {
      setValue("sandbox_peer_spawns_max_active", DEFAULT_PEER_LIMITS.maxActive, { shouldDirty: true });
    }
    if (!validLimit(getValues("sandbox_peer_spawns_max_per_parent"), PEER_LIMIT_CEILINGS.maxPerParent)) {
      setValue("sandbox_peer_spawns_max_per_parent", DEFAULT_PEER_LIMITS.maxPerParent, { shouldDirty: true });
    }
  }, [peersEnabled, getValues, setValue]);

  const onSubmit = form.handleSubmit(async (values) => {
    // Turning spawning off leaves the limits out, so a disable always saves
    // (whatever the hidden fields hold) and never overwrites limits another
    // operator saved since this page loaded.
    const {
      sandbox_peer_spawns_max_active: maxActive,
      sandbox_peer_spawns_max_per_parent: maxPerParent,
      ...rest
    } = values;
    const access: SandboxAccessUpdate = values.sandbox_peer_spawns_enabled
      ? { ...rest, sandbox_peer_spawns_max_active: maxActive, sandbox_peer_spawns_max_per_parent: maxPerParent }
      : rest;
    try {
      await updateSandboxAccess(queryClient, principal.id, access);
      toast.success("Updated sandbox access.");
    } catch (error) {
      toast.error(errorMessage(error));
    }
  });

  return (
    <section className="mb-8" aria-labelledby="sandbox-access-heading">
      <div className="mb-4">
        <SectionHeading>
          <span id="sandbox-access-heading">Sandbox Access</span>
        </SectionHeading>
      </div>
      <div className="rounded-xl border bg-card p-5 shadow-xs">
        <form onSubmit={onSubmit} className="space-y-4" noValidate>
          <SelectField
            control={form.control}
            name="sandbox_repo_cache"
            label="Repo cache"
            hint="Mount repo-cache backed workspace and tool sources."
            options={REPO_CACHE_OPTIONS}
          />
          {FLAGS.map((flag) => (
            <CheckboxField key={flag.name} control={form.control} name={flag.name} label={flag.label} hint={flag.hint} />
          ))}
          <CheckboxField
            control={form.control}
            name="sandbox_peer_spawns_enabled"
            label="Allow peer spawns"
            hint="Allow this principal's sandboxes to start peer sessions that run as the same principal. Peers cannot start peers."
          />
          {peersEnabled && (
            <div className="space-y-4 border-l pl-4">
              <PeerLimitField
                control={form.control}
                name="sandbox_peer_spawns_max_active"
                label="Max active peers per principal"
                hint="Peers with a queued or running turn at once, across all of this principal's sessions."
                max={PEER_LIMIT_CEILINGS.maxActive}
              />
              <PeerLimitField
                control={form.control}
                name="sandbox_peer_spawns_max_per_parent"
                label="Max peers per parent session"
                hint="Peers one session may create over its lifetime, finished ones included."
                max={PEER_LIMIT_CEILINGS.maxPerParent}
              />
            </div>
          )}
          <Button type="submit" disabled={form.formState.isSubmitting}>
            Save sandbox access
          </Button>
        </form>
      </div>
    </section>
  );
}
