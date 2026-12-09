import type { Ctx } from "../centaur";
import { query, type Params } from "../_lib/http";

// Thin client for the companion `centaur-watch` service through the principal's
// iron-proxy, which injects a host-scoped `aud: "centaur-watch"` JWT on the wire.
// Works identically in coding sandboxes and out-of-sandbox Code Mode turns.

/** Acknowledgement policy for a Watch. */
export type AckMode = "auto" | "manual";

/** Lifecycle state of a Watch. */
export type WatchStatus = "active" | "paused" | "dormant" | "completed";

/** A pointer-only change record attached to a dirty Watch. */
export interface WatchHint {
  rev: number;
  kind: string;
  ref: string | Record<string, unknown>;
  ts: string;
}

/** A durable binding of one `(resourceKey, role)` pair to an owning Session. */
export interface Watch {
  id: number;
  resourceKey: string;
  role: string;
  ownerThread: string;
  ownerPrincipal: string;
  ownerActor: string | null;
  ownershipVersion: number;
  pendingRevision: number;
  ackedRevision: number;
  inFlightUntil: string | null;
  hints: WatchHint[];
  hintsTruncated: boolean;
  selfRefs: string[];
  ackMode: AckMode;
  status: WatchStatus;
  createdAt: string;
  updatedAt: string;
  [field: string]: unknown;
}

export interface ClaimResult {
  watch: Watch;
  created: boolean;
  taken_over: boolean;
}

export interface WatchListResult {
  watches: Watch[];
}

export interface WatchMutationResult {
  watch: Watch;
}

function baseUrl(ctx: Ctx): string {
  const raw = (ctx.env.CENTAUR_WATCH_URL ?? "").trim().replace(/\/+$/, "");
  if (!raw) {
    throw new Error(
      "CENTAUR_WATCH_URL is not set; enable watch integration in the deployment or set CENTAUR_WATCH_URL",
    );
  }
  if (!raw.startsWith("http://") && !raw.startsWith("https://")) {
    return `http://${raw}`;
  }
  return raw;
}

function resolveThreadKey(explicit: string | undefined, ctx: Ctx): string {
  const value = (explicit ?? ctx.context?.thread_key ?? "").trim();
  if (!value) {
    throw new Error("owner_thread is required when calling outside a session context");
  }
  return value;
}

function headers(ctx: Ctx, hasBody: boolean): Record<string, string> {
  const result: Record<string, string> = { accept: "application/json" };
  // iron-proxy injects the host-scoped JWT on the wire; local/debug override only.
  const bearer = (ctx.env.CENTAUR_WATCH_BEARER_TOKEN ?? "").trim();
  if (bearer) result.authorization = `Bearer ${bearer}`;
  if (hasBody) result["content-type"] = "application/json";
  return result;
}

async function request<T>(
  ctx: Ctx,
  path: string,
  options: { method?: string; params?: Params; data?: unknown } = {},
): Promise<T> {
  const res = await ctx.fetch(baseUrl(ctx) + path + query(options.params ?? {}), {
    method: options.method ?? "GET",
    headers: headers(ctx, options.data !== undefined),
    body: options.data === undefined ? undefined : JSON.stringify(options.data),
  });
  const text = await res.text();
  if (!res.ok) {
    let detail = text.slice(0, 1000);
    try {
      const parsed = JSON.parse(text) as { error?: unknown };
      if (typeof parsed.error === "string" && parsed.error.trim()) {
        detail = parsed.error.trim();
      }
    } catch {
      // keep raw snippet
    }
    throw new Error(`centaur-watch returned HTTP ${res.status}: ${detail}`);
  }
  return JSON.parse(text) as T;
}

/**
 * Claim a durable Watch on `(resource_key, role)` for the current (or specified) Session.
 *
 * Pre-register any already-pushed commit SHAs or message IDs in `self_refs` to suppress
 * self-echo. Pass `force: true` for an explicit Takeover from another Session.
 */
export async function claim(
  args: {
    /** Canonical Resource key, e.g. `github:org/repo#123`. */
    resource_key: string;
    /** Role on the Resource (default `"author"`). */
    role?: string;
    /** Owning Session thread key; defaults to the current session's `thread_key`. */
    owner_thread?: string;
    /** Optional human actor handle for automatic human Takeover detection. */
    owner_actor?: string;
    /** Initial Self-Refs to suppress self-echo (e.g. `["sha:abc123"]`). */
    self_refs?: string[];
    /** Acknowledgement mode: `"auto"` (default) or `"manual"`. */
    ack_mode?: AckMode;
    /** Set `true` to take over an active Watch held by another Session. */
    force?: boolean;
  },
  ctx: Ctx,
): Promise<ClaimResult> {
  return request<ClaimResult>(ctx, "/v1/watches", {
    method: "POST",
    data: {
      resource_key: args.resource_key,
      role: args.role ?? "author",
      owner_thread: resolveThreadKey(args.owner_thread, ctx),
      ...(args.owner_actor ? { owner_actor: args.owner_actor } : {}),
      ...(args.self_refs ? { self_refs: args.self_refs } : {}),
      ...(args.ack_mode ? { ack_mode: args.ack_mode } : {}),
      ...(args.force ? { force: true } : {}),
    },
  });
}

/**
 * Inspect active Watches by `resource_key` or by `owner_thread` (defaults to current Session).
 */
export async function inspect(
  args: {
    resource_key?: string;
    owner_thread?: string;
  },
  ctx: Ctx,
): Promise<WatchListResult> {
  if (args.resource_key) {
    return request<WatchListResult>(ctx, "/v1/watches", {
      params: { resource_key: args.resource_key },
    });
  }
  return request<WatchListResult>(ctx, "/v1/watches", {
    params: { owner_thread: resolveThreadKey(args.owner_thread, ctx) },
  });
}

/**
 * Record one or more Self-Refs (e.g. a commit SHA before pushing) fenced by `ownership_version`.
 */
export async function record_self_refs(
  args: {
    resource_key: string;
    role?: string;
    ownership_version: number;
    refs: string[];
  },
  ctx: Ctx,
): Promise<WatchMutationResult> {
  return request<WatchMutationResult>(ctx, "/v1/watches/self-refs", {
    method: "POST",
    data: {
      resource_key: args.resource_key,
      role: args.role ?? "author",
      ownership_version: args.ownership_version,
      refs: args.refs,
    },
  });
}

/**
 * Acknowledge a Watch up to `revision` (fenced by `ownership_version`).
 *
 * Required for `ack_mode: "manual"` Watches and idempotent with runtime auto-ack.
 */
export async function ack(
  args: {
    resource_key: string;
    role?: string;
    revision: number;
    ownership_version: number;
  },
  ctx: Ctx,
): Promise<WatchMutationResult> {
  return request<WatchMutationResult>(ctx, "/v1/watches/ack", {
    method: "POST",
    data: {
      resource_key: args.resource_key,
      role: args.role ?? "author",
      revision: args.revision,
      ownership_version: args.ownership_version,
    },
  });
}

/**
 * Resume a paused Watch (for example after a manual human Takeover).
 */
export async function resume(
  args: {
    resource_key: string;
    role?: string;
  },
  ctx: Ctx,
): Promise<WatchMutationResult> {
  return request<WatchMutationResult>(ctx, "/v1/watches/resume", {
    method: "POST",
    data: {
      resource_key: args.resource_key,
      role: args.role ?? "author",
    },
  });
}

/**
 * Explicitly release a Watch so the Session stops receiving Wakes for `(resource_key, role)`.
 */
export async function release(
  args: {
    resource_key: string;
    role?: string;
  },
  ctx: Ctx,
): Promise<WatchMutationResult> {
  return request<WatchMutationResult>(ctx, "/v1/watches", {
    method: "DELETE",
    data: {
      resource_key: args.resource_key,
      role: args.role ?? "author",
    },
  });
}

/**
 * List dirty Watches (`pending_revision > acked_revision`) owned by a Session.
 */
export async function dirty(
  args: {
    owner_thread?: string;
  },
  ctx: Ctx,
): Promise<WatchListResult> {
  return request<WatchListResult>(ctx, "/v1/dirty", {
    params: { owner_thread: resolveThreadKey(args.owner_thread, ctx) },
  });
}
