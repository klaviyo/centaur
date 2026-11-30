import type { Ctx, Response } from "../centaur";
import { query } from "../_lib/http";

// Read-only Buildkite REST v2. Builds, jobs and annotations keep Buildkite's own field names;
// only job logs are post-processed (control sequences stripped, tail returned).

const DEFAULT_URL = "https://api.buildkite.com/v2";
const DEFAULT_LOG_TAIL_BYTES = 64 * 1024;
const MAX_LOG_TAIL_BYTES = 1024 * 1024;

/** One job (step run) of a build. `type` is `script`, `waiter`, `manual` or `trigger`. */
export interface Job {
  id: string;
  type: string;
  name?: string | null;
  step_key?: string | null;
  /** `passed`, `failed`, `broken`, `canceled`, `timed_out`, `skipped`, `running`, ... */
  state?: string | null;
  exit_status?: number | null;
  soft_failed?: boolean;
  web_url?: string | null;
  log_url?: string | null;
  command?: string | null;
  agent?: { id?: string; name?: string; [field: string]: unknown } | null;
  created_at?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  retried?: boolean;
  retries_count?: number | null;
  [field: string]: unknown;
}

/** A Buildkite build. `state` is `running`, `scheduled`, `passed`, `failed`, `blocked`, `canceled`, ... */
export interface Build {
  id: string;
  number: number;
  state: string;
  web_url: string;
  url?: string;
  branch?: string;
  commit?: string;
  message?: string | null;
  source?: string;
  blocked?: boolean;
  created_at?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  creator?: { id?: string; name?: string; email?: string; [field: string]: unknown } | null;
  author?: { username?: string; name?: string; email?: string; [field: string]: unknown } | null;
  /** Set for pull request builds: `id` is the PR number, `base` the target branch. */
  pull_request?: { id?: string; base?: string; repository?: string; labels?: string[]; [field: string]: unknown } | null;
  pipeline?: { slug?: string; name?: string; repository?: string; [field: string]: unknown };
  jobs?: Job[];
  [field: string]: unknown;
}

/** An annotation a build step added (`buildkite-agent annotate`), such as a test failure summary. */
export interface Annotation {
  id: string;
  context?: string;
  /** `success`, `info`, `warning` or `error`. */
  style?: string | null;
  body_html?: string;
  created_at?: string;
  updated_at?: string;
  [field: string]: unknown;
}

/** A job's log tail with terminal control sequences removed. */
export interface JobLog {
  job_id: string;
  /** Plain text: the last `tail_bytes` of the log, cut at a line boundary when truncated. */
  content: string;
  /** Size in bytes of the full log as Buildkite sent it. */
  total_bytes: number;
  /** True when `content` is only the tail of the log. */
  truncated: boolean;
}

/** Where a build lives: organization slug, pipeline slug and build number. */
export interface BuildRef {
  organization: string;
  pipeline: string;
  number: number;
}

const SLUG = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
const BUILD_WEB_URL = /^https:\/\/buildkite\.com\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/builds\/([1-9][0-9]*)\/?(?:[?#].*)?$/;
const JOB_ID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/**
 * Parse a Buildkite build web URL such as `https://buildkite.com/acme/web/builds/123` (an
 * optional `#job-id` or query is ignored) into its organization, pipeline and build number.
 * Throws on anything else; it never follows the URL.
 */
export async function parse_build_url(args: { build_url: string }): Promise<BuildRef> {
  return parseBuildUrl(args.build_url);
}

function parseBuildUrl(url: string): BuildRef {
  const match = typeof url === "string" ? BUILD_WEB_URL.exec(url.trim()) : null;
  if (!match) throw new Error(`not a Buildkite build URL: ${JSON.stringify(url)}`);
  return { organization: match[1], pipeline: match[2], number: Number(match[3]) };
}

function slug(value: string | undefined, name: string): string {
  if (typeof value !== "string" || !SLUG.test(value.trim())) {
    throw new Error(`invalid Buildkite ${name}: ${JSON.stringify(value)}`);
  }
  return encodeURIComponent(value.trim());
}

/** A build's location from either `build_url` or `organization` + `pipeline` + `number`. */
function buildRef(args: { build_url?: string; organization?: string; pipeline?: string; number?: number }): BuildRef {
  if (args.build_url) {
    const ref = parseBuildUrl(args.build_url);
    if (
      (args.organization && args.organization !== ref.organization) ||
      (args.pipeline && args.pipeline !== ref.pipeline) ||
      (args.number !== undefined && args.number !== ref.number)
    ) {
      throw new Error("build_url disagrees with organization, pipeline or number");
    }
    return ref;
  }
  if (!Number.isInteger(args.number) || (args.number as number) < 1) {
    throw new Error("pass build_url, or organization, pipeline and a positive integer number");
  }
  return {
    organization: slug(args.organization, "organization"),
    pipeline: slug(args.pipeline, "pipeline"),
    number: args.number as number,
  };
}

function buildPath(ref: BuildRef): string {
  return `/organizations/${slug(ref.organization, "organization")}/pipelines/${slug(ref.pipeline, "pipeline")}/builds/${ref.number}`;
}

function baseUrl(ctx: Ctx): string {
  return (ctx.env.BUILDKITE_API_URL || DEFAULT_URL).trim().replace(/\/+$/, "");
}

async function buildkite(ctx: Ctx, path: string, accept = "application/json"): Promise<Response> {
  const headers: Record<string, string> = { accept };
  // Behind iron-proxy the token is injected on the wire; locally it comes from the env.
  if (ctx.env.BUILDKITE_API_TOKEN) headers.authorization = `Bearer ${ctx.env.BUILDKITE_API_TOKEN}`;
  const res = await ctx.fetch(`${baseUrl(ctx)}${path}`, { headers });
  if (!res.ok) {
    throw new Error(`Buildkite API error (${res.status}): ${(await res.text()).slice(0, 1000)}`);
  }
  return res;
}

/** The page number of the `rel="next"` link in Buildkite's `Link` header, or `null`. */
function nextPage(res: Response): number | null {
  const link = res.headers.link;
  if (!link) return null;
  for (const part of link.split(",")) {
    if (!/rel="next"/.test(part)) continue;
    const page = /[?&]page=([0-9]+)/.exec(part);
    if (page) return Number(page[1]);
  }
  return null;
}

/**
 * Remove terminal control sequences from a Buildkite log: ANSI CSI/OSC escapes, Buildkite's
 * APC timestamp markers (`ESC _ bk;t=... BEL`), and carriage-return progress redraws.
 */
function stripControl(text: string): string {
  return text
    .replace(/\x1b_[^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b[@-Z\\-_]/g, "")
    .split("\n")
    .map((line) => {
      const trimmed = line.replace(/\r+$/, "");
      const cr = trimmed.lastIndexOf("\r");
      return cr >= 0 ? trimmed.slice(cr + 1) : trimmed;
    })
    .join("\n");
}

/**
 * Builds, newest first. With `pipeline` the list is that pipeline's builds; without it, every
 * pipeline in the organization. Filter by `branch`, `commit` (full SHA) and `state` (`failed`,
 * `passed`, `running`, `scheduled`, `canceled`, `blocked`, ...). Jobs are omitted here unless
 * `include_jobs` is true; use `get_build` for one build's jobs. `per_page` defaults to 20 (max
 * 100); pass `next_page` back as `page` while it is not null.
 */
export async function list_builds(
  args: {
    organization: string;
    pipeline?: string;
    branch?: string;
    commit?: string;
    state?: string;
    include_jobs?: boolean;
    per_page?: number;
    page?: number;
  },
  ctx: Ctx,
): Promise<{ builds: Build[]; next_page: number | null }> {
  const perPage = args.per_page ?? 20;
  if (!Number.isInteger(perPage) || perPage < 1 || perPage > 100) throw new Error("per_page must be 1-100");
  const org = slug(args.organization, "organization");
  const path = args.pipeline
    ? `/organizations/${org}/pipelines/${slug(args.pipeline, "pipeline")}/builds`
    : `/organizations/${org}/builds`;
  const res = await buildkite(
    ctx,
    path +
      query({
        branch: args.branch,
        commit: args.commit,
        state: args.state,
        per_page: perPage,
        page: args.page,
        exclude_jobs: args.include_jobs ? undefined : true,
      }),
  );
  return { builds: await res.json(), next_page: nextPage(res) };
}

/**
 * One build with its `jobs` (id, name, state, exit_status, web_url, ...). Identify it by
 * `build_url` (`https://buildkite.com/<org>/<pipeline>/builds/<n>`) or by `organization`,
 * `pipeline` and `number`. `failed_jobs` lists the script jobs whose state is `failed`,
 * `broken` or `timed_out`, or that exited non-zero without a soft fail, so you know which logs to read.
 */
export async function get_build(
  args: { build_url?: string; organization?: string; pipeline?: string; number?: number },
  ctx: Ctx,
): Promise<{ build: Build; failed_jobs: Job[] }> {
  const ref = buildRef(args);
  const build: Build = await (await buildkite(ctx, buildPath(ref))).json();
  const failed = (build.jobs ?? []).filter(
    (job) =>
      job.type === "script" &&
      !job.soft_failed &&
      (job.state === "failed" ||
        job.state === "broken" ||
        job.state === "timed_out" ||
        (typeof job.exit_status === "number" && job.exit_status !== 0)),
  );
  return { build, failed_jobs: failed };
}

/**
 * A job's log as plain text, with ANSI colors, Buildkite timestamp markers and progress redraws
 * removed. Returns the last `tail_bytes` (default 65536, max 1048576) since failures are usually
 * at the end; `truncated` says whether earlier output was dropped. Identify the build by
 * `build_url` or `organization` + `pipeline` + `number`, and the job by `job_id` (a UUID from
 * `get_build`).
 */
export async function get_job_log(
  args: {
    build_url?: string;
    organization?: string;
    pipeline?: string;
    number?: number;
    job_id: string;
    tail_bytes?: number;
  },
  ctx: Ctx,
): Promise<JobLog> {
  const ref = buildRef(args);
  if (typeof args.job_id !== "string" || !JOB_ID.test(args.job_id.trim())) {
    throw new Error(`invalid Buildkite job_id: ${JSON.stringify(args.job_id)}`);
  }
  const tail = args.tail_bytes ?? DEFAULT_LOG_TAIL_BYTES;
  if (!Number.isInteger(tail) || tail < 1 || tail > MAX_LOG_TAIL_BYTES) {
    throw new Error(`tail_bytes must be 1-${MAX_LOG_TAIL_BYTES}`);
  }
  const jobId = args.job_id.trim();
  const res = await buildkite(ctx, `${buildPath(ref)}/jobs/${jobId}/log.txt`, "text/plain");
  const raw = await res.bytes();
  const truncated = raw.length > tail;
  let start = truncated ? raw.length - tail : 0;
  // Never start inside a multi-byte UTF-8 sequence.
  while (start > 0 && start < raw.length && (raw[start] & 0xc0) === 0x80) start++;
  // Connector realms have no TextDecoder: round-trip through the host's UTF-8 codec.
  let text = ctx.base64.decodeText(ctx.base64.encode(raw.subarray(start)));
  if (truncated) {
    // Drop the partial first line.
    const newline = text.indexOf("\n");
    text = newline >= 0 ? text.slice(newline + 1) : text;
  }
  return { job_id: jobId, content: stripControl(text), total_bytes: raw.length, truncated };
}

/**
 * Annotations on a build (for example test-failure summaries from `buildkite-agent annotate`),
 * with `style` and `body_html`. Identify the build by `build_url` or `organization` +
 * `pipeline` + `number`.
 */
export async function list_annotations(
  args: { build_url?: string; organization?: string; pipeline?: string; number?: number },
  ctx: Ctx,
): Promise<{ annotations: Annotation[] }> {
  const ref = buildRef(args);
  return { annotations: await (await buildkite(ctx, `${buildPath(ref)}/annotations`)).json() };
}
