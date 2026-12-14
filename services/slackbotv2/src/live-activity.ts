import type { RendererEvent, RendererTaskBlock, RendererTaskStatus } from '@centaur/rendering'

/**
 * A single Slack message that shows what a long execution is doing and edits
 * itself in place until the execution ends.
 *
 * Slack's assistant status is one line of loading text that Slack hides
 * whenever someone posts in the thread, and in agent view it carries no text
 * at all. Model-written activity summaries and progress updates depend on an
 * external model call that can fail silently. This card is derived only from
 * the renderer events slackbotv2 already consumes, so it keeps working when
 * either of those is unavailable and makes a stalled run visible: it shows the
 * current step, elapsed time, plan progress, and how long the run has been
 * quiet.
 *
 * It stays out of the way: nothing is posted for runs that answer within
 * `showAfterMs`, updates are edits (Slack does not notify for edits), and a
 * short run that completes deletes its card, leaving only the answer. Longer
 * runs keep a one-line outcome ("Finished in 74m · 23 steps").
 */

export type LiveActivityOutcome = 'completed' | 'interrupted' | 'failed' | 'detached'

export type LiveActivityCard = { messageId: string; startedAtMs: number }

export type LiveActivityIO = {
  /** Posts the card; resolves to its message id. */
  post(markdown: string): Promise<string | undefined>
  edit(messageId: string, markdown: string): Promise<void>
  delete?(messageId: string): Promise<void>
  /** Records the posted card so a recovered render keeps editing it. */
  persist?(card: LiveActivityCard): Promise<void>
  log?(event: string, fields: Record<string, string | number>): void
}

export type LiveActivityTimers = {
  set(fn: () => void, ms: number): unknown
  clear(handle: unknown): void
}

export type LiveActivityConfig = {
  /** Run age before the card is first posted. */
  showAfterMs: number
  /** Minimum time between two Slack writes for one card. */
  minEditIntervalMs: number
  /** How often elapsed and quiet times are re-rendered without new events. */
  refreshIntervalMs: number
  /** Run age with no renderer event before the card calls the run quiet. */
  quietAfterMs: number
  /** Completed runs shorter than this delete their card. */
  keepAfterMs: number
  now?: () => number
  timers?: LiveActivityTimers
}

export const DEFAULT_LIVE_ACTIVITY_CONFIG: LiveActivityConfig = {
  showAfterMs: 30_000,
  minEditIntervalMs: 5_000,
  refreshIntervalMs: 30_000,
  quietAfterMs: 10 * 60_000,
  keepAfterMs: 3 * 60_000
}

/** Consecutive Slack write failures after which the card stops trying. */
const MAX_WRITE_FAILURES = 3
const MAX_PLAN_ITEMS = 10
const MAX_LABEL_CHARS = 90
const MAX_NOTE_CHARS = 240

export type LiveActivityPlanItem = { title: string; status: RendererTaskStatus }

/** Everything the card renders, separated from I/O so it can be tested. */
export type LiveActivitySnapshot = {
  startedAtMs: number
  lastActivityAtMs: number
  steps: number
  current?: { label: string; startedAtMs: number }
  plan: LiveActivityPlanItem[]
  note?: string
}

type TrackedTask = {
  title: string
  details?: RendererTaskBlock[]
  firstSeenAtMs: number
}

const defaultTimers: LiveActivityTimers = {
  set(fn, ms) {
    const handle = setTimeout(fn, ms)
    // A pending card refresh must never keep the process alive on shutdown.
    ;(handle as { unref?: () => void }).unref?.()
    return handle
  },
  clear(handle) {
    clearTimeout(handle as ReturnType<typeof setTimeout>)
  }
}

export class LiveActivity {
  private readonly config: LiveActivityConfig
  private readonly now: () => number
  private readonly timers: LiveActivityTimers
  private readonly startedAtMs: number
  private lastActivityAtMs: number
  private readonly tasks = new Map<string, TrackedTask>()
  private currentTaskId: string | undefined
  private plan: LiveActivityPlanItem[] = []
  private readonly planTasks = new Map<string, LiveActivityPlanItem>()
  private note: string | undefined
  private outcome: LiveActivityOutcome | undefined
  private messageId: string | undefined
  private lastMarkdown: string | undefined
  private lastWriteAtMs = Number.NEGATIVE_INFINITY
  private writing: Promise<void> | undefined
  private dirty = false
  private writeTimer: unknown
  private refreshTimer: unknown
  private failures = 0
  private closed = false

  constructor(
    private readonly io: LiveActivityIO,
    config: Partial<LiveActivityConfig> = {},
    /** The card a previous render of this execution already posted. */
    resume?: LiveActivityCard,
    /** Set once the streamed answer is visible; a card would then land below it. */
    private readonly answerStream: { started: boolean } = { started: false }
  ) {
    this.config = { ...DEFAULT_LIVE_ACTIVITY_CONFIG, ...config }
    this.now = this.config.now ?? Date.now
    this.timers = this.config.timers ?? defaultTimers
    this.startedAtMs = resume?.startedAtMs ?? this.now()
    this.lastActivityAtMs = this.now()
    this.messageId = resume?.messageId
  }

  /** Starts the periodic refresh that posts the card and keeps times current. */
  start(): void {
    if (this.closed || this.refreshTimer !== undefined) return
    const firstDelay = this.messageId
      ? this.config.refreshIntervalMs
      : Math.max(0, this.startedAtMs + this.config.showAfterMs - this.now())
    const loop = (delay: number) => {
      this.refreshTimer = this.timers.set(() => {
        this.refreshTimer = undefined
        if (this.closed) return
        this.schedule()
        loop(this.config.refreshIntervalMs)
      }, delay)
    }
    loop(firstDelay)
  }

  observe(event: RendererEvent): void {
    if (this.closed) return
    switch (event.type) {
      case 'renderer.task.update':
        this.observeTask(event.task)
        break
      case 'renderer.status':
        this.setNote(event.status)
        break
      case 'renderer.done':
        this.outcome = event.error ? 'failed' : event.interrupted ? 'interrupted' : 'completed'
        return
      case 'renderer.message.delta':
      case 'renderer.message.snapshot':
      case 'renderer.plan.update':
        break
      default:
        return
    }
    this.lastActivityAtMs = this.now()
    this.schedule()
  }

  /** A model-written progress update; shown in the card instead of a new message. */
  noteProgress(text: string): void {
    if (this.closed) return
    this.setNote(text)
    this.schedule()
  }

  get posted(): boolean {
    return this.messageId !== undefined
  }

  /** False once Slack writes keep failing; callers then fall back to their own messages. */
  get healthy(): boolean {
    return this.failures < MAX_WRITE_FAILURES
  }

  snapshot(): LiveActivitySnapshot {
    const current = this.currentTaskId ? this.tasks.get(this.currentTaskId) : undefined
    return {
      startedAtMs: this.startedAtMs,
      lastActivityAtMs: this.lastActivityAtMs,
      steps: this.tasks.size,
      ...(current
        ? { current: { label: taskLabel(current.title, current.details), startedAtMs: current.firstSeenAtMs } }
        : {}),
      plan: this.plan,
      ...(this.note ? { note: this.note } : {})
    }
  }

  /**
   * Stops updates and writes the outcome. Without an observed terminal
   * renderer event the render was abandoned (for example by a restart), so
   * the card says it stopped updating rather than claiming an outcome; a
   * recovered render resumes it.
   */
  async close(): Promise<void> {
    if (this.closed) return
    this.closed = true
    if (this.refreshTimer !== undefined) this.timers.clear(this.refreshTimer)
    if (this.writeTimer !== undefined) this.timers.clear(this.writeTimer)
    this.refreshTimer = undefined
    this.writeTimer = undefined
    await this.writing
    const messageId = this.messageId
    if (!messageId) return
    const outcome = this.outcome ?? 'detached'
    const elapsedMs = this.now() - this.startedAtMs
    try {
      if (outcome === 'completed' && elapsedMs < this.config.keepAfterMs && this.io.delete) {
        await this.io.delete(messageId)
        this.io.log?.('slackbotv2_live_activity_deleted', { elapsed_ms: elapsedMs })
        return
      }
      await this.io.edit(messageId, renderLiveActivityOutcome(this.snapshot(), outcome, this.now()))
      this.io.log?.('slackbotv2_live_activity_finalized', { elapsed_ms: elapsedMs, outcome })
    } catch (error) {
      this.io.log?.('slackbotv2_live_activity_finalize_failed', { error: errorText(error), outcome })
    }
  }

  private observeTask(task: { id: string; title: string; status: RendererTaskStatus; details?: RendererTaskBlock[] }): void {
    if (task.id.startsWith('plan-')) {
      this.planTasks.set(task.id, { title: task.title, status: task.status })
      this.plan = Array.from(this.planTasks.entries())
        .sort(([a], [b]) => planIndex(a) - planIndex(b))
        .map(([, item]) => item)
      return
    }
    const existing = this.tasks.get(task.id)
    // Renderer updates omit details that did not change.
    const details = task.details?.length ? task.details : existing?.details
    this.tasks.set(task.id, {
      title: task.title,
      ...(details ? { details } : {}),
      firstSeenAtMs: existing?.firstSeenAtMs ?? this.now()
    })
    const todos = todoPlan(task.title, details)
    if (todos) this.plan = todos
    if (!existing || task.status === 'in_progress' || task.status === 'pending') {
      this.currentTaskId = task.id
    }
  }

  private setNote(text: string): void {
    const note = clip(text.replace(/\s+/g, ' ').trim(), MAX_NOTE_CHARS)
    if (note) this.note = note
  }

  private markdown(): string | undefined {
    if (!this.messageId) {
      // A card posted after the answer started would land below it.
      if (this.answerStream.started) return undefined
      if (this.now() - this.startedAtMs < this.config.showAfterMs) return undefined
    }
    return renderLiveActivity(this.snapshot(), this.now(), this.config.quietAfterMs)
  }

  private schedule(): void {
    if (this.closed || this.failures >= MAX_WRITE_FAILURES) return
    if (this.writing) {
      this.dirty = true
      return
    }
    const wait = this.lastWriteAtMs + this.config.minEditIntervalMs - this.now()
    if (wait > 0) {
      if (this.writeTimer === undefined) {
        this.writeTimer = this.timers.set(() => {
          this.writeTimer = undefined
          this.schedule()
        }, wait)
      }
      return
    }
    const markdown = this.markdown()
    if (!markdown || markdown === this.lastMarkdown) return
    this.writing = this.write(markdown).finally(() => {
      this.writing = undefined
      if (this.dirty) {
        this.dirty = false
        this.schedule()
      }
    })
  }

  private async write(markdown: string): Promise<void> {
    this.lastWriteAtMs = this.now()
    try {
      if (this.messageId) {
        await this.io.edit(this.messageId, markdown)
      } else {
        const messageId = await this.io.post(markdown)
        if (!messageId) throw new Error('Slack returned no message id for the live activity card')
        this.messageId = messageId
        this.io.log?.('slackbotv2_live_activity_posted', { elapsed_ms: this.now() - this.startedAtMs })
        await this.io.persist?.({ messageId, startedAtMs: this.startedAtMs }).catch(error => {
          this.io.log?.('slackbotv2_live_activity_persist_failed', { error: errorText(error) })
        })
      }
      this.lastMarkdown = markdown
      this.failures = 0
    } catch (error) {
      this.failures += 1
      this.io.log?.('slackbotv2_live_activity_write_failed', {
        error: errorText(error),
        failures: this.failures,
        operation: this.messageId ? 'edit' : 'post'
      })
    }
  }
}

/**
 * The card is sent as Slack `markdown_text`, which Slack renders as standard
 * Markdown, so blocks are separated by blank lines (a quote would otherwise
 * swallow the next line) and plan items are list items.
 */
export function renderLiveActivity(
  snapshot: LiveActivitySnapshot,
  nowMs: number,
  quietAfterMs: number = DEFAULT_LIVE_ACTIVITY_CONFIG.quietAfterMs
): string {
  const elapsed = formatDuration(nowMs - snapshot.startedAtMs)
  const quietMs = nowMs - snapshot.lastActivityAtMs
  const quiet = quietMs >= quietAfterMs
  const steps = stepsText(snapshot.steps)
  const blocks = [
    quiet
      ? joinParts([`⚠️ **No new activity for ${formatDuration(quietMs)}**`, `${elapsed} total`, steps])
      : joinParts(['⏳ **Working**', elapsed, steps])
  ]
  if (snapshot.current) {
    const runningFor = nowMs - snapshot.current.startedAtMs
    const label = quiet ? 'Last step' : 'Now'
    const duration = !quiet && runningFor >= 60_000 ? ` · ${formatDuration(runningFor)}` : ''
    blocks.push(`> **${label}:** ${snapshot.current.label}${duration}`)
  } else if (!quiet) {
    blocks.push('> **Now:** Getting started')
  }
  const plan = planBlock(snapshot.plan)
  if (plan) blocks.push(plan)
  if (snapshot.note) blocks.push(`_${escapeEmphasis(snapshot.note)}_`)
  if (quiet) {
    blocks.push('_It may be waiting on a long step. Mention me with "stop" to cancel, or ask for a status update._')
  }
  return blocks.join('\n\n')
}

export function renderLiveActivityOutcome(
  snapshot: LiveActivitySnapshot,
  outcome: LiveActivityOutcome,
  nowMs: number
): string {
  const elapsed = formatDuration(nowMs - snapshot.startedAtMs)
  const steps = stepsText(snapshot.steps)
  const head =
    outcome === 'completed'
      ? joinParts([`✅ Finished in ${elapsed}`, steps])
      : outcome === 'interrupted'
        ? joinParts([`⏹️ Stopped after ${elapsed}`, steps])
        : outcome === 'failed'
          ? joinParts([`❌ Failed after ${elapsed}`, steps])
          : joinParts([`⏸️ Live status stopped updating at ${elapsed}`, steps])
  const done = snapshot.plan.filter(item => item.status === 'complete').length
  // An unfinished plan is the clearest sign the run did not do everything it set out to.
  if (snapshot.plan.length && done < snapshot.plan.length) {
    return `${head}\n\n_Plan: ${done} of ${snapshot.plan.length} steps done_`
  }
  return head
}

function planBlock(plan: LiveActivityPlanItem[]): string | undefined {
  if (!plan.length) return undefined
  const done = plan.filter(item => item.status === 'complete').length
  const items = plan.slice(0, MAX_PLAN_ITEMS).map(item => {
    const title = clip(oneLine(item.title), MAX_LABEL_CHARS)
    if (item.status === 'complete') return `- ✓ ~~${title}~~`
    if (item.status === 'in_progress') return `- ▸ **${title}**`
    if (item.status === 'error') return `- ✗ ${title}`
    return `- ○ ${title}`
  })
  if (plan.length > MAX_PLAN_ITEMS) items.push(`- _…and ${plan.length - MAX_PLAN_ITEMS} more_`)
  return `**Plan** (${done}/${plan.length})\n${items.join('\n')}`
}

const COMMAND_TITLE = /^(?:\d+\.\s*)?Command execution$/

/** A short, human description of a renderer task. */
export function taskLabel(title: string, details: RendererTaskBlock[] = []): string {
  const code = details.find(block => block.type === 'code')
  const input = code?.language === 'json' ? parseJsonObject(code.text) : undefined
  if (COMMAND_TITLE.test(title)) {
    return code && !input ? `Running ${inlineCode(code.text)}` : 'Running a command'
  }
  if (title.startsWith('Agent: ')) return `Subagent: ${clip(title.slice('Agent: '.length), MAX_LABEL_CHARS)}`
  if (title === 'Agent') return 'Running a subagent'
  if (title.startsWith('Use ')) {
    const tool = title.slice('Use '.length)
    if (input) return toolLabel(tool, input)
    const text = details.find(block => block.type === 'text')?.text
    return text ? clip(oneLine(text), MAX_LABEL_CHARS) : `Using ${toolName(tool)}`
  }
  return clip(oneLine(title), MAX_LABEL_CHARS)
}

function toolLabel(tool: string, input: Record<string, unknown>): string {
  const path = stringField(input, 'file_path', 'path', 'notebook_path')
  switch (tool) {
    case 'Read':
      return path ? `Reading ${inlineCode(shortPath(path))}` : 'Reading a file'
    case 'Edit':
    case 'MultiEdit':
    case 'Write':
    case 'NotebookEdit':
      return path ? `Editing ${inlineCode(shortPath(path))}` : 'Editing a file'
    case 'Grep': {
      const pattern = stringField(input, 'pattern')
      return pattern ? `Searching for ${inlineCode(pattern)}` : 'Searching files'
    }
    case 'Glob': {
      const pattern = stringField(input, 'pattern')
      return pattern ? `Finding ${inlineCode(pattern)}` : 'Finding files'
    }
    case 'WebSearch': {
      const query = stringField(input, 'query')
      return query ? `Searching the web for ${inlineCode(query)}` : 'Searching the web'
    }
    case 'WebFetch': {
      const url = stringField(input, 'url')
      return url ? `Fetching ${inlineCode(urlHost(url))}` : 'Fetching a web page'
    }
    case 'Task':
    case 'Agent': {
      const description = stringField(input, 'description')
      return description ? `Subagent: ${clip(oneLine(description), MAX_LABEL_CHARS)}` : 'Running a subagent'
    }
    case 'TodoWrite':
      return 'Updating the plan'
    case 'Skill': {
      const skill = stringField(input, 'skill', 'name')
      return skill ? `Loading skill ${inlineCode(skill)}` : 'Loading a skill'
    }
    default:
      return `Using ${toolName(tool)}`
  }
}

/** Plan items from a Claude Code TodoWrite call, when the task is one. */
function todoPlan(title: string, details: RendererTaskBlock[] | undefined): LiveActivityPlanItem[] | undefined {
  if (title !== 'Use TodoWrite') return undefined
  const code = details?.find(block => block.type === 'code')
  const input = code ? parseJsonObject(code.text) : undefined
  const todos = input?.todos
  if (!Array.isArray(todos)) return undefined
  const items: LiveActivityPlanItem[] = []
  for (const todo of todos) {
    if (!todo || typeof todo !== 'object') continue
    const record = todo as Record<string, unknown>
    const content = typeof record.content === 'string' ? oneLine(record.content) : ''
    if (!content) continue
    const status =
      record.status === 'completed'
        ? 'complete'
        : record.status === 'in_progress'
          ? 'in_progress'
          : 'pending'
    items.push({ title: content, status })
  }
  return items.length ? items : undefined
}

export function formatDuration(ms: number): string {
  const seconds = Math.max(0, Math.floor(ms / 1000))
  if (seconds < 60) return `${seconds}s`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m`
  const hours = Math.floor(minutes / 60)
  const rest = minutes % 60
  return rest ? `${hours}h ${rest}m` : `${hours}h`
}

function stepsText(steps: number): string {
  if (!steps) return ''
  return steps === 1 ? '1 step' : `${steps} steps`
}

function joinParts(parts: string[]): string {
  return parts.filter(Boolean).join(' · ')
}

function planIndex(id: string): number {
  const index = Number(id.slice('plan-'.length))
  return Number.isFinite(index) ? index : Number.MAX_SAFE_INTEGER
}

function toolName(tool: string): string {
  // mcp__server__tool reads better as "tool (server)".
  const mcp = /^mcp__([^_]+(?:_[^_]+)*)__(.+)$/.exec(tool)
  return mcp ? `${mcp[2]} (${mcp[1]})` : tool
}

function shortPath(path: string): string {
  const parts = path.split('/').filter(Boolean)
  return parts.length > 2 ? `…/${parts.slice(-2).join('/')}` : path
}

function urlHost(url: string): string {
  try {
    return new URL(url).host || url
  } catch {
    return url
  }
}

function inlineCode(text: string): string {
  const value = clip(oneLine(text).replace(/`/g, "'"), MAX_LABEL_CHARS)
  return value ? `\`${value}\`` : '``'
}

function escapeEmphasis(text: string): string {
  // An underscore inside the note would end the italic run early.
  return text.replace(/_/g, ' ')
}

function oneLine(text: string): string {
  return text.replace(/\s+/g, ' ').trim()
}

function clip(text: string, maxChars: number): string {
  const chars = Array.from(text)
  if (chars.length <= maxChars) return text
  return `${chars.slice(0, maxChars - 1).join('').trimEnd()}…`
}

function stringField(input: Record<string, unknown>, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const value = input[key]
    if (typeof value === 'string' && value.trim()) return value.trim()
  }
  return undefined
}

function parseJsonObject(text: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(text)
    return value && typeof value === 'object' && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined
  } catch {
    return undefined
  }
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
