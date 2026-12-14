import { describe, expect, it } from 'bun:test'
import type { RendererEvent } from '@centaur/rendering'
import {
  LiveActivity,
  formatDuration,
  renderLiveActivity,
  renderLiveActivityOutcome,
  taskLabel,
  type LiveActivityConfig,
  type LiveActivityTimers
} from '../src/live-activity'

type Write = { op: 'post' | 'edit' | 'delete'; id?: string; markdown?: string }

/** Timers that only fire when the test advances the fake clock. */
function fakeClock(startMs = 1_000_000) {
  let now = startMs
  let nextHandle = 1
  const pending = new Map<number, { at: number; fn: () => void }>()
  const timers: LiveActivityTimers = {
    set(fn, ms) {
      const handle = nextHandle++
      pending.set(handle, { at: now + ms, fn })
      return handle
    },
    clear(handle) {
      pending.delete(handle as number)
    }
  }
  return {
    now: () => now,
    timers,
    async advance(ms: number) {
      const target = now + ms
      while (true) {
        const due = Array.from(pending.entries())
          .filter(([, timer]) => timer.at <= target)
          .sort(([, a], [, b]) => a.at - b.at)[0]
        if (!due) break
        pending.delete(due[0])
        now = due[1].at
        due[1].fn()
        await flush()
      }
      now = target
      await flush()
    }
  }
}

async function flush(): Promise<void> {
  for (let i = 0; i < 10; i += 1) await Promise.resolve()
}

function harness(config: Partial<LiveActivityConfig> = {}, answerStream = { started: false }) {
  const clock = fakeClock()
  const writes: Write[] = []
  const persisted: unknown[] = []
  const activity = new LiveActivity(
    {
      async post(markdown) {
        writes.push({ op: 'post', markdown })
        return 'card-ts'
      },
      async edit(id, markdown) {
        writes.push({ op: 'edit', id, markdown })
      },
      async delete(id) {
        writes.push({ op: 'delete', id })
      },
      async persist(card) {
        persisted.push(card)
      }
    },
    { now: clock.now, timers: clock.timers, minEditIntervalMs: 0, ...config },
    undefined,
    answerStream
  )
  activity.start()
  return { activity, clock, writes, persisted }
}

function command(id: string, cmd: string, status: 'in_progress' | 'complete' = 'in_progress'): RendererEvent {
  return {
    type: 'renderer.task.update',
    task: {
      id,
      title: '1. Command execution',
      status,
      details: [{ type: 'code', text: cmd, language: 'sh' }]
    }
  }
}

describe('LiveActivity', () => {
  it('posts nothing for a run that finishes before the delay', async () => {
    const { activity, clock, writes } = harness()
    activity.observe(command('t1', 'git status'))
    await clock.advance(10_000)
    activity.observe({ type: 'renderer.done', answerMarkdown: 'done' })
    await activity.close()
    expect(writes).toEqual([])
  })

  it('posts once after the delay, then edits in place with the latest step', async () => {
    const { activity, clock, writes, persisted } = harness()
    activity.observe(command('t1', 'git status'))
    await clock.advance(30_000)
    expect(writes).toHaveLength(1)
    expect(writes[0]?.op).toBe('post')
    expect(writes[0]?.markdown).toContain('⏳ **Working** · 30s · 1 step')
    expect(writes[0]?.markdown).toContain('> **Now:** Running `git status`')
    expect(persisted).toEqual([{ messageId: 'card-ts', startedAtMs: 1_000_000 }])

    activity.observe(command('t2', 'pnpm test'))
    await flush()
    expect(writes).toHaveLength(2)
    expect(writes[1]).toMatchObject({ op: 'edit', id: 'card-ts' })
    expect(writes[1]?.markdown).toContain('Running `pnpm test`')
    expect(writes[1]?.markdown).toContain('2 steps')
  })

  it('never posts below an answer that is already streaming', async () => {
    const answerStream = { started: false }
    const { activity, clock, writes } = harness({}, answerStream)
    activity.observe(command('t1', 'git status'))
    answerStream.started = true
    await clock.advance(60_000)
    expect(writes).toEqual([])
    await activity.close()
    expect(writes).toEqual([])
  })

  it('keeps editing after the answer starts once the card exists', async () => {
    const answerStream = { started: false }
    const { activity, clock, writes } = harness({}, answerStream)
    await clock.advance(30_000)
    answerStream.started = true
    activity.observe(command('t1', 'git push'))
    await flush()
    expect(writes.map(write => write.op)).toEqual(['post', 'edit'])
  })

  it('refreshes elapsed time without events and flags a quiet run', async () => {
    const { activity, clock, writes } = harness({ quietAfterMs: 5 * 60_000 })
    activity.observe(command('t1', 'pants test ::'))
    await clock.advance(30_000)
    await clock.advance(60_000)
    expect(writes.at(-1)?.markdown).toContain('⏳ **Working** · 1m · 1 step')
    expect(writes.at(-1)?.markdown).toContain('Running `pants test ::` · 1m')
    await clock.advance(5 * 60_000)
    const quiet = writes.at(-1)?.markdown ?? ''
    expect(quiet).toContain('⚠️ **No new activity for 6m**')
    expect(quiet).toContain('> **Last step:** Running `pants test ::`')
    expect(quiet).toContain('Mention me with "stop" to cancel')
    // Activity clears the warning.
    activity.observe(command('t2', 'git diff'))
    await flush()
    expect(writes.at(-1)?.markdown).toContain('⏳ **Working**')
  })

  it('does not rewrite an unchanged card', async () => {
    const { activity, clock, writes } = harness()
    await clock.advance(30_000)
    activity.observe({ type: 'renderer.status', status: 'Checking the logs' })
    await flush()
    const count = writes.length
    activity.observe({ type: 'renderer.status', status: 'Checking the logs' })
    await flush()
    expect(writes).toHaveLength(count)
  })

  it('coalesces bursts into one write per edit interval', async () => {
    const { activity, clock, writes } = harness({ minEditIntervalMs: 5_000 })
    await clock.advance(30_000)
    for (let index = 0; index < 20; index += 1) activity.observe(command(`t${index}`, `echo ${index}`))
    await flush()
    expect(writes).toHaveLength(1)
    await clock.advance(5_000)
    expect(writes).toHaveLength(2)
    expect(writes[1]?.markdown).toContain('20 steps')
    expect(writes[1]?.markdown).toContain('Running `echo 19`')
  })

  it('shows the plan and progress notes', async () => {
    const { activity, clock, writes } = harness()
    activity.observe({ type: 'renderer.task.update', task: { id: 'plan-1', title: 'Read the tickets', status: 'complete' } })
    activity.observe({ type: 'renderer.task.update', task: { id: 'plan-2', title: 'Open the PRs', status: 'in_progress' } })
    activity.observe({ type: 'renderer.task.update', task: { id: 'plan-3', title: 'Run CI', status: 'pending' } })
    activity.noteProgress('Opened two of three PRs; the third needs a fixture.')
    await clock.advance(30_000)
    const markdown = writes.at(-1)?.markdown ?? ''
    expect(markdown).toContain('**Plan** (1/3)\n- ✓ ~~Read the tickets~~\n- ▸ **Open the PRs**\n- ○ Run CI')
    expect(markdown).toContain('_Opened two of three PRs; the third needs a fixture._')
    // Plan steps are not counted as tool steps.
    expect(markdown).not.toContain('step')
  })

  it('reads a Claude Code TodoWrite call as the plan', async () => {
    const { activity, clock, writes } = harness()
    activity.observe({
      type: 'renderer.task.update',
      task: {
        id: 'toolu_1',
        title: 'Use TodoWrite',
        status: 'in_progress',
        details: [
          {
            type: 'code',
            language: 'json',
            text: JSON.stringify({
              todos: [
                { content: 'TFTG-503', status: 'completed' },
                { content: 'TFTG-504', status: 'in_progress' },
                { content: 'TFTG-505', status: 'pending' }
              ]
            })
          }
        ]
      }
    })
    await clock.advance(30_000)
    expect(writes.at(-1)?.markdown).toContain('**Plan** (1/3)')
    expect(writes.at(-1)?.markdown).toContain('> **Now:** Updating the plan')
    activity.observe({ type: 'renderer.done', answerMarkdown: 'Partial.' })
    await clock.advance(5 * 60_000)
    await activity.close()
    expect(writes.at(-1)).toEqual({
      op: 'edit',
      id: 'card-ts',
      markdown: '✅ Finished in 5m · 1 step\n\n_Plan: 1 of 3 steps done_'
    })
  })

  it('deletes the card when a short run completes', async () => {
    const { activity, clock, writes } = harness()
    await clock.advance(45_000)
    activity.observe({ type: 'renderer.done', answerMarkdown: 'Done.' })
    await activity.close()
    expect(writes.at(-1)).toEqual({ op: 'delete', id: 'card-ts' })
  })

  it('keeps a one-line outcome for long, stopped, failed, and abandoned runs', async () => {
    const cases: Array<[RendererEvent | undefined, string]> = [
      [{ type: 'renderer.done', answerMarkdown: 'ok' }, '✅ Finished in 4m'],
      [{ type: 'renderer.done', interrupted: true }, '⏹️ Stopped after 4m'],
      [{ type: 'renderer.done', error: 'boom' }, '❌ Failed after 4m'],
      [undefined, '⏸️ Live status stopped updating at 4m']
    ]
    for (const [done, expected] of cases) {
      const { activity, clock, writes } = harness()
      await clock.advance(4 * 60_000)
      if (done) activity.observe(done)
      await activity.close()
      expect(writes.at(-1)).toEqual({ op: 'edit', id: 'card-ts', markdown: expected })
    }
  })

  it('resumes the card a previous render posted', async () => {
    const clock = fakeClock()
    const writes: Write[] = []
    const activity = new LiveActivity(
      {
        async post(markdown) {
          writes.push({ op: 'post', markdown })
          return 'new-ts'
        },
        async edit(id, markdown) {
          writes.push({ op: 'edit', id, markdown })
        }
      },
      { now: clock.now, timers: clock.timers, minEditIntervalMs: 0 },
      { messageId: 'old-ts', startedAtMs: 1_000_000 - 20 * 60_000 }
    )
    activity.start()
    activity.observe(command('t1', 'git log'))
    await flush()
    expect(writes).toHaveLength(1)
    expect(writes[0]).toMatchObject({ op: 'edit', id: 'old-ts' })
    expect(writes[0]?.markdown).toContain('20m')
  })

  it('stops writing after repeated Slack failures', async () => {
    const clock = fakeClock()
    let attempts = 0
    const activity = new LiveActivity(
      {
        async post() {
          attempts += 1
          throw new Error('ratelimited')
        },
        async edit() {}
      },
      { now: clock.now, timers: clock.timers, minEditIntervalMs: 0 }
    )
    activity.start()
    await clock.advance(30_000)
    for (let index = 0; index < 10; index += 1) {
      activity.observe(command(`t${index}`, `echo ${index}`))
      await flush()
    }
    expect(attempts).toBe(3)
    expect(activity.healthy).toBe(false)
    await activity.close()
  })
})

describe('taskLabel', () => {
  it('describes commands, tools, and subagents', () => {
    expect(taskLabel('3. Command execution', [{ type: 'code', text: 'git push\n  origin', language: 'sh' }])).toBe(
      'Running `git push origin`'
    )
    expect(
      taskLabel('Use Read', [{ type: 'code', language: 'json', text: '{"file_path":"/repo/src/a/b/index.ts"}' }])
    ).toBe('Reading `…/b/index.ts`')
    expect(taskLabel('Use Edit', [{ type: 'code', language: 'json', text: '{"file_path":"x.ts"}' }])).toBe(
      'Editing `x.ts`'
    )
    expect(taskLabel('Use Grep', [{ type: 'code', language: 'json', text: '{"pattern":"a`b"}' }])).toBe(
      "Searching for `a'b`"
    )
    expect(
      taskLabel('Use WebFetch', [{ type: 'code', language: 'json', text: '{"url":"https://docs.example.com/x?y=1"}' }])
    ).toBe('Fetching `docs.example.com`')
    expect(taskLabel('Use mcp__linear__get_issue', [{ type: 'code', language: 'json', text: '{}' }])).toBe(
      'Using get_issue (linear)'
    )
    expect(taskLabel('Agent: Audit billing')).toBe('Subagent: Audit billing')
    expect(taskLabel('Use Read', [{ type: 'text', text: 'Read `notes.md`' }])).toBe('Read `notes.md`')
    expect(taskLabel('Edit src/index.ts')).toBe('Edit src/index.ts')
  })

  it('clips long commands', () => {
    const label = taskLabel('Command execution', [{ type: 'code', text: `echo ${'x'.repeat(200)}`, language: 'sh' }])
    expect(label.length).toBeLessThan(110)
    expect(label.endsWith('…`')).toBe(true)
  })
})

describe('rendering', () => {
  it('formats durations', () => {
    expect(formatDuration(5_400)).toBe('5s')
    expect(formatDuration(125_000)).toBe('2m')
    expect(formatDuration(74 * 60_000)).toBe('1h 14m')
    expect(formatDuration(2 * 60 * 60_000)).toBe('2h')
  })

  it('renders a starting card without steps', () => {
    expect(renderLiveActivity({ startedAtMs: 0, lastActivityAtMs: 0, steps: 0, plan: [] }, 31_000)).toBe(
      '⏳ **Working** · 31s\n\n> **Now:** Getting started'
    )
  })

  it('keeps underscores in notes from breaking the italics', () => {
    expect(
      renderLiveActivity(
        { startedAtMs: 0, lastActivityAtMs: 0, steps: 0, plan: [], note: 'Checking test_identity' },
        31_000
      )
    ).toContain('_Checking test identity_')
  })

  it('omits the plan line from a completed plan outcome', () => {
    expect(
      renderLiveActivityOutcome(
        { startedAtMs: 0, lastActivityAtMs: 0, steps: 2, plan: [{ title: 'a', status: 'complete' }] },
        'completed',
        10 * 60_000
      )
    ).toBe('✅ Finished in 10m · 2 steps')
  })
})
