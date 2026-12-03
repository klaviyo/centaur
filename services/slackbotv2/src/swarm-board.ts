// Board writes and Slack delivery have independent lifetimes. Only committed
// events are visible here. Serialize each board's replies across bot replicas.
import { cardToBlockKit, cardToFallbackText } from '@chat-adapter/slack'
import { buildGenerativeUiCard, extractGenerativeUiBlocks, type GenerativeUiOptions } from './generative-ui'
import type pg from 'pg'

interface BoardEvent {
  id: string
  board: string
  kind: string
  item: string
  author: string
  author_name: string
  message: string
  client_id: string
  attempts: number
}

export function renderBoardUpdate(header: string, message: string, ui?: GenerativeUiOptions) {
  const attribution = { type: 'section', text: { type: 'plain_text', text: header } }
  let prose = message
  let cardBlocks: ReturnType<typeof cardToBlockKit> = []
  let cardText = ''
  if (ui?.enabled) {
    const extracted = extractGenerativeUiBlocks(message)
    if (extracted.block !== undefined) {
      try {
        const card = buildGenerativeUiCard(extracted.block, ui.limits)
        cardBlocks = cardToBlockKit(card)
        cardText = cardToFallbackText(card)
        prose = extracted.markdown
      } catch {
        // Keep the original fenced source visible when a card fails validation.
      }
    }
  }
  return {
    text: [header, prose, cardText].filter(Boolean).join('\n\n').trimEnd(),
    blocks: [attribution, ...(prose.trim() ? [{ type: 'markdown', text: prose }] : []), ...cardBlocks]
  }
}

export async function deliverBoardEvent(
  pool: pg.Pool,
  token: string,
  apiUrl: string,
  timeout: number,
  ui?: GenerativeUiOptions
): Promise<boolean> {
  const client = await pool.connect()
  try {
    await client.query('begin')
    const { rows: [event] } = await client.query<BoardEvent>(`
      select e.*, md5('centaur-board/' || board || '/' || id)::uuid as client_id
      from swarm_board_events e
      where e.slack_ts is null and e.next_attempt <= now()
        and not exists (select 1 from swarm_board_events prior where prior.board=e.board
                        and prior.slack_ts is null and prior.id < e.id)
      order by e.id limit 1 for update of e skip locked`)
    if (!event) {
      await client.query('commit')
      return false
    }
    const [, channel, thread_ts] = event.board.split(':')
    const authorName = event.author_name.replace(/[\r\n|]/g, ' ').slice(0, 100)
    const header = [event.kind + ' ' + event.item, authorName, event.author].join(' | ')
    let ts: string | null = null
    let retry = Math.min(300, 2 ** Math.min(9, event.attempts + 1))
    try {
      const rendered = renderBoardUpdate(header, event.message, ui)
      const post = async (content: { text: string; blocks?: unknown[] }) => {
        const response = await fetch(new URL('chat.postMessage', apiUrl), {
          method: 'POST', signal: AbortSignal.timeout(timeout),
          headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
          body: JSON.stringify({
            channel, thread_ts, client_msg_id: event.client_id, mrkdwn: false,
            unfurl_links: false, unfurl_media: false, link_names: false, ...content
          })
        })
        if (response.status === 429) {
          retry = Math.max(retry, Number(response.headers.get('retry-after')) || 0)
        }
        if (!response.ok && response.status !== 400) return
        return await response.json() as { ok?: boolean; ts?: string; error?: string }
      }
      let result = await post(rendered)
      if (result?.error === 'invalid_blocks' || result?.error === 'invalid_blocks_format') {
        result = await post({ text: [header, event.message].join('\n\n').trimEnd() })
      }
      if (result?.ok && result.ts) ts = result.ts
    } catch {
      // Retain the original client_msg_id if Slack accepted a timed-out post.
    }
    await client.query(`update swarm_board_events set slack_ts=$2, attempts=attempts+1,
      next_attempt=now()+make_interval(secs=>$3) where id=$1`, [event.id, ts, retry])
    await client.query('commit')
    return true
  } catch (error) {
    await client.query('rollback')
    throw error
  } finally {
    client.release()
  }
}

export function startBoardDelivery(pool: pg.Pool, token: string, apiUrl: string, timeout: number, warn: () => void, ui?: GenerativeUiOptions) {
  let stopped = false
  let timer: ReturnType<typeof setTimeout>
  async function tick() {
    let delivered = false
    try {
      delivered = await deliverBoardEvent(pool, token, apiUrl, timeout, ui)
    } catch {
      warn()
    }
    if (!stopped) timer = setTimeout(() => void tick(), delivered ? 0 : 2000)
  }
  void tick()
  return () => { stopped = true; clearTimeout(timer) }
}
