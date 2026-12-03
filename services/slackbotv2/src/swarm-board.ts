// Board writes and Slack delivery have independent lifetimes. Only committed
// events are visible here. Serialize each board's replies across bot replicas.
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

export async function deliverBoardEvent(
  pool: pg.Pool,
  token: string,
  apiUrl: string,
  timeout: number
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
      const response = await fetch(new URL('chat.postMessage', apiUrl), {
        method: 'POST', signal: AbortSignal.timeout(timeout),
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          channel, thread_ts, client_msg_id: event.client_id, mrkdwn: false,
          unfurl_links: false, unfurl_media: false, parse: 'none', link_names: false,
          text: [header, event.message].join('\n\n').trimEnd()
        })
      })
      if (response.status === 429) {
        retry = Math.max(retry, Number(response.headers.get('retry-after')) || 0)
      }
      if (response.ok) {
        const body = await response.json() as { ok?: boolean; ts?: string }
        if (body.ok && body.ts) ts = body.ts
      }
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

export function startBoardDelivery(pool: pg.Pool, token: string, apiUrl: string, timeout: number, warn: () => void) {
  let stopped = false
  let timer: ReturnType<typeof setTimeout>
  async function tick() {
    let delivered = false
    try {
      delivered = await deliverBoardEvent(pool, token, apiUrl, timeout)
    } catch {
      warn()
    }
    if (!stopped) timer = setTimeout(() => void tick(), delivered ? 0 : 2000)
  }
  void tick()
  return () => { stopped = true; clearTimeout(timer) }
}
