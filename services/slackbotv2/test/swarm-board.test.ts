import { expect, test } from 'bun:test'
import { randomUUID } from 'node:crypto'
import pg from 'pg'
import { deliverBoardEvent, renderBoardUpdate } from '../src/swarm-board'

const db = process.env.SESSION_SQLX_TEST_DATABASE_URL

test.skipIf(!db)('Slack delivery retries in board order using the same message ID and posting session', async () => {
  const admin = new pg.Pool({connectionString: db})
  const schema = 'board_test_' + randomUUID().replaceAll('-', '')
  await admin.query(`create schema ${schema}`)
  const pool = new pg.Pool({connectionString: db, options: `-c search_path=${schema},public`})
  const posts: Record<string,unknown>[] = []
  const server = Bun.serve({port: 0, hostname:'127.0.0.1', async fetch(req) {
    expect(new URL(req.url).pathname).toBe('/api/chat.postMessage')
    posts.push(await req.json() as Record<string,unknown>)
    if (posts.length === 3) return Response.json({ok:false, error:'invalid_blocks'}, {status:400})
    return Response.json(posts.length === 1 ? {ok:false, error:'ratelimited'} : {ok:true, ts:`10.${posts.length}`})
  }})
  try {
    await pool.query('create table swarm_board_events (like public.swarm_board_events including all)')
    for (const [key,message] of [['one','First'],['two','Draft PR: https://github.com/example/repo/pull/42']]) {
      await pool.query("insert into swarm_board_events(board,author,author_name,request_key,kind,item,message) values('slack:C123:1.123456','peer:abc','worker-1',$1,'HELP','Q1',$2)",[key,message])
    }
    const deliver = () => deliverBoardEvent(pool,'fake',`${server.url}api/`,1000)
    await deliver()
    expect(await deliver()).toBe(false)
    await pool.query("update swarm_board_events set next_attempt=now()")
    await Promise.all([deliver(),deliver()])
    await deliver()
    expect(await deliver()).toBe(false)
    expect(posts.map(p=>p.text)).toEqual(['HELP Q1 | worker-1 | peer:abc\n\nFirst','HELP Q1 | worker-1 | peer:abc\n\nFirst','HELP Q1 | worker-1 | peer:abc\n\nDraft PR: https://github.com/example/repo/pull/42','HELP Q1 | worker-1 | peer:abc\n\nDraft PR: https://github.com/example/repo/pull/42'])
    expect(posts[2]).toHaveProperty('blocks')
    expect(posts[3]).not.toHaveProperty('blocks')
    expect(posts[3]?.client_msg_id).toEqual(posts[2]?.client_msg_id)
    expect(posts[2]).not.toHaveProperty('parse')
    expect(posts[2]).toMatchObject({mrkdwn:false, link_names:false, unfurl_links:false, unfurl_media:false})
    expect(posts[0]?.client_msg_id).toEqual(posts[1]?.client_msg_id)
    expect(posts[0]?.client_msg_id).not.toEqual(posts[2]?.client_msg_id)
    expect(posts[0]).toMatchObject({channel:'C123',thread_ts:'1.123456'})
  } finally {
    server.stop(true)
    await pool.end()
    await admin.query(`drop schema ${schema} cascade`)
    await admin.end()
  }
})

test('board updates render Markdown and a validated card with accessible fallback text', () => {
  const spec = { root: 'c', elements: {
    c: { type: 'Card', props: {title: 'Verification'}, children: ['t'] },
    t: { type: 'Text', props: {content: 'Eight checks passed'}, children: [] }
  }}
  const prose = '**Done** — [draft PR](https://example.com/pr)'
  const message = [prose, '```json-render', JSON.stringify(spec), '```'].join('\n')
  const rich = renderBoardUpdate('DONE Q1 | worker-1', message, {enabled: true})
  expect(rich.blocks[1]).toEqual({type: 'markdown', text: prose})
  expect(rich.blocks.length).toBeGreaterThan(2)
  expect(rich.text).toContain('Eight checks passed')
  expect(rich.text).not.toContain('json-render')
  expect(renderBoardUpdate('STATUS Q1', message).text).toContain('json-render')
  expect(renderBoardUpdate('STATUS Q1', message.replace(JSON.stringify(spec), '{}'), {enabled:true}).text).toContain('json-render')
})
