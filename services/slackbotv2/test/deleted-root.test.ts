import { describe, expect, it } from 'bun:test'
import { deletedRootNotice, deletedThreadRoot } from '../src/deleted-root'

const deletion = (fields: Record<string, unknown> = {}) => ({
  type: 'message',
  subtype: 'message_deleted',
  channel: 'C123',
  channel_type: 'channel',
  deleted_ts: '1796161457.681909',
  ts: '1796161474.016100',
  previous_message: { type: 'message', user: 'U1', ts: '1796161457.681909' },
  ...fields
})

describe('deletedThreadRoot', () => {
  it('returns the thread a deleted root message started', () => {
    expect(deletedThreadRoot(deletion())).toEqual({
      channel: 'C123',
      threadId: 'slack:C123:1796161457.681909',
      ts: '1796161457.681909'
    })
  })

  it('treats a deleted message that was its own thread parent as a root', () => {
    const previous = { type: 'message', ts: '1796161457.681909', thread_ts: '1796161457.681909' }
    expect(deletedThreadRoot(deletion({ previous_message: previous }))?.threadId)
      .toBe('slack:C123:1796161457.681909')
  })

  it('ignores a deleted reply, which leaves its thread in place', () => {
    const previous = { type: 'message', ts: '1796161457.681909', thread_ts: '1796160000.000100' }
    expect(deletedThreadRoot(deletion({ previous_message: previous }))).toBeNull()
  })

  it('ignores DMs, other subtypes and incomplete events', () => {
    expect(deletedThreadRoot(deletion({ channel_type: 'im' }))).toBeNull()
    expect(deletedThreadRoot(deletion({ subtype: 'message_changed' }))).toBeNull()
    expect(deletedThreadRoot(deletion({ deleted_ts: undefined }))).toBeNull()
    expect(deletedThreadRoot(deletion({ channel: undefined }))).toBeNull()
    expect(deletedThreadRoot(null)).toBeNull()
  })
})

describe('deletedRootNotice', () => {
  it('names the channel the deleted message was in', () => {
    expect(deletedRootNotice('slack:C123:1796161457.681909')).toBe(
      "Your message in <#C123> was deleted before I finished, so I'm replying here instead of in the channel."
    )
  })
})
