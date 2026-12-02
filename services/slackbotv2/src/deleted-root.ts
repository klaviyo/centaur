import { ThreadImpl, type StateAdapter, type Thread } from 'chat'
import type { SlackbotV2Options, SlackbotV2ThreadState } from './types'
import { traceLog } from './utils'

/** The Slack message a thread started from, after someone deleted it. */
export type DeletedThreadRoot = {
  channel: string
  threadId: string
  ts: string
}

/**
 * The thread whose root a Slack `message_deleted` event removes, if any.
 *
 * Deleting a reply leaves its thread in place, so only a root deletion counts.
 * A DM is already private, so deleting a DM root never redirects a reply.
 */
export function deletedThreadRoot(event: Record<string, unknown> | null | undefined): DeletedThreadRoot | null {
  if (!event || event.type !== 'message' || event.subtype !== 'message_deleted') return null
  if (event.channel_type === 'im') return null
  const channel = typeof event.channel === 'string' ? event.channel : ''
  const ts = typeof event.deleted_ts === 'string' ? event.deleted_ts : ''
  if (!channel || !ts) return null
  const previous = event.previous_message
  const parentTs = previous && typeof previous === 'object' && !Array.isArray(previous)
    ? (previous as Record<string, unknown>).thread_ts
    : undefined
  if (typeof parentTs === 'string' && parentTs !== ts) return null
  return { channel, threadId: `slack:${channel}:${ts}`, ts }
}

/**
 * Marks a thread whose root was deleted, so its pending reply is not posted
 * where the deleted message was. Only threads the bot already holds state for
 * are marked: every other deletion in the channel is ignored.
 */
export async function recordDeletedThreadRoot(
  thread: Thread<SlackbotV2ThreadState>,
  root: DeletedThreadRoot,
  options: SlackbotV2Options
): Promise<boolean> {
  const state = await thread.state
  if (!state) return false
  await thread.setState({ rootDeletedAt: Date.now() })
  traceLog(options, 'slackbotv2_thread_root_deleted', undefined, {
    slack_channel: root.channel,
    slack_message_ts: root.ts,
    thread_id: root.threadId
  })
  return true
}

export async function isThreadRootDeleted(thread: Thread): Promise<boolean> {
  const state = (await thread.state) as SlackbotV2ThreadState | null
  return typeof state?.rootDeletedAt === 'number'
}

/**
 * A DM thread with `userId` on the same adapter. Returns null when the
 * adapter cannot open DMs.
 */
export async function privateReplyThread(
  thread: Thread,
  state: StateAdapter,
  userId: string
): Promise<Thread | null> {
  const adapter = thread.adapter
  if (!adapter.openDM || !userId) return null
  const id = await adapter.openDM(userId)
  return new ThreadImpl({
    adapter,
    channelId: adapter.channelIdFromThreadId(id),
    id,
    isDM: true,
    stateAdapter: state
  })
}

/** The note that precedes a reply moved to the requester's DM. */
export function deletedRootNotice(threadId: string): string {
  const channel = threadId.split(':')[1]
  const where = channel ? `<#${channel}>` : 'the channel'
  return `Your message in ${where} was deleted before I finished, so I'm replying here instead of in the channel.`
}
