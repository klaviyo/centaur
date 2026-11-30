/**
 * Slack resolves a user-group mention only as `<!subteam^S…>`. Agents
 * sometimes write a group ID (always `S…`) with user-mention syntax, `<@S…>`,
 * and Slack shows the raw ID instead of notifying the group. On posts the Chat
 * SDK also links a bare `@S…` as `<@S…>`, with the same result.
 *
 * SlackMentionFilter rewrites explicit `<@S…>` tokens outside code in streamed
 * text. Streams are not linked by the SDK, so bare IDs are left as written
 * there. normalizeSlackUserGroupMentions also rewrites the bare IDs the SDK
 * would link on a post, found with the SDK's own scanner, so code, URLs,
 * hosts and `<…>` tokens are skipped exactly as the SDK skips them. User,
 * channel and special mentions are never changed.
 */
import { replaceBareMentions } from '@chat-adapter/shared'

/** Longest `<@S…|label>` token rewritten, and so the most text ever held back. */
const MAX_TOKEN = 256
const USER_GROUP_TOKEN = /^<@(S[A-Z0-9]+)(\|[^<>\n]*)?>/
const PARTIAL_USER_GROUP_TOKEN = /^<(?:@(?:S[A-Z0-9]*(?:\|[^<>\n]*)?)?)?$/
/** A bare name the SDK would link that is shaped like a user-group ID. */
const BARE_USER_GROUP_ID = /^S(?=[A-Z0-9]*\d)[A-Z0-9]{8,}$/

type Run = { marker: '`' | '~'; length: number; lineStart: boolean; escaped: boolean }
type Fence = { marker: '`' | '~'; length: number }

/**
 * Streaming-safe like CitationTextFilter: only a possible `<@S…` token (at
 * most MAX_TOKEN characters) is held back, so a split token converts exactly
 * as it would in one chunk. Fences follow the SDK's line rules (up to three
 * spaces, then three or more backticks or tildes; a fence closes on a line of
 * the same marker at least as long with nothing after it). Inline code is a
 * backtick run closed by one of the same length on the same line.
 */
export class SlackMentionFilter {
  private pending = ''
  private previous = ''
  /** Only spaces (at most three) since the last newline. */
  private lineStart = true
  private indent = 0
  private run: Run | null = null
  private fence: Fence | null = null
  /** A fence marker on this line; whether it opens or closes is known at the newline. */
  private fenceLine: { run: Run; info: string } | null = null
  private inlineRun = 0

  append(text: string): string {
    return this.consume(this.pending + text, false)
  }

  finish(): string {
    const output = this.consume(this.pending, true)
    this.endRun()
    return output
  }

  private consume(text: string, final: boolean): string {
    this.pending = ''
    let output = ''
    let offset = 0
    while (offset < text.length) {
      const character = text[offset]!
      if (character === '`' || character === '~') {
        if (this.run?.marker === character) {
          this.run.length += 1
        } else {
          this.endRun()
          this.run = { marker: character, length: 1, lineStart: this.lineStart, escaped: this.previous === '\\' }
        }
        output += this.emit(character)
        offset += 1
        continue
      }
      this.endRun()
      if (character === '<' && !this.inCode()) {
        const rest = text.slice(offset)
        const match = USER_GROUP_TOKEN.exec(rest)
        if (match && match[0].length <= MAX_TOKEN) {
          output += `<!subteam^${match[1]}${match[2] ?? ''}>`
          this.previous = '>'
          this.lineStart = false
          offset += match[0].length
          continue
        }
        if (!match && !final && rest.length < MAX_TOKEN && PARTIAL_USER_GROUP_TOKEN.test(rest)) {
          this.pending = rest
          return output
        }
      }
      output += this.emit(character)
      offset += 1
    }
    return output
  }

  private emit(character: string): string {
    if (character === '\n') {
      this.endLine()
    } else if (this.fenceLine) {
      this.fenceLine.info += character
    } else if (this.lineStart && character === ' ' && this.indent < 3) {
      this.indent += 1
    } else if (!this.run) {
      this.lineStart = false
    }
    this.previous = character
    return character
  }

  private endRun(): void {
    const run = this.run
    if (!run) return
    this.run = null
    if (run.lineStart && run.length >= 3 && !this.fenceLine && this.inlineRun === 0) {
      this.fenceLine = { run, info: '' }
    } else if (run.marker === '`' && !this.fence && !this.fenceLine) {
      if (this.inlineRun === 0) {
        if (!run.escaped) this.inlineRun = run.length
      } else if (run.length === this.inlineRun) {
        this.inlineRun = 0
      }
    }
    this.lineStart = false
  }

  private endLine(): void {
    this.endRun()
    const line = this.fenceLine
    if (line) {
      const { run, info } = line
      if (this.fence) {
        if (run.marker === this.fence.marker && run.length >= this.fence.length && info.trim() === '') {
          this.fence = null
        }
      } else if (!(run.marker === '`' && info.includes('`'))) {
        this.fence = { marker: run.marker, length: run.length }
      }
    }
    this.fenceLine = null
    this.inlineRun = 0
    this.lineStart = true
    this.indent = 0
  }

  private inCode(): boolean {
    return this.fence !== null || this.fenceLine !== null || this.inlineRun > 0
  }
}

/**
 * Normalizes complete text that is posted (not streamed): explicit `<@S…>`
 * tokens as in SlackMentionFilter, then each bare `@S…` the SDK would link.
 * An escaped `&lt;@S…` stays literal.
 */
export function normalizeSlackUserGroupMentions(text: string): string {
  const filter = new SlackMentionFilter()
  const explicit = filter.append(text) + filter.finish()
  return replaceBareMentions(explicit, (mention, name) => {
    return BARE_USER_GROUP_ID.test(name) ? `<!subteam^${name}>` : mention
  }).replace(/&lt;<!subteam\^(S[A-Z0-9]+)>/g, '&lt;@$1')
}
