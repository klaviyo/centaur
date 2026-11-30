/**
 * Slack resolves a user-group mention only as `<!subteam^S…>`. Agents
 * sometimes write a group ID (always `S…`) with user-mention syntax, `<@S…>`,
 * and Slack shows the raw ID instead of notifying the group.
 *
 * SlackMentionFilter rewrites those explicit `<@S…>` tokens in outgoing text.
 * A bare `@S…` is left to the Chat SDK, whose mention linking (patched in
 * patches/@chat-adapter__slack@4.44.0.patch) writes group IDs as subteam
 * mentions on posts, edits and streams alike. User, channel and special
 * mentions are never changed, and neither is code or the inside of another
 * Slack `<…>` token such as a link.
 */

/** Longest `<@S…|label>` token rewritten, and so the most text ever held back. */
const MAX_TOKEN = 256
const USER_GROUP_TOKEN = /^<@(S[A-Z0-9]+)(\|[^<>\n]*)?>/
const PARTIAL_USER_GROUP_TOKEN = /^<(?:@(?:S[A-Z0-9]*(?:\|[^<>\n]*)?)?)?$/

type Marker = '`' | '~'
type Run = { marker: Marker; length: number; lineStart: boolean; escaped: boolean }

/**
 * Streaming-safe like CitationTextFilter: only a possible `<@S…` token (at
 * most MAX_TOKEN characters) is held back, so a split token converts exactly
 * as it would in one chunk; marker runs and everything else are emitted at
 * once.
 *
 * Code follows the SDK's fence rules: after up to three spaces (and any
 * block-quote `>` markers), three or more backticks or tildes open a fence,
 * unless a backtick fence's info string has a backtick, and a line of the same
 * marker at least as long with nothing after it closes it. Inline code is a
 * backtick run, not escaped by an odd number of backslashes, closed by a run
 * of the same length on the same line. A `<` that does not start a group
 * token opens a Slack token that lasts to the next `>` or newline, and nothing
 * inside it is rewritten.
 */
export class SlackMentionFilter {
  private pending = ''
  private backslashes = 0
  /** Only indentation and block-quote markers since the last newline. */
  private lineStart = true
  private indent = 0
  private run: Run | null = null
  private fence: { marker: Marker; length: number } | null = null
  /** A fence marker on this line; whether it opens or closes is known at the newline. */
  private fenceLine: { run: Run; text: boolean; backtick: boolean } | null = null
  private inlineRun = 0
  private inAngle = false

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
          this.run = {
            marker: character,
            length: 1,
            lineStart: this.lineStart,
            escaped: this.backslashes % 2 === 1
          }
        }
        output += this.emit(character)
        offset += 1
        continue
      }
      this.endRun()
      if (character === '<' && !this.inAngle && !this.inCode()) {
        const rest = text.slice(offset)
        const match = USER_GROUP_TOKEN.exec(rest)
        if (match && match[0].length <= MAX_TOKEN) {
          output += `<!subteam^${match[1]}${match[2] ?? ''}>`
          this.backslashes = 0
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
    this.backslashes = character === '\\' ? this.backslashes + 1 : 0
    if (character === '\n') {
      this.endLine()
      return character
    }
    if (character === '<' && !this.inCode()) this.inAngle = true
    else if (character === '>') this.inAngle = false
    if (this.fenceLine) {
      if (this.run) {
        if (character === '`') this.fenceLine.backtick = true
      } else if (character.trim() !== '') {
        this.fenceLine.text = true
        if (character === '`') this.fenceLine.backtick = true
      }
    } else if (this.lineStart && !this.run) {
      if (character === '>') this.indent = 0
      else if (character === ' ' && this.indent < 3) this.indent += 1
      else this.lineStart = false
    }
    return character
  }

  private endRun(): void {
    const run = this.run
    if (!run) return
    this.run = null
    if (this.fenceLine) {
      // A later run on a fence line is part of its info string.
      this.fenceLine.text = true
      if (run.marker === '`') this.fenceLine.backtick = true
    } else if (run.lineStart && run.length >= 3 && this.inlineRun === 0) {
      this.fenceLine = { run, text: false, backtick: false }
    } else if (run.marker === '`' && !this.fence) {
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
      if (this.fence) {
        if (line.run.marker === this.fence.marker && line.run.length >= this.fence.length && !line.text) {
          this.fence = null
        }
      } else if (!(line.run.marker === '`' && line.backtick)) {
        this.fence = { marker: line.run.marker, length: line.run.length }
      }
    }
    this.fenceLine = null
    this.inlineRun = 0
    this.inAngle = false
    this.lineStart = true
    this.indent = 0
  }

  private inCode(): boolean {
    return this.fence !== null || this.fenceLine !== null || this.inlineRun > 0
  }
}

/** Rewrites explicit `<@S…>` tokens in complete text, as SlackMentionFilter does. */
export function normalizeSlackUserGroupMentions(text: string): string {
  const filter = new SlackMentionFilter()
  return filter.append(text) + filter.finish()
}
