/**
 * Slack resolves a user-group mention only as `<!subteam^S…>`. Agents
 * sometimes write a group ID (always `S…`) with user-mention syntax, `<@S…>`,
 * and Slack shows the raw ID instead of notifying the group.
 *
 * SlackMentionFilter rewrites those explicit `<@S…>` tokens in outgoing text.
 * A bare `@S…` is left to the Chat SDK: on posts and edits it links bare
 * mentions, and its patch (patches/@chat-adapter__slack@4.44.0.patch) writes
 * a group ID there as a subteam mention. Native streams don't link bare
 * mentions, so a bare `@S…` is sent as written, as before. User, channel and
 * special mentions are never changed, and neither is code or the inside of
 * another Slack `<…>` token such as a link.
 */

/** Longest `<@S…|label>` token rewritten, and so the most text ever held back. */
const MAX_TOKEN = 256
/** A user-group ID, as the SDK patch recognizes one: S, a digit, at least nine characters. */
const USER_GROUP_TOKEN = /^<@(S(?=[A-Z0-9]*\d)[A-Z0-9]{8,})(\|[^<>\n]*)?>/
const PARTIAL_USER_GROUP_TOKEN = /^<(?:@(?:S[A-Z0-9]*(?:\|[^<>\n]*)?)?)?$/
/** How a Slack `<…>` token starts: a mention, channel or special token, or a URL scheme. */
const SLACK_TOKEN_OPENER = /^<(?:[@#!]|[A-Za-z][A-Za-z0-9+.-]*:)/
const PARTIAL_SLACK_TOKEN_OPENER = /^<(?:[A-Za-z][A-Za-z0-9+.-]*)?$/

type Marker = '`' | '~'
type Run = { marker: Marker; length: number; lineStart: boolean; escaped: boolean; inToken: boolean }

/**
 * Streaming-safe like CitationTextFilter: only a possible `<@S…` token (at
 * most MAX_TOKEN characters) is held back, so a split token converts exactly
 * as it would in one chunk; marker runs and everything else are emitted at
 * once.
 *
 * Code follows the SDK's fence rules: after up to three spaces (and any
 * block-quote `>` markers), three or more backticks or tildes open a fence,
 * unless a backtick fence's info string has a backtick, and a line of the same
 * marker at least as long with nothing after it, at the same quote depth,
 * closes it. A fence opened inside a block quote also ends with the quote. Inline code is a
 * backtick run, not escaped by an odd number of backslashes, closed by a run
 * of the same length on the same line. Inside another Slack token (`<@`,
 * `<#`, `<!` or `<scheme:`, nested ones counted, ending at its `>` or the
 * newline) nothing is rewritten and backticks are not code; any other `<` is
 * plain text. A token escaped by an odd number of backslashes is never
 * rewritten, but still counts as a token.
 */
export class SlackMentionFilter {
  private pending = ''
  private backslashes = 0
  /** Only indentation and block-quote markers since the last newline. */
  private lineStart = true
  private indent = 0
  private run: Run | null = null
  private fence: { marker: Marker; length: number; quoteDepth: number } | null = null
  /** Block-quote markers before this line's content, known once the prefix ends. */
  private quoteDepth = 0
  private prefixDone = false
  /** A fence marker on this line; whether it opens or closes is known at the newline. */
  private fenceLine: { run: Run; text: boolean; backtick: boolean } | null = null
  private inlineRun = 0
  /** Open Slack `<…>` tokens on this line. */
  private tokenDepth = 0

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
      if (!this.prefixDone && character !== ' ' && character !== '>' && character !== '\n') this.endPrefix()
      if (character === '`' || character === '~') {
        if (this.run?.marker === character) {
          this.run.length += 1
        } else {
          this.endRun()
          this.run = {
            marker: character,
            length: 1,
            lineStart: this.lineStart,
            escaped: this.backslashes % 2 === 1,
            inToken: this.tokenDepth > 0
          }
        }
        output += this.emit(character)
        offset += 1
        continue
      }
      this.endRun()
      if (character === '<' && !this.inCode()) {
        const rest = text.slice(offset)
        // After an odd run of backslashes the token is literal: it is not rewritten, but it is
        // still counted as a token, so nesting and the code state match the unescaped text.
        const escaped = this.backslashes % 2 === 1
        const match = this.tokenDepth === 0 && !escaped ? USER_GROUP_TOKEN.exec(rest) : null
        if (match && match[0].length <= MAX_TOKEN) {
          output += `<!subteam^${match[1]}${match[2] ?? ''}>`
          this.backslashes = 0
          this.lineStart = false
          offset += match[0].length
          continue
        }
        const undecided = (this.tokenDepth === 0 && !escaped && PARTIAL_USER_GROUP_TOKEN.test(rest)) ||
          PARTIAL_SLACK_TOKEN_OPENER.test(rest)
        if (!match && !final && rest.length < MAX_TOKEN && undecided) {
          this.pending = rest
          return output
        }
        const opener = SLACK_TOKEN_OPENER.exec(rest)
        // The same limit as a held opener, so splitting never changes the result.
        if (opener && opener[0].length < MAX_TOKEN) this.tokenDepth += 1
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
    if (character === '>' && !this.prefixDone) this.quoteDepth += 1
    else if (character === '>' && this.tokenDepth > 0) this.tokenDepth -= 1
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
    if (run.inToken) {
      // Backticks inside a Slack token (a link label, say) are not code.
    } else if (this.fenceLine) {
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

  /** The line's quote prefix has ended: a fence opened deeper in a quote ends here. */
  private endPrefix(): void {
    this.prefixDone = true
    if (this.fence && this.quoteDepth < this.fence.quoteDepth) this.fence = null
  }

  private endLine(): void {
    this.endRun()
    if (!this.prefixDone) this.endPrefix()
    const line = this.fenceLine
    if (line) {
      if (this.fence) {
        if (line.run.marker === this.fence.marker && line.run.length >= this.fence.length && !line.text &&
          this.quoteDepth === this.fence.quoteDepth) {
          this.fence = null
        }
      } else if (!(line.run.marker === '`' && line.backtick)) {
        this.fence = { marker: line.run.marker, length: line.run.length, quoteDepth: this.quoteDepth }
      }
    }
    this.fenceLine = null
    this.inlineRun = 0
    this.tokenDepth = 0
    this.lineStart = true
    this.indent = 0
    this.quoteDepth = 0
    this.prefixDone = false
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
