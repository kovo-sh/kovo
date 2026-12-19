/**
 * Pino cross-room handoff blocks (`.agents/room-skills/room-manager/rules/cross-room-handoffs.md`): the only handoff
 * syntax Pino relays. Bare `@<slug> should ...` paragraphs are retired and never relay.
 *
 *   <pino-msg to="coordinator" kind="task">
 *   Dispatch open P0 recall rows            <- card title: one line, a plain short ask
 *   **Why:** ...                            <- optional body lines
 *   </pino-msg>
 *
 * Pino drops an unclosed block, a missing `to`, an unknown `kind` or an empty body, so `formatPinoMsg` throws on
 * any block it would refuse rather than print one that silently never arrives.
 */

export type PinoMsgKind = 'task' | 'reply' | 'fyi' | 'signoff'

export interface PinoMsg {
  /** Target room handle without the leading `@` (e.g. `coordinator`). */
  readonly to: string
  readonly kind: PinoMsgKind
  /** First body line: a plain ask that becomes the card title. */
  readonly title: string
  readonly body: readonly string[]
}

const ROOM_HANDLE_RE = /^[a-z0-9][a-z0-9-]*$/

/** Render one relayable block; the open tag starts its own line, so callers must place it at a line start. */
export function formatPinoMsg(msg: PinoMsg): string {
  if (!ROOM_HANDLE_RE.test(msg.to))
    throw new Error(`pino-msg: invalid room handle ${JSON.stringify(msg.to)} (no leading @)`)
  const title = msg.title.trim()
  if (!title || title.includes('\n'))
    throw new Error('pino-msg: the title must be one non-empty line')
  const lines = [title, ...msg.body]
  if (lines.some(line => line.includes('<pino-msg') || line.includes('</pino-msg>')))
    throw new Error('pino-msg: the body must not contain a nested pino-msg tag')
  return [`<pino-msg to="${msg.to}" kind="${msg.kind}">`, ...lines, '</pino-msg>'].join('\n')
}
