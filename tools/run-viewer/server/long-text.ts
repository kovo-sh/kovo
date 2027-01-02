/**
 * Long texts of a chat or a step: an answer carries only their first lines, and the page asks for the rest when the reader
 * wants it. Fold only what is ready to be shown: a secret that a cut had split would no longer be found.
 */
import { createHash } from 'node:crypto'
import type { AgentChat } from '../../../src/actions/run-timeline.ts'
import type { FoldedText, LongText } from '../shared.ts'
import { LONG_FIELDS, PLAIN_FIELDS } from '../ui/run-timeline/shown-answers.ts'

/** The lines, and the characters, a text keeps before the rest folds away. */
const PREVIEW_LINES = 6
const PREVIEW_CHARS = 1_024

const isLongField = (name: string, parent: object): boolean =>
  (LONG_FIELDS as readonly string[]).includes(name) ||
  (name === 'reason' && 'kind' in parent && parent.kind === 'verdict_sent_back')

type Change = (text: string, field: string) => unknown

/** `value` with `change` made to each text of a long field. */
function mapLongTexts(value: unknown, change: Change, field: string | null = null): unknown {
  if (typeof value === 'string') return field === null ? value : change(value, field)
  if (Array.isArray(value)) return value.map(item => mapLongTexts(item, change, field))
  if (value === null || typeof value !== 'object') return value
  return Object.fromEntries(
    Object.entries(value).map(([name, item]) => [
      name,
      (PLAIN_FIELDS as readonly string[]).includes(name)
        ? item
        : mapLongTexts(item, change, isLongField(name, value) ? name : null),
    ]),
  )
}

/** The first lines of a text, or null when it is short enough to be sent whole. */
export function previewOf(text: string): string | null {
  const body = text.trimEnd()
  const lines = body.split('\n', PREVIEW_LINES + 1)
  const isCut = lines.length > PREVIEW_LINES || body.length > PREVIEW_CHARS
  if (!isCut) return null
  const start = lines.slice(0, PREVIEW_LINES).join('\n').slice(0, PREVIEW_CHARS)
  return start.replace(/[\uD800-\uDBFF]$/, '') // never half a character
}

/** Names a text by what it says, so the name stays right while a running turn gets more steps. */
const digestOf = (text: string): string => createHash('sha256').update(text).digest('hex')

/** Where the whole text of `digest` is served; `turn` is the position of the chat turn it is in, null outside the turns. */
type HrefOf = (digest: string, turn: number | null) => string

const folder =
  (hrefOf: HrefOf, turn: number | null, shown: Change): Change =>
  (text, field): LongText => {
    if (previewOf(text) === null) return text
    const start = String(shown(text, field))
    return {
      preview: previewOf(start) ?? start,
      bytes: Buffer.byteLength(text),
      href: hrefOf(digestOf(text), turn),
    } satisfies FoldedText
  }

/** A step's answer, as the pages get it. */
export const foldStep = (step: object, hrefOf: HrefOf): unknown =>
  mapLongTexts(step, folder(hrefOf, null, String))

/** A chat's answer, as the pages get it. Its cards show a call's arguments in the form `shownArguments` gives. */
export function foldChat(
  { turns, ...around }: AgentChat,
  hrefOf: HrefOf,
  shownArguments: (text: string) => string,
): unknown {
  const shown: Change = (text, field) => (field === 'arguments' ? shownArguments(text) : text)
  return {
    ...(mapLongTexts(around, folder(hrefOf, null, shown)) as object),
    turns: turns.map(turn => mapLongTexts(turn, folder(hrefOf, turn.position, shown))),
  }
}

/** The whole text `digest` names in an answer that was not folded, or null. */
export function findLongText(answer: unknown, digest: string): string | null {
  let found: string | null = null
  mapLongTexts(answer, text => {
    if (found === null && digestOf(text) === digest) found = text
    return text
  })
  return found
}
