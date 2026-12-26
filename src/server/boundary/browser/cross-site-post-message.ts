/**
 * What one witnessed cross-site `message` event carried (`layer: boundary`): the isolated-world listener reads
 * `event.data` once, in the frame, and says why when it has no text, so a payload past the ceiling or one that cannot
 * be serialized never reads as an empty message.
 */
import { cdpNum, cdpObj, cdpStr } from './browser-witness-wire-ledger.ts'

// kovo-cap: physical:CROSS_SITE_POST_MESSAGE_BYTES — per-message payload retained from the isolated-world listener (else `over_ceiling`).
const CROSS_SITE_POST_MESSAGE_MAX_BYTES = 64 * 1024

export type PostMessageData =
  /** The posted string, or the JSON text of a posted value. */
  | { readonly kind: 'text'; readonly text: string }
  /** `null` or `undefined` was posted. */
  | { readonly kind: 'empty' }
  /** The text was `chars` long, past the retention ceiling: not kept. */
  | { readonly kind: 'over_ceiling'; readonly chars: number }
  /** The posted value has no JSON text (cyclic, BigInt); `dataType` is its `typeof`. */
  | { readonly kind: 'unserializable'; readonly dataType: string }

/** In-page source of the listener's reader: `event.data` -> {@link PostMessageData}. */
export const POST_MESSAGE_DATA_READER = `(sent => {
  if (sent === undefined || sent === null) return { kind: 'empty' };
  let text;
  try { text = typeof sent === 'string' ? sent : JSON.stringify(sent); } catch { text = undefined; }
  if (typeof text !== 'string') return { kind: 'unserializable', dataType: typeof sent };
  return text.length > ${CROSS_SITE_POST_MESSAGE_MAX_BYTES}
    ? { kind: 'over_ceiling', chars: text.length }
    : { kind: 'text', text };
})`

/** The reader's answer as it crossed the binding (`null`: not one of its arms). An over-ceiling payload is warned of. */
export function decodePostMessageData(raw: unknown): PostMessageData | null {
  const data = cdpObj(raw)
  switch (data.kind) {
    case 'text': {
      const text = cdpStr(data.text)
      return text === null ? null : { kind: 'text', text }
    }
    case 'empty':
      return { kind: 'empty' }
    case 'over_ceiling': {
      const chars = cdpNum(data.chars)
      if (chars === null) return null
      process.emitWarning(
        `cross-site witness postMessage payload of ${chars} chars exceeded ${CROSS_SITE_POST_MESSAGE_MAX_BYTES}; not kept`,
        { code: 'KOVO_CROSS_SITE_POST_MESSAGE_TRUNCATED' },
      )
      return { kind: 'over_ceiling', chars }
    }
    case 'unserializable': {
      const dataType = cdpStr(data.dataType)
      return dataType === null ? null : { kind: 'unserializable', dataType }
    }
    default:
      return null
  }
}

/** Whether the message's own text is known to carry `needle` (a payload the host never read is not). */
export const postMessageCarries = (data: PostMessageData, needle: string): boolean =>
  data.kind === 'text' && data.text.includes(needle)
