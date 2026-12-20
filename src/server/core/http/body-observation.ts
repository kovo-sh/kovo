/**
 * The one recorded-body observation codec (c60-fb45f55456). The host never keeps the raw bytes of a binary upload: a
 * recorded body says, per leaf, whether its bytes were observed as text or only hashed.
 *
 *   - `text`: every byte observed, verbatim.
 *   - `digest`: the bytes were only hashed (`sha256` hex + byte length); the host never claims to have read them.
 *   - `parts`: a body recorded leaf by leaf (a multipart transcript: text part heads beside digest-only file parts).
 *   - `lossy`: recorded text that does not expose the sent bytes (a transfer-encoded part, a NUL byte, a pre-parsed-only
 *     record).
 *
 * Producers (the prove and live recorders) build a {@link RecordedBody} and render it ONCE through
 * {@link renderRecordedBody}; the sealed record carries that rendering. Readers decode the sealed text back with
 * {@link decodeRecordedBody}, which also accepts every legacy stand-in spelling a persisted snapshot may carry
 * (`[binary sha256:<hex> bytes:<n>]`, `[binary body sha256:<hex> bytes:<n>]`, a bare `sha256:<hex> bytes:<n>` part
 * content). Decoding never turns an unobserved leaf into text: a text body that merely spells a stand-in decodes as a
 * digest leaf (unobserved, fail closed). No other module may spell or match the stand-in grammar
 * (`scripts/static-invariants/no-binary-body-standin-regex.mts`).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */

export type LossyBodyReason = 'nul_byte' | 'transfer_encoded' | 'pre_parsed'

export interface TextBodyObservation {
  readonly kind: 'text'
  readonly text: string
}
export interface DigestBodyObservation {
  readonly kind: 'digest'
  readonly sha256: string
  readonly bytes: number
}

export type BodyObservation =
  | TextBodyObservation
  | DigestBodyObservation
  | { readonly kind: 'parts'; readonly parts: readonly BodyObservation[] }
  | { readonly kind: 'lossy'; readonly reason: LossyBodyReason }

/** What a recorder can render: observed text and hashed bytes only (an unobserved `lossy` leaf never renders as text). */
export type RecordedBody =
  | TextBodyObservation
  | DigestBodyObservation
  | { readonly kind: 'parts'; readonly parts: readonly RecordedBody[] }

/** The sealed text of a recorded body: text verbatim, a digest leaf as its canonical stand-in, parts concatenated. */
export function renderRecordedBody(obs: RecordedBody): string {
  switch (obs.kind) {
    case 'text':
      return obs.text
    case 'digest':
      return `[binary sha256:${obs.sha256} bytes:${obs.bytes}]`
    case 'parts':
      return obs.parts.map(renderRecordedBody).join('')
    default:
      return assertNever(obs)
  }
}

/**
 * Every digest stand-in spelling ever recorded: the canonical `[binary sha256:..]`, the legacy live whole-body
 * `[binary body sha256:..]`, and the legacy live multipart part content (a bare `sha256:<hex> bytes:<n>`).
 */
// @syntactic-regex: wire-grammar
const DIGEST_STANDIN_RE =
  /\[binary (?:body )?sha256:([0-9a-f]{64}) bytes:(\d+)\]|sha256:([0-9a-f]{64}) bytes:(\d+)/g

const NUL_BYTE: BodyObservation = Object.freeze({ kind: 'lossy', reason: 'nul_byte' })
const TRANSFER_ENCODED: BodyObservation = Object.freeze({
  kind: 'lossy',
  reason: 'transfer_encoded',
})

/**
 * The observation a sealed body text records. A NUL byte or a MIME transfer-encoded part is `lossy` (its tokens are not
 * readable as sent); every digest stand-in (any spelling, anywhere) is a `digest` leaf; the rest is `text`.
 */
export function decodeRecordedBody(text: string): BodyObservation {
  if (text.includes('\0')) return NUL_BYTE
  if (text.toLowerCase().includes('content-transfer-encoding')) return TRANSFER_ENCODED
  const parts: BodyObservation[] = []
  let from = 0
  for (const m of text.matchAll(DIGEST_STANDIN_RE)) {
    if (m.index > from) parts.push({ kind: 'text', text: text.slice(from, m.index) })
    parts.push({ kind: 'digest', sha256: m[1] ?? m[3] ?? '', bytes: Number(m[2] ?? m[4]) })
    from = m.index + m[0].length
  }
  if (parts.length === 0) return { kind: 'text', text }
  if (from < text.length) parts.push({ kind: 'text', text: text.slice(from) })
  return parts.length === 1 ? parts[0]! : { kind: 'parts', parts }
}

function assertNever(x: never): never {
  throw new TypeError(`unhandled recorded body observation: ${JSON.stringify(x)}`)
}
