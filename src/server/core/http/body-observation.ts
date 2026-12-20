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
 * digest leaf (unobserved, fail closed). Wire readers (the EvidenceView seal, the impact-step binders) read the custody
 * text through {@link observedCustodyText}: recorded bytes are observed, only a digest stand-in is unread. No other module may spell or match the stand-in grammar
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

const DIGEST_HEAD = 'sha256:'
const BYTES_HEAD = ' bytes:'
const SHA256_HEX_CHARS = 64
/** Legacy and canonical whole-stand-in wrappers (longest first): `[binary body sha256:..]`, `[binary sha256:..]`. */
const WRAPPERS = ['[binary body ', '[binary '] as const
const isHex = (ch: string): boolean => (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')
const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'

interface StandIn {
  readonly start: number
  readonly end: number
  readonly leaf: DigestBodyObservation
}

/**
 * The digest stand-in whose `sha256:` starts at `at` (never reaching before `from`), else `null`. Every spelling ever
 * recorded: the canonical `[binary sha256:<hex> bytes:<n>]`, the legacy live whole body `[binary body sha256:..]`, and
 * the legacy live multipart part content (a bare `sha256:<hex> bytes:<n>`). Linear in the stand-in's length.
 */
function standInAt(text: string, at: number, from: number): StandIn | null {
  const hex = at + DIGEST_HEAD.length
  const hexEnd = hex + SHA256_HEX_CHARS
  if (hexEnd > text.length) return null
  for (let i = hex; i < hexEnd; i++) if (!isHex(text[i]!)) return null
  if (!text.startsWith(BYTES_HEAD, hexEnd)) return null
  const digits = hexEnd + BYTES_HEAD.length
  let end = digits
  while (end < text.length && isDigit(text[end]!)) end++
  if (end === digits) return null
  const leaf: DigestBodyObservation = {
    kind: 'digest',
    sha256: text.slice(hex, hexEnd),
    bytes: Number(text.slice(digits, end)),
  }
  const wrapper = WRAPPERS.find(
    w => text[end] === ']' && at - w.length >= from && text.startsWith(w, at - w.length),
  )
  return wrapper === undefined
    ? { start: at, end, leaf }
    : { start: at - wrapper.length, end: end + 1, leaf }
}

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
  return splitStandIns(text)
}

/**
 * c60-9eb05ce9a4: the recorded body as custody text the host observed byte for byte, or `null` when any leaf is a
 * digest stand-in (any spelling, anywhere: bytes the host only hashed, never read). Host-recorded bytes stay observed
 * even when {@link decodeRecordedBody} reads their tokens as `lossy` (a NUL byte of raw archive bytes, a transfer-encoded
 * part): the text IS the recorded wire, so a wire reader (the EvidenceView seal, the impact-step binders) reads it
 * verbatim; a stand-in is never read as the hashed bytes, whatever surrounds it.
 */
export function observedCustodyText(text: string): string | null {
  return hasDigestLeaf(splitStandIns(text)) ? null : text
}

const hasDigestLeaf = (obs: BodyObservation): boolean =>
  obs.kind === 'digest' || (obs.kind === 'parts' && obs.parts.some(hasDigestLeaf))

/** `text` split into its digest stand-ins (every spelling, anywhere) and the text leaves around them. */
function splitStandIns(text: string): BodyObservation {
  const parts: BodyObservation[] = []
  let from = 0
  for (
    let at = text.indexOf(DIGEST_HEAD);
    at >= 0;
    at = text.indexOf(DIGEST_HEAD, Math.max(at + 1, from))
  ) {
    const hit = standInAt(text, at, from)
    if (hit === null) continue
    if (hit.start > from) parts.push({ kind: 'text', text: text.slice(from, hit.start) })
    parts.push(hit.leaf)
    from = hit.end
  }
  if (parts.length === 0) return { kind: 'text', text }
  if (from < text.length) parts.push({ kind: 'text', text: text.slice(from) })
  return parts.length === 1 ? parts[0]! : { kind: 'parts', parts }
}

function assertNever(x: never): never {
  throw new TypeError(`unhandled recorded body observation: ${JSON.stringify(x)}`)
}
