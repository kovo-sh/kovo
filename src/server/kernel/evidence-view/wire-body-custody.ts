/**
 * Lossless response-body custody of one witnessed exchange (W0-A byte custody; R3-05 confirmation kernel). Pure leaf:
 * the seal (`./seal.ts`) is the one reader of the raw custody fields and hands their values here as plain arguments.
 *
 * - `text`: the host recorded only response text (the broker attested its bytes are that text's UTF-8).
 * - `bytes`: the host holds the COMPLETE raw bytes (canonical base64); any recorded text is a derived decode only.
 * - `withheld`: the host holds a cut prefix of the bytes (the response ceiling, or a KIS secret hit that withheld
 *   them): neither the text nor the bytes are the whole body.
 * - `absent`: no body custody at all.
 *
 * Text readers see a body's text only when it IS the wire body: a `bytes` custody serves its recorded text only when
 * that text re-encodes to exactly the held bytes (a U+FFFD / `?` decode of non-UTF-8 octets never does), else lossy.
 */
export type WireBodyCustody =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'bytes'; readonly base64: string; readonly text: string | null }
  | { readonly kind: 'withheld'; readonly text: string | null }
  | { readonly kind: 'absent' }

/** What a text reader may frame: exact wire text (with the capture's cut flag), a lossy decode, or nothing. */
export type CustodyTextRead =
  | { readonly kind: 'text'; readonly text: string; readonly cut: boolean }
  | { readonly kind: 'lossy' }
  | { readonly kind: 'absent' }

const ABSENT: WireBodyCustody = Object.freeze({ kind: 'absent' })
const LOSSY_READ: CustodyTextRead = Object.freeze({ kind: 'lossy' })
const ABSENT_READ: CustodyTextRead = Object.freeze({ kind: 'absent' })

/**
 * Decode recorded custody values; `null` when malformed (non-canonical base64, a non-boolean cut flag, or base64 and
 * cut flag not recorded together), so the seal rejects the exchange instead of guessing.
 */
export function decodeWireBodyCustody(
  text: unknown,
  base64: unknown,
  truncated: unknown,
): WireBodyCustody | null {
  const recorded = typeof text === 'string' ? text : null
  if (base64 === undefined && truncated === undefined)
    return recorded === null ? ABSENT : { kind: 'text', text: recorded }
  if (typeof base64 !== 'string' || typeof truncated !== 'boolean') return null
  if (Buffer.from(base64, 'base64').toString('base64') !== base64) return null
  return truncated
    ? { kind: 'withheld', text: recorded }
    : { kind: 'bytes', base64, text: recorded }
}

/** The text a reader may frame from `custody` (see the module rule); never decodes bytes into new text. */
export function custodyTextRead(custody: WireBodyCustody): CustodyTextRead {
  switch (custody.kind) {
    case 'text':
      return { kind: 'text', text: custody.text, cut: false }
    case 'bytes':
      return custody.text !== null &&
        Buffer.from(custody.text, 'utf8').equals(Buffer.from(custody.base64, 'base64'))
        ? { kind: 'text', text: custody.text, cut: false }
        : LOSSY_READ
    case 'withheld':
      return custody.text === null ? LOSSY_READ : { kind: 'text', text: custody.text, cut: true }
    case 'absent':
      return ABSENT_READ
    default:
      return assertNever(custody)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`unknown wire body custody ${JSON.stringify(value)}`)
}
