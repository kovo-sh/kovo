/**
 * In-memory `kovo.http` request bodies for `CodingProveHost` (`layer: verify`): `multipart` form-data and
 * `bodyBase64`. Strictly in-memory: part values come only from the script (`value` text or `base64` bytes); there
 * is no file-path form and the host filesystem is never read.
 *
 * Bodies are built as bytes, bounded by `PROVE_SCRIPT_IO_BUDGETS.requestBodyBytes`, and carried on the brokered
 * transport's text body. The runtime HTTP port (`RuntimeHttpRequest.body`) and the broker egress are UTF-8 text
 * end to end, so bytes that are valid UTF-8 travel byte-exact; any other byte sequence fails closed BEFORE the wire
 * (`binary_body_requires_byte_transport`) instead of being silently re-encoded.
 */
import { createHash, randomBytes } from 'node:crypto'
import { PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'

/** One `multipart` part: text `value` XOR binary `base64`, optional `filename` / `contentType`. */
export interface ProveMultipartPart {
  readonly name: string
  readonly value?: string
  readonly base64?: string
  readonly filename?: string
  readonly contentType?: string
}

/** Structured body-shaping refusal; `reasonCode` is surfaced to the script and the verdict. */
export class ProveHttpBodyError extends TypeError {
  readonly reasonCode: string
  constructor(reasonCode: string, message: string) {
    super(message)
    this.name = 'ProveHttpBodyError'
    this.reasonCode = reasonCode
  }
}

const PART_KEYS: ReadonlySet<string> = new Set([
  'name',
  'value',
  'base64',
  'filename',
  'contentType',
])
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/
const HEADER_BREAK_RE = /[\r\n\0]/
const STRICT_UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val)
}

/** Strict standard-alphabet base64 (whitespace ignored); malformed input is a refusal, never a lossy decode. */
export function decodeStrictBase64(text: unknown, field: string): Buffer {
  if (typeof text !== 'string') {
    throw new ProveHttpBodyError('invalid_base64', `${field} must be a base64 string`)
  }
  const compact = text.replace(/\s+/g, '')
  if (compact.length % 4 !== 0 || !BASE64_RE.test(compact)) {
    throw new ProveHttpBodyError('invalid_base64', `${field} is not valid standard base64`)
  }
  return Buffer.from(compact, 'base64')
}

function headerText(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new ProveHttpBodyError('invalid_multipart', `${field} must be a non-empty string`)
  }
  if (HEADER_BREAK_RE.test(value)) {
    throw new ProveHttpBodyError('invalid_multipart', `${field} must not contain CR, LF or NUL`)
  }
  return value
}

/** RFC 7578 quoted-string parameter: the quote is percent-encoded (as browsers do). */
const quoteParam = (value: string): string => `"${value.replace(/"/g, '%22')}"`

function partBytes(raw: unknown, index: number): { readonly head: string; readonly body: Buffer } {
  if (!isPlainObject(raw)) {
    throw new ProveHttpBodyError('invalid_multipart', `multipart[${index}] must be an object`)
  }
  for (const key of Object.keys(raw)) {
    if (!PART_KEYS.has(key)) {
      throw new ProveHttpBodyError(
        'invalid_multipart',
        `multipart[${index}].${key} is not supported (in-memory parts only: ${[...PART_KEYS].join(', ')})`,
      )
    }
  }
  const name = headerText(raw['name'], `multipart[${index}].name`)
  const hasValue = raw['value'] !== undefined
  const hasBase64 = raw['base64'] !== undefined
  if (hasValue === hasBase64) {
    throw new ProveHttpBodyError(
      'invalid_multipart',
      `multipart[${index}] needs exactly one of "value" (text) or "base64" (bytes)`,
    )
  }
  if (hasValue && typeof raw['value'] !== 'string') {
    throw new ProveHttpBodyError('invalid_multipart', `multipart[${index}].value must be a string`)
  }
  const body = hasValue
    ? Buffer.from(raw['value'] as string, 'utf8')
    : decodeStrictBase64(raw['base64'], `multipart[${index}].base64`)
  let disposition = `form-data; name=${quoteParam(name)}`
  if (raw['filename'] !== undefined) {
    disposition += `; filename=${quoteParam(headerText(raw['filename'], `multipart[${index}].filename`))}`
  }
  const lines = [`Content-Disposition: ${disposition}`]
  if (raw['contentType'] !== undefined) {
    lines.push(`Content-Type: ${headerText(raw['contentType'], `multipart[${index}].contentType`)}`)
  } else if (raw['filename'] !== undefined || hasBase64) {
    lines.push('Content-Type: application/octet-stream')
  }
  return { head: lines.join('\r\n'), body }
}

function assertBodyBound(bytes: number): void {
  const max = PROVE_SCRIPT_IO_BUDGETS.requestBodyBytes
  if (bytes > max) {
    throw new ProveHttpBodyError(
      'request_body_too_large',
      `request body is ${bytes} bytes; the in-memory body bound is ${max} bytes`,
    )
  }
}

/** CRLF `multipart/form-data` with a host-random boundary that provably occurs in no part. */
export function buildMultipartBody(parts: unknown): {
  readonly bytes: Buffer
  readonly contentType: string
} {
  if (!Array.isArray(parts) || parts.length === 0) {
    throw new ProveHttpBodyError(
      'invalid_multipart',
      'multipart must be a non-empty array of parts',
    )
  }
  const built = parts.map((p, i) => partBytes(p, i))
  assertBodyBound(built.reduce((n, p) => n + p.body.length + p.head.length, 0))
  const boundary = `----KovoFormBoundary${randomBytes(12).toString('hex')}`
  const needle = Buffer.from(`--${boundary}`, 'latin1')
  if (built.some(p => p.body.includes(needle) || p.head.includes(boundary))) {
    throw new ProveHttpBodyError(
      'invalid_multipart',
      'multipart boundary collided with part content',
    )
  }
  const chunks: Buffer[] = []
  for (const p of built) {
    chunks.push(
      Buffer.from(`--${boundary}\r\n${p.head}\r\n\r\n`, 'utf8'),
      p.body,
      Buffer.from('\r\n'),
    )
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`))
  const bytes = Buffer.concat(chunks)
  assertBodyBound(bytes.length)
  return { bytes, contentType: `multipart/form-data; boundary=${boundary}` }
}

/** Decode a `bodyBase64` request body (bounded). */
export function decodeBodyBase64(text: unknown): Buffer {
  const bytes = decodeStrictBase64(text, 'bodyBase64')
  assertBodyBound(bytes.length)
  return bytes
}

/**
 * The brokered transport's text body for `bytes`: byte-exact for valid UTF-8; any other byte sequence fails closed
 * (a text transport would re-encode it, so the server would receive different bytes than the script built).
 */
export function wireTextOfBytes(bytes: Uint8Array): string {
  try {
    return STRICT_UTF8.decode(bytes)
  } catch {
    throw new ProveHttpBodyError(
      'binary_body_requires_byte_transport',
      'request body bytes are not valid UTF-8; the brokered HTTP transport carries UTF-8 text bodies only',
    )
  }
}

/** Secret-free transcript metadata for an in-memory body (never the raw bytes). */
export function bodyDigestOf(text: string): { readonly bytes: number; readonly sha256: string } {
  const buf = Buffer.from(text, 'utf8')
  return { bytes: buf.length, sha256: createHash('sha256').update(buf).digest('hex') }
}
