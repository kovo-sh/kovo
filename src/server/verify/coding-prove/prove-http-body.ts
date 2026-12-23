/**
 * In-memory `kovo.http` request bodies for `CodingProveHost` (`layer: verify`): `multipart` form-data and
 * `bodyBase64`. Strictly in-memory: part values come only from the script (`value` / `content` text or `base64` /
 * `contentBase64` bytes); file-path forms (`filePath` key, `@/path` value) fail closed as `sandbox_api_misuse` and
 * the host filesystem is never read.
 *
 * Every shape is bounded by `PROVE_SCRIPT_IO_BUDGETS.requestBodyBytes` and parsed through one path. Binary wire bodies
 * ride the brokered byte transport as structured `multipartParts` (`buildMultipartParts`) or canonical `bodyBase64`
 * (`canonicalBodyBase64`), so non-UTF-8 bytes are sent as raw `Buffer`s. The legacy text-body projection
 * (`wireTextOfBytes`) is byte-exact for valid UTF-8 and fails closed (`binary_body_requires_byte_transport`) on
 * anything else instead of silently re-encoding.
 */
import { createHash, randomBytes } from 'node:crypto'
import { PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'

/**
 * One `multipart` part: text `value` (alias `content`) XOR binary `base64` (alias `contentBase64`), optional
 * `filename` / `contentType`. File-path forms (`filePath` key, curl-style `@/path` value) fail closed.
 */
export interface ProveMultipartPart {
  readonly name: string
  readonly value?: string
  readonly content?: string
  readonly base64?: string
  readonly contentBase64?: string
  readonly filename?: string
  readonly contentType?: string
}

/**
 * Structured wire part for the brokered byte transport (`multipartParts`): text `value` XOR canonical
 * `contentBase64`, carried as raw `Buffer` bytes end to end (never UTF-8 re-encoded).
 */
export interface ProveMultipartWirePart {
  readonly name: string
  readonly value?: string
  readonly contentBase64?: string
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

const TEXT_KEYS = ['value', 'content'] as const
const BYTE_KEYS = ['base64', 'contentBase64'] as const
type PartKey =
  | 'name'
  | (typeof TEXT_KEYS)[number]
  | (typeof BYTE_KEYS)[number]
  | 'filename'
  | 'contentType'
const PART_KEYS: Readonly<Record<PartKey, true>> = {
  name: true,
  value: true,
  content: true,
  base64: true,
  contentBase64: true,
  filename: true,
  contentType: true,
}
const HEADER_BREAK_RE = /[\r\n\0]/
/** Curl-style `@<path>` file reference: the sandbox never reads the host filesystem. */
const FILE_REF_RE = /^@(?:~?\/|\.{1,2}\/|[A-Za-z]:[\\/])/
const STRICT_UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val)
}

// @syntactic-regex: rfc RFC 4648 §4 base64 — standard alphabet, padded quads
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/

/** THE strict RFC 4648 standard-alphabet, padded base64 validator shared by every prove wire body / frame. */
export function isStrictBase64(text: string): boolean {
  return BASE64_RE.test(text)
}

/** Strict standard-alphabet base64 (whitespace ignored); malformed input is a refusal, never a lossy decode. */
export function decodeStrictBase64(text: unknown, field: string): Buffer {
  if (typeof text !== 'string') {
    throw new ProveHttpBodyError('invalid_base64', `${field} must be a base64 string`)
  }
  const compact = text.replace(/\s+/g, '')
  if (!isStrictBase64(compact)) {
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

/** One validated part: the single parse path behind both the byte body and the structured wire parts. */
interface ParsedPart {
  readonly name: string
  readonly filename: string | undefined
  readonly contentType: string | undefined
  readonly text: string | undefined
  readonly bytes: Buffer
}

function fileRefMisuse(field: string): ProveHttpBodyError {
  return new ProveHttpBodyError(
    'sandbox_api_misuse',
    `${field} is a file-path reference; parts are in-memory only (pass "value" text or "base64" bytes)`,
  )
}

function parsePart(raw: unknown, index: number): ParsedPart {
  const at = `multipart[${index}]`
  if (!isPlainObject(raw))
    throw new ProveHttpBodyError('invalid_multipart', `${at} must be an object`)
  for (const key of Object.keys(raw)) {
    if (key === 'filePath') throw fileRefMisuse(`${at}.${key}`)
    if (!Object.hasOwn(PART_KEYS, key)) {
      throw new ProveHttpBodyError(
        'invalid_multipart',
        `${at}.${key} is not supported (in-memory parts only: ${Object.keys(PART_KEYS).join(', ')})`,
      )
    }
  }
  const name = headerText(raw['name'], `${at}.name`)
  const given = [...TEXT_KEYS, ...BYTE_KEYS].filter(k => raw[k] !== undefined)
  if (given.length !== 1) {
    throw new ProveHttpBodyError(
      'invalid_multipart',
      `${at} needs exactly one of "value" | "content" (text) or "base64" | "contentBase64" (bytes)`,
    )
  }
  const key = given[0]!
  const isText = (TEXT_KEYS as readonly string[]).includes(key)
  let text: string | undefined
  if (isText) {
    if (typeof raw[key] !== 'string') {
      throw new ProveHttpBodyError('invalid_multipart', `${at}.${key} must be a string`)
    }
    text = raw[key] as string
    if (FILE_REF_RE.test(text)) throw fileRefMisuse(`${at}.${key}`)
  }
  const bytes = isText ? Buffer.from(text!, 'utf8') : decodeStrictBase64(raw[key], `${at}.${key}`)
  const filename =
    raw['filename'] !== undefined ? headerText(raw['filename'], `${at}.filename`) : undefined
  const contentType =
    raw['contentType'] !== undefined
      ? headerText(raw['contentType'], `${at}.contentType`)
      : filename !== undefined || !isText
        ? 'application/octet-stream'
        : undefined
  return { name, filename, contentType, text, bytes }
}

function partHead(p: ParsedPart): string {
  let disposition = `form-data; name=${quoteParam(p.name)}`
  if (p.filename !== undefined) disposition += `; filename=${quoteParam(p.filename)}`
  const lines = [`Content-Disposition: ${disposition}`]
  if (p.contentType !== undefined) lines.push(`Content-Type: ${p.contentType}`)
  return lines.join('\r\n')
}

function parseParts(parts: unknown): readonly ParsedPart[] {
  if (!Array.isArray(parts) || parts.length === 0) {
    throw new ProveHttpBodyError(
      'invalid_multipart',
      'multipart must be a non-empty array of parts',
    )
  }
  return parts.map((p, i) => parsePart(p, i))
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
  const built = parseParts(parts).map(p => ({ head: partHead(p), body: p.bytes }))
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

/**
 * Structured `multipartParts` for the brokered byte transport: text parts keep `value`, binary parts carry canonical
 * `contentBase64` (PNG / JPEG / PDF / ZIP bytes travel as raw `Buffer`s, never through a UTF-8 text body). The broker
 * owns the boundary; the bound covers every part's bytes.
 */
export function buildMultipartParts(parts: unknown): readonly ProveMultipartWirePart[] {
  const parsed = parseParts(parts)
  assertBodyBound(parsed.reduce((n, p) => n + p.bytes.length + partHead(p).length, 0))
  return Object.freeze(
    parsed.map(p =>
      Object.freeze({
        name: p.name,
        ...(p.text !== undefined
          ? { value: p.text }
          : { contentBase64: p.bytes.toString('base64') }),
        ...(p.filename !== undefined ? { filename: p.filename } : {}),
        ...(p.contentType !== undefined ? { contentType: p.contentType } : {}),
      }),
    ),
  )
}

/**
 * Canonical, bounded, non-empty `bodyBase64` for the brokered byte transport (the broker sends it verbatim as
 * `Buffer` bytes, so arbitrary non-UTF-8 wire bodies arrive byte-exact).
 */
export function canonicalBodyBase64(text: unknown): string {
  const bytes = decodeBodyBase64(text)
  if (bytes.length === 0) {
    throw new ProveHttpBodyError('invalid_base64', 'bodyBase64 must decode to at least one byte')
  }
  return bytes.toString('base64')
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
