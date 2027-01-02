/**
 * In-memory `kovo.http` request bodies for `CodingProveHost` (`layer: verify`): `multipart` form-data and
 * `bodyBase64`. Strictly in-memory: part values come only from the script (`value` / `content` text or `base64` /
 * `contentBase64` bytes); a `filePath` key fails closed as `sandbox_api_misuse` and the host
 * filesystem is never read (an `@/path` text value is sent verbatim).
 *
 * Every shape is bounded by `PROVE_SCRIPT_IO_BUDGETS.requestBodyBytes` and parsed through one path
 * (`binaryCarrierBodyOf`): binary carriers ride the brokered transport as structured `multipartParts`
 * (`buildMultipartParts`) or canonical `bodyBase64` (`canonicalBodyBase64`), so PNG / PDF / ZIP bytes are sent as raw
 * `Buffer`s, byte-identical.
 */
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { createHash, randomBytes } from 'node:crypto'
import { isAnyArrayBuffer } from 'node:util/types'
import { assertNever } from '../../../shared/run-status.ts'
import {
  type Err,
  err,
  flatMapResult,
  isErr,
  mapResult,
  ok,
  type Result,
} from '../../core/fx/result.ts'
import { encodeWireMultipart } from '../../core/http/multipart-rfc2046.ts'
import type {
  RuntimeMultipartPart,
  RuntimeWireBody,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import type { BinaryCarrierProjection } from '../../protocol/request-body-encoder.ts'
import { restoreHandleCase } from './prove-handle-subst.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'

/**
 * One `multipart` part: text `value` (alias `content`) XOR binary `base64` (alias `contentBase64`), optional
 * `filename` / `contentType`. A `filePath` key fails closed; an `@/path` text value is literal bytes.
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

/** A request body that could not be built, so nothing was sent: a script sees both the code and the text. */
export interface BodyNotBuilt {
  readonly kind: 'body_not_built'
  readonly reasonCode: ProveSandboxMisuseCode
  readonly message: string
}

export const bodyNotBuilt = (
  reasonCode: ProveSandboxMisuseCode,
  message: string,
): Err<BodyNotBuilt> => err({ kind: 'body_not_built', reasonCode, message })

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
function decodeStrictBase64(text: unknown, field: string): Result<Buffer, BodyNotBuilt> {
  if (typeof text !== 'string') {
    return bodyNotBuilt('invalid_base64', `${field} must be a base64 string`)
  }
  const compact = text.replace(/\s+/g, '')
  if (!isStrictBase64(compact)) {
    return bodyNotBuilt('invalid_base64', `${field} is not valid standard base64`)
  }
  return ok(Buffer.from(compact, 'base64'))
}

function headerText(
  value: unknown,
  field: string,
  empty: 'refused' | 'allowed',
): Result<string, BodyNotBuilt> {
  if (typeof value !== 'string' || (empty === 'refused' && value.length === 0)) {
    const shape = empty === 'refused' ? 'a non-empty string' : 'a string'
    return bodyNotBuilt('invalid_multipart', `${field} must be ${shape}`)
  }
  if (HEADER_BREAK_RE.test(value)) {
    return bodyNotBuilt('invalid_multipart', `${field} must not contain CR, LF or NUL`)
  }
  return ok(value)
}

/** One validated part: the single parse path behind both the byte body and the structured wire parts. */
interface ParsedPart {
  readonly name: string
  readonly filename: string | undefined
  readonly contentType: string | undefined
  readonly text: string | undefined
  readonly bytes: Buffer
}

function parsePart(raw: unknown, index: number): Result<ParsedPart, BodyNotBuilt> {
  const at = `multipart[${index}]`
  if (!isPlainObject(raw)) return bodyNotBuilt('invalid_multipart', `${at} must be an object`)
  for (const key of Object.keys(raw)) {
    if (key === 'filePath')
      return bodyNotBuilt(
        'sandbox_api_misuse',
        `${at}.${key} is a file-path reference; parts are in-memory only (pass "value" text or "base64" bytes)`,
      )
    if (!Object.hasOwn(PART_KEYS, key)) {
      return bodyNotBuilt(
        'invalid_multipart',
        `${at}.${key} is not supported (in-memory parts only: ${Object.keys(PART_KEYS).join(', ')})`,
      )
    }
  }
  const name = headerText(raw['name'], `${at}.name`, 'refused')
  if (isErr(name)) return name
  const given = [...TEXT_KEYS, ...BYTE_KEYS].filter(k => raw[k] !== undefined)
  if (given.length !== 1) {
    return bodyNotBuilt(
      'invalid_multipart',
      `${at} needs exactly one of "value" | "content" (text) or "base64" | "contentBase64" (bytes)`,
    )
  }
  const key = given[0]!
  const isText = (TEXT_KEYS as readonly string[]).includes(key)
  let text: string | undefined
  if (isText) {
    if (typeof raw[key] !== 'string') {
      return bodyNotBuilt('invalid_multipart', `${at}.${key} must be a string`)
    }
    text = raw[key] as string
  }
  const bytes = isText
    ? ok(Buffer.from(text!, 'utf8'))
    : decodeStrictBase64(raw[key], `${at}.${key}`)
  if (isErr(bytes)) return bytes
  // `filename=""` is a real wire value (a file input with no file chosen): kept, never dropped.
  const filename =
    raw['filename'] !== undefined
      ? headerText(raw['filename'], `${at}.filename`, 'allowed')
      : ok(undefined)
  if (isErr(filename)) return filename
  const contentType =
    raw['contentType'] !== undefined
      ? mapResult(headerText(raw['contentType'], `${at}.contentType`, 'refused'), restoreHandleCase)
      : ok(filename.value !== undefined || !isText ? 'application/octet-stream' : undefined)
  if (isErr(contentType)) return contentType
  return ok({
    name: name.value,
    filename: filename.value,
    contentType: contentType.value,
    text,
    bytes: bytes.value,
  })
}

function parseParts(parts: unknown): Result<readonly ParsedPart[], BodyNotBuilt> {
  if (!Array.isArray(parts) || parts.length === 0) {
    return bodyNotBuilt('invalid_multipart', 'multipart must be a non-empty array of parts')
  }
  const parsed: ParsedPart[] = []
  for (const [i, raw] of parts.entries()) {
    const part = parsePart(raw, i)
    if (isErr(part)) return part
    parsed.push(part.value)
  }
  return ok(parsed)
}

/** A body of `bytes` bytes fits the in-memory bound. */
export function withinBodyBound(bytes: number): Result<void, BodyNotBuilt> {
  const max = PROVE_SCRIPT_IO_BUDGETS.requestBodyBytes
  if (bytes <= max) return ok(undefined)
  return bodyNotBuilt(
    'request_body_too_large',
    `request body is ${bytes} bytes; the in-memory body bound is ${max} bytes`,
  )
}

/** Frame `parsed` once through the one RFC 7578 serializer: a body it refuses never reaches the wire. */
function frameable(parsed: readonly ParsedPart[]): Result<void, BodyNotBuilt> {
  const framed = encodeWireMultipart(
    parsed.map(p => ({
      name: p.name,
      ...(p.filename !== undefined ? { filename: p.filename } : {}),
      contentType: p.contentType ?? null,
      content: p.bytes,
    })),
    `----KovoFormBoundary${randomBytes(12).toString('hex')}`,
  )
  switch (framed.kind) {
    case 'encoded':
      return ok(undefined)
    case 'refused':
      if (framed.reason === 'request_body_too_large')
        return bodyNotBuilt('request_body_too_large', framed.detail)
      return bodyNotBuilt('invalid_multipart', framed.detail)
    default:
      return assertNever(framed, 'WireMultipartEncoding')
  }
}

/**
 * Structured `multipartParts` for the brokered byte transport: text parts keep `value`, binary parts carry canonical
 * `contentBase64` (PNG / JPEG / PDF / ZIP bytes travel as raw `Buffer`s, never through a UTF-8 text body). The broker
 * owns the boundary; the parts are framed once here so an oversized body is refused before any wire write.
 */
export function buildMultipartParts(
  parts: unknown,
): Result<readonly RuntimeMultipartPart[], BodyNotBuilt> {
  const parsed = parseParts(parts)
  if (isErr(parsed)) return parsed
  return mapResult(frameable(parsed.value), () =>
    Object.freeze(
      parsed.value.map(p =>
        Object.freeze({
          name: p.name,
          // Zero bytes are the same wire bytes as empty text (the broker admits no empty `contentBase64`).
          ...(p.text !== undefined || p.bytes.length === 0
            ? { value: p.text ?? '' }
            : { contentBase64: p.bytes.toString('base64') }),
          ...(p.filename !== undefined ? { filename: p.filename } : {}),
          ...(p.contentType !== undefined ? { contentType: p.contentType } : {}),
        }),
      ),
    ),
  )
}

/**
 * Canonical, bounded, non-empty `bodyBase64` for the brokered byte transport (the broker sends it verbatim as
 * `Buffer` bytes, so arbitrary non-UTF-8 wire bodies arrive byte-exact).
 */
export function canonicalBodyBase64(text: unknown): Result<string, BodyNotBuilt> {
  return flatMapResult(decodeBodyBase64(text), bytes =>
    bytes.length === 0
      ? bodyNotBuilt('invalid_base64', 'bodyBase64 must decode to at least one byte')
      : ok(bytes.toString('base64')),
  )
}

/** Decode a `bodyBase64` request body (bounded). */
export function decodeBodyBase64(text: unknown): Result<Buffer, BodyNotBuilt> {
  return flatMapResult(decodeStrictBase64(text, 'bodyBase64'), bytes =>
    mapResult(withinBodyBound(bytes.length), () => bytes),
  )
}

/** Structured byte-transport body: exactly one of `multipartParts` / `bodyBase64` (never beside a text `body`). */
export type ProveWireBody = RuntimeWireBody

/**
 * The projected body of a request's binary carrier (`multipart` / `bodyBase64` / a byte `body`; the caller has already
 * refused conflicting carriers), or `undefined` when it carries none. `contentType: null` drops any script content type
 * (the broker owns the multipart boundary); `force` replaces a script content type.
 */
export function binaryCarrierBodyOf(
  raw: Readonly<Record<string, unknown>>,
): Result<BinaryCarrierProjection<ProveWireBody> | undefined, BodyNotBuilt> {
  const octet = { contentType: 'application/octet-stream', force: false } as const
  if (raw['multipart'] !== undefined && raw['multipart'] !== null) {
    return mapResult(buildMultipartParts(raw['multipart']), multipartParts => ({
      ...({ kind: 'wire', contentType: null, force: true } as const),
      wire: { multipartParts },
    }))
  }
  if (raw['bodyBase64'] !== undefined && raw['bodyBase64'] !== null) {
    return mapResult(canonicalBodyBase64(raw['bodyBase64']), bodyBase64 => ({
      ...({ kind: 'wire', ...octet } as const),
      wire: { bodyBase64 },
    }))
  }
  const bytes = bodyBytesOf(raw['body'])
  if (bytes === undefined) return ok(undefined)
  // An empty in-memory byte `body` is an empty text body (the broker admits no empty `bodyBase64`).
  if (bytes.byteLength === 0) return ok({ kind: 'text', text: '', ...octet })
  return ok({ kind: 'wire', wire: { bodyBase64: bytes.toString('base64') }, ...octet })
}

/** The bytes of a Fetch `BodyInit` byte carrier (`ArrayBuffer` or any `ArrayBufferView`), else `undefined`. */
function bodyBytesOf(body: unknown): Buffer | undefined {
  if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  return isAnyArrayBuffer(body) ? Buffer.from(body) : undefined
}

/** Secret-free transcript metadata for an in-memory body (never the raw bytes). */
export function bodyDigestOf(text: string): { readonly bytes: number; readonly sha256: string } {
  const buf = Buffer.from(text, 'utf8')
  return { bytes: buf.length, sha256: createHash('sha256').update(buf).digest('hex') }
}
