/**
 * Brokered byte-transport request bodies for `CodingProveHost` (`layer: verify`).
 *
 * A byte-capable transport (`CodingProveHostOptions.send.byteBodies`) receives a script's binary body carriers
 * (`multipart`, `bodyBase64`, a non-empty `Uint8Array` `body`) as structured `multipartParts` (`buildMultipartParts`)
 * or canonical `bodyBase64` (`canonicalBodyBase64`), so PNG / PDF / ZIP bytes reach the wire byte-identical instead of
 * failing closed through the UTF-8 text projection. Every other call shape (and every carrier on a text-only
 * transport) stays on the strict `normalizeProveHttpCall` path.
 *
 * Recorded exchanges carry a secret-free text transcript of the wire body (text part values verbatim for mint-handle
 * custody, binary payloads only as a content digest); the original wire body is kept host-side per recorded exchange
 * so host settlement replays resend the exact bytes.
 */
import { createHash } from 'node:crypto'
import { isUint8Array } from 'node:util/types'

import {
  buildMultipartParts,
  canonicalBodyBase64,
  ProveHttpBodyError,
  type ProveMultipartWirePart,
} from './prove-http-body.ts'
import {
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
  type ProveHttpRequest,
} from './prove-sandbox-api.ts'

/** Structured byte-transport body: exactly one of `multipartParts` / `bodyBase64` (never beside a text `body`). */
export interface ProveWireBody {
  readonly multipartParts?: readonly ProveMultipartWirePart[]
  readonly bodyBase64?: string
}

export type ProveWireHttpRequest = ProveHttpRequest & ProveWireBody

const BINARY_CARRIERS = ['multipart', 'bodyBase64'] as const
const TEXT_CARRIERS = ['json', 'form', 'body'] as const
const WIRE_USAGE =
  'kovo.http(persona, url, { method, multipart: [{ name, value? | base64?, filename?, contentType? }] | bodyBase64 | body: Uint8Array })'

const isPlainRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const isSet = (raw: Record<string, unknown>, key: string): boolean =>
  raw[key] !== undefined && raw[key] !== null
/** A non-empty in-memory byte `body` (any realm); an empty one stays an empty text body. */
const isByteBody = (raw: Record<string, unknown>): boolean =>
  isUint8Array(raw['body']) && raw['body'].byteLength > 0

function withContentType(
  headers: Readonly<Record<string, string>> | undefined,
  value: string | null,
): Record<string, string> {
  const out: Record<string, string> = {}
  let present = false
  for (const [k, v] of Object.entries(headers ?? {})) {
    const isContentType = k.toLowerCase() === 'content-type'
    present ||= isContentType
    // Multipart (`value === null`): the transport owns the boundary, so a script content type is dropped.
    if (!(isContentType && value === null)) out[k] = v
  }
  if (value !== null && !present) out['content-type'] = value
  return out
}

/** The wire body of one binary carrier (bounded, strictly validated; refusals keep their structured reason). */
function wireBodyOf(raw: Record<string, unknown>, carrier: string): ProveWireBody {
  try {
    if (carrier === 'multipart') return { multipartParts: buildMultipartParts(raw['multipart']) }
    const value = raw[carrier]
    const b64 = isUint8Array(value)
      ? Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('base64')
      : value
    return { bodyBase64: canonicalBodyBase64(b64) }
  } catch (err) {
    if (!(err instanceof ProveHttpBodyError)) throw err
    throw new ProveSandboxApiMisuseError(`kovo.http: ${err.message}`, WIRE_USAGE, err.reasonCode)
  }
}

/**
 * Normalize one folded `kovo.http` call. With `byteBodies`, a binary carrier is lifted off the request object, the rest
 * of the call is normalized by the strict sandbox normalizer, and the carrier rides as a structured wire body.
 */
export function normalizeProveWireCall(
  first: unknown,
  second: unknown,
  byteBodies: boolean,
): { readonly persona: string; readonly req: ProveWireHttpRequest } {
  const inSecond = isPlainRecord(second)
  const raw = inSecond ? second : isPlainRecord(first) ? first : undefined
  const binary = raw
    ? [...BINARY_CARRIERS.filter(k => isSet(raw, k)), ...(isByteBody(raw) ? ['body'] : [])]
    : []
  if (!byteBodies || !raw || binary.length === 0) return normalizeProveHttpCall(first, second)
  const carriers = [...new Set([...binary, ...TEXT_CARRIERS.filter(k => isSet(raw, k))])]
  if (carriers.length > 1) {
    throw new ProveSandboxApiMisuseError(
      `kovo.http: set only one body carrier, got ${carriers.join(' + ')}`,
      WIRE_USAGE,
    )
  }
  const carrier = binary[0]!
  const rest = { ...raw }
  delete rest[carrier]
  const call = normalizeProveHttpCall(inSecond ? first : rest, inSecond ? rest : second)
  const body = wireBodyOf(raw, carrier)
  const contentType = body.multipartParts ? null : 'application/octet-stream'
  return {
    persona: call.persona,
    req: { ...call.req, headers: withContentType(call.req.headers, contentType), ...body },
  }
}

/** The structured wire body a request carries, if any. */
export function proveWireBodyOf(req: ProveWireBody): ProveWireBody | undefined {
  if (req.multipartParts !== undefined) return { multipartParts: req.multipartParts }
  return req.bodyBase64 !== undefined ? { bodyBase64: req.bodyBase64 } : undefined
}

/** Map every script-authored text of a wire body (part values / filenames); binary payloads are opaque bytes. */
export function mapProveWireBodyText(
  body: ProveWireBody,
  fn: (t: string) => string,
): ProveWireBody {
  if (!body.multipartParts) return body
  return {
    multipartParts: body.multipartParts.map(p => ({
      ...p,
      ...(p.value !== undefined ? { value: fn(p.value) } : {}),
      ...(p.filename !== undefined ? { filename: fn(p.filename) } : {}),
    })),
  }
}

const digestOf = (base64: string): string => {
  const bytes = Buffer.from(base64, 'base64')
  return `[binary sha256:${createHash('sha256').update(bytes).digest('hex')} bytes:${bytes.length}]`
}

/**
 * Secret-free, non-JSON text transcript of a wire body for the recorded exchange: text part values verbatim (mint
 * handles stay visible to custody), binary payloads as a content digest only.
 */
export function proveWireBodyTranscript(body: ProveWireBody): string {
  if (!body.multipartParts) return digestOf(body.bodyBase64 ?? '')
  return body.multipartParts
    .map(p => {
      const head = [`--part name=${JSON.stringify(p.name)}`]
      if (p.filename !== undefined) head.push(`filename=${JSON.stringify(p.filename)}`)
      if (p.contentType !== undefined) head.push(`type=${JSON.stringify(p.contentType)}`)
      return `${head.join('; ')}\r\n${p.value ?? digestOf(p.contentBase64 ?? '')}`
    })
    .join('\r\n')
}

/** Host-side wire body of each recorded exchange (settlement replays resend the exact bytes). */
const WIRE_BODY_OF_EXCHANGE = new WeakMap<object, ProveWireBody>()

export function rememberProveWireBody(exchange: object, body: ProveWireBody | undefined): void {
  if (body) WIRE_BODY_OF_EXCHANGE.set(exchange, body)
}

/** Replay fields of a recorded exchange: its wire body (text-mapped by `fn`), or nothing for text exchanges. */
export function replayProveWireBody(exchange: object, fn?: (t: string) => string): ProveWireBody {
  const body = WIRE_BODY_OF_EXCHANGE.get(exchange)
  if (!body) return {}
  return fn ? mapProveWireBodyText(body, fn) : body
}
