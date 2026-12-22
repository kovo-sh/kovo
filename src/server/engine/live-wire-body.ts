/**
 * Live seam wire shaping (split from `live-egress.ts`): structured in-memory request bodies (`multipartParts` /
 * `bodyBase64`) forwarded verbatim to the broker, round-isolated session jar handles, and the exact-value agent view
 * of a live response.
 *
 * The agent view is projected from the pre-heuristic raw capture through exact-value scrubbing of Kovo's own
 * broker-injected persona secrets ONLY: target-returned CSRF tokens, JWTs, reset tokens, signed URLs and cookies stay
 * readable. Persisted surfaces (store, transcripts, UI, receipts) keep their full heuristic `redact()`.
 */
import { isUtf8 } from 'node:buffer'
import { createHash } from 'node:crypto'
import { renderRecordedBody } from '../core/http/body-observation.ts'
import { factRequestHeadersWithDeclaredRouting } from '../boundary/transport/broker-request-send.ts'
import type { PersonaRoutingAttestation } from '../boundary/custody/vault-secret-needles.ts'
import type { RawCallerHeaders, ScrubbedOutboundHeaders } from '../core/http/header-planes.ts'
import { headerCI, hasMediaType, type HeaderBag } from '../core/http/header-read.ts'
import { multipartBoundaryOf } from '../protocol/codecs/multipart-envelope.ts'
import type { BrokerHttpRequest, BrokerMultipartPart } from '../boundary/transport/broker.ts'
import { exactScrubbedWireView } from '../boundary/transport/broker-exact-wire-view.ts'
import type { NamedSecret } from '../redact.ts'
import {
  attachRawCapture,
  readRawCapture,
  type EngineHttpRequest,
  type EngineHttpResponse,
  type EngineMultipartPart,
} from './engine-contracts.ts'

type BodyRequest = Pick<EngineHttpRequest, 'body' | 'multipartParts' | 'bodyBase64'>

const hasParts = (req: BodyRequest): boolean => (req.multipartParts?.length ?? 0) > 0

function toBrokerPart(p: EngineMultipartPart): BrokerMultipartPart {
  const binary = p.contentBase64 !== undefined
  return {
    name: p.name,
    ...(p.filename !== undefined ? { filename: p.filename } : {}),
    contentType:
      p.contentType ?? (binary ? 'application/octet-stream' : 'text/plain; charset=utf-8'),
    ...(p.value !== undefined ? { content: p.value } : {}),
    ...(binary ? { contentBase64: p.contentBase64 } : {}),
  }
}

/** Broker body fields for one engine request; at most one body shape is accepted (fails closed before any egress). */
export function brokerBodyFields(
  req: BodyRequest,
): Pick<BrokerHttpRequest, 'body' | 'multipartParts' | 'bodyBase64'> {
  const shapes = [req.body !== undefined, hasParts(req), req.bodyBase64 !== undefined]
  if (shapes.filter(Boolean).length > 1) {
    throw new TypeError(
      'Request body shapes body, multipartParts and bodyBase64 are mutually exclusive.',
    )
  }
  if (hasParts(req)) return { multipartParts: req.multipartParts!.map(toBrokerPart) }
  if (req.bodyBase64 !== undefined) return { bodyBase64: req.bodyBase64 }
  return req.body !== undefined ? { body: req.body } : {}
}

/** Text view of the request body for host request guards (multipart text values; decoded raw bytes). */
export function requestBodyTextView(req: BodyRequest): string | null {
  if (hasParts(req)) {
    const texts = req
      .multipartParts!.flatMap(p => [p.value, p.filename])
      .filter(v => v !== undefined)
    return JSON.stringify(texts)
  }
  if (req.bodyBase64 !== undefined) return Buffer.from(req.bodyBase64, 'base64').toString('utf8')
  return req.body ?? null
}

/** Every binary wire body the request sends (multipart file parts' bytes, or the raw `bodyBase64` bytes). */
export function requestBinaryPayloads(req: BodyRequest): readonly Buffer[] {
  if (req.bodyBase64 !== undefined) return [Buffer.from(req.bodyBase64, 'base64')]
  return (req.multipartParts ?? []).flatMap(p =>
    p.contentBase64 !== undefined ? [Buffer.from(p.contentBase64, 'base64')] : [],
  )
}

/** A content digest of wire bytes, rendered by the one body codec: the host hashed them and never read them. */
const digestFields = (base64: string): { readonly sha256: string; readonly bytes: number } => {
  const bytes = Buffer.from(base64, 'base64')
  return { sha256: createHash('sha256').update(bytes).digest('hex'), bytes: bytes.byteLength }
}
const digestOf = (base64: string): string =>
  renderRecordedBody({ kind: 'digest', ...digestFields(base64) })

/**
 * c60: a raw `bodyBase64` body as the host observed it. Bytes that are valid UTF-8 ARE text the host sent and read
 * (wire-identical to a `body` string): recorded verbatim, so the kernel reads them as observed. Any other bytes stay a
 * content digest (hashed, never read: the kernel reads the stand-in as unread and fails closed).
 */
const observedBytesOf = (base64: string): string => {
  const bytes = Buffer.from(base64, 'base64')
  return isUtf8(bytes) ? bytes.toString('utf8') : digestOf(base64)
}

/**
 * The broker's own multipart boundary off its outbound wire headers (the boundary the target parsed), or `null` when the
 * wire declares no single `multipart/form-data` boundary.
 */
function wireMultipartBoundary(wireHeaders: HeaderBag): string | null {
  const declared = headerCI(wireHeaders, 'content-type')
  if (!hasMediaType(wireHeaders, 'multipart/form-data')) return null
  return multipartBoundaryOf(declared, undefined)
}

/**
 * The recorded (fact-log / custody) request body: text bodies verbatim (a UTF-8 `bodyBase64` too, `observedBytesOf`).
 * Multipart parts are framed as the RFC 2046 envelope the broker sent (`encodeMultipartParts`: its part heads, under the
 * boundary its outbound `content-type` declares), each binary file part's content kept only as a content digest, so
 * transcripts and previews never carry raw upload bytes. With no wire boundary declared, every part is recorded as a
 * digest only (hashed, never read: the kernel and the args decoder fail closed on it).
 */
export function recordedRequestBody(req: BodyRequest, wireHeaders: HeaderBag): string | undefined {
  if (req.bodyBase64 !== undefined) return observedBytesOf(req.bodyBase64)
  if (!hasParts(req)) return req.body
  const boundary = wireMultipartBoundary(wireHeaders)
  if (boundary === null) {
    return renderRecordedBody({
      kind: 'parts',
      parts: req.multipartParts!.map(p => ({
        kind: 'digest' as const,
        ...digestFields(p.contentBase64 ?? Buffer.from(p.value ?? '', 'utf8').toString('base64')),
      })),
    })
  }
  const chunks: string[] = []
  for (const p of req.multipartParts!.map(toBrokerPart)) {
    const disposition = p.filename
      ? `form-data; name="${p.name}"; filename="${p.filename}"`
      : `form-data; name="${p.name}"`
    chunks.push(
      `--${boundary}\r\nContent-Disposition: ${disposition}\r\nContent-Type: ${p.contentType}\r\n\r\n`,
      p.contentBase64 !== undefined ? digestOf(p.contentBase64) : (p.content ?? ''),
      '\r\n',
    )
  }
  chunks.push(`--${boundary}--\r\n`)
  return chunks.join('')
}

/**
 * The fact's recorded request headers (C10V13-P0-1, `factRequestHeadersWithDeclaredRouting`: the caller's headers plus
 * the actor's declared routing headers the broker put on the wire), plus the broker's multipart `content-type` when the
 * request sent multipart parts: its generated boundary frames the recorded envelope ({@link recordedRequestBody}).
 */
export function factWireRequestHeaders(
  req: BodyRequest,
  callerHeaders: RawCallerHeaders,
  plane: ScrubbedOutboundHeaders<PersonaRoutingAttestation>,
): Record<string, string> {
  const out = factRequestHeadersWithDeclaredRouting(
    callerHeaders,
    plane.headers,
    plane.routingHeaders,
  )
  if (!hasParts(req) || wireMultipartBoundary(plane.headers) === null) return out
  for (const k of Object.keys(out)) if (k.toLowerCase() === 'content-type') delete out[k]
  out['content-type'] = headerCI(plane.headers, 'content-type')
  return out
}

/**
 * The live agent view of a response carrying a raw capture: body and headers from the pre-heuristic capture with only
 * the capture's exact secrets scrubbed. Responses without a capture are returned unchanged.
 */
export function projectExactScrubbedWireView(res: EngineHttpResponse): EngineHttpResponse {
  const raw = readRawCapture(res)
  if (!raw) return res
  const secrets: readonly NamedSecret[] = raw.secrets ?? []
  const view = exactScrubbedWireView(raw, secrets)
  return attachRawCapture({ ...res, headers: view.headers, bodyText: view.body }, raw)
}
