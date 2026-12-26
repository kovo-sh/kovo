/**
 * The ONE projection of a structured in-memory request body (`multipartParts` / `bodyBase64`) for every brokered hop (the
 * live seam, the Verify-Fix replay retest and the Gate-6 patch trial): the broker body fields that put its exact bytes on
 * the wire, their admission and sealing (`WireRequestBody`: binary payloads stay raw bytes), and the recorded (fact-log) request body + headers of what the broker sent.
 */
import { isUtf8 } from 'node:buffer'
import { createHash } from 'node:crypto'
import { renderRecordedBody } from '../../core/http/body-observation.ts'
import {
  asRawCallerHeaders,
  type RawCallerHeaders,
  type ScrubbedOutboundHeaders,
} from '../../core/http/header-planes.ts'
import { headerCI, hasMediaType, type HeaderBag } from '../../core/http/header-read.ts'
import type { WireRequestBody } from '../../core/http/wire-contracts.ts'
import { setContentType } from '../../protocol/request-body-encoder.ts'
import { containsWebshellSignature } from '../../../replay-spec.ts'
import type { RuntimeHttpRequest } from '../../core/ports/kovo-scan-runtime.ts'
import { wireMultipartClose, wireMultipartHead } from '../../core/http/multipart-rfc2046.ts'
import { multipartBoundaryOf } from '../../protocol/multipart-envelope.ts'
import type { PersonaRoutingAttestation } from '../custody/vault-secret-needles.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { factRequestHeadersWithDeclaredRouting } from './broker-request-send.ts'
import { encodeMultipartParts } from './broker-helpers.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type BrokerMultipartPart,
  type StagedOutboundHeaders,
} from './broker-types.ts'
import { hasDestructiveContent } from './request-admission.ts'

type BodyRequest = Pick<RuntimeHttpRequest, 'body' | 'multipartParts' | 'bodyBase64'>
type RequestPart = NonNullable<BodyRequest['multipartParts']>[number]

type BrokerBody = Pick<BrokerHttpRequest, 'body' | 'multipartParts' | 'bodyBase64'>

const hasParts = (req: BodyRequest | BrokerBody): boolean => (req.multipartParts?.length ?? 0) > 0

function toBrokerPart(p: RequestPart): BrokerMultipartPart {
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

/** Broker body fields for one request; at most one body shape is accepted (fails closed before any egress). */
export function brokerBodyFields(req: BodyRequest): BrokerBody {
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

/**
 * Strictly decode `bodyBase64` (canonical, non-empty base64; exclusive with `body` / `multipartParts`) and run the
 * content gates over both decodings. `null` when the request carries no raw binary body. A batch-pre-admitted request
 * (race burst) is refused: its batch admission never saw the decoded bytes.
 */
export function decodeBrokerBodyBase64(req: BrokerBody, preAdmitted: boolean): Buffer | null {
  if (req.bodyBase64 === undefined) return null
  if (preAdmitted) {
    throw new BrokerDenied(
      'bodyBase64 is not admitted on batch-pre-admitted (race burst) requests.',
    )
  }
  if (req.body !== undefined || hasParts(req)) {
    throw new BrokerDenied('bodyBase64 is mutually exclusive with body and multipartParts.')
  }
  const encoded = req.bodyBase64.trim()
  const bytes = Buffer.from(encoded, 'base64')
  if (bytes.length === 0 || bytes.toString('base64') !== encoded) {
    throw new BrokerDenied('Invalid bodyBase64 payload: canonical non-empty base64 is required.')
  }
  const views = `${bytes.toString('utf8')}\n${bytes.toString('latin1')}`
  if (hasDestructiveContent(views)) {
    throw new BrokerDenied('Binary body blocked by Kovo destructive-payload denylist.')
  }
  if (containsWebshellSignature(views)) {
    throw new BrokerDenied('Binary body blocked by Kovo webshell signature filter.')
  }
  return bytes
}

/** The admission view of a request: a raw binary body is admitted as its byte-exact latin1 text. */
export function admissionViewOf(req: BrokerHttpRequest, binary: Buffer | null): BrokerHttpRequest {
  return binary ? { ...req, body: binary.toString('latin1') } : req
}

/**
 * Seal the one wire body of a request, setting its content type on `headers`: the multipart boundary, or
 * `application/octet-stream` for a raw binary body whose caller named none. `binary` is the admitted `bodyBase64`.
 */
export function sealWireRequestBody(
  req: BrokerBody,
  binary: Buffer | null,
  headers: StagedOutboundHeaders,
): WireRequestBody {
  if (binary) {
    setContentType(headers, 'application/octet-stream', false)
    const contentType = headerCI(headers, 'content-type')
    return { kind: 'bytes', wireBytes: binary, contentType, partCount: 0, binaryPartCount: 0 }
  }
  const parts = req.multipartParts ?? []
  if (parts.length === 0)
    return req.body === undefined ? { kind: 'empty' } : { kind: 'utf8', text: req.body }
  const { body, contentType } = encodeMultipartParts(parts)
  setContentType(headers, contentType, true)
  if (typeof body === 'string') return { kind: 'utf8', text: body }
  const binaryPartCount = parts.filter(p => p.contentBase64 !== undefined).length
  return {
    kind: 'bytes',
    ...{ wireBytes: body, contentType, partCount: parts.length, binaryPartCount },
  }
}

/** What the transport writes for a sealed body (`undefined`: the request sends none). */
export function wirePayloadOf(body: WireRequestBody): string | Buffer | undefined {
  switch (body.kind) {
    case 'empty':
      return undefined
    case 'utf8':
      return body.text
    case 'bytes':
      return body.wireBytes
    default:
      return assertNever(body, 'WireRequestBody')
  }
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
 * Multipart parts are framed as the RFC 2046 envelope the broker sent (`wireMultipartHead`: its part heads, under the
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
    chunks.push(
      wireMultipartHead(boundary, p),
      p.contentBase64 !== undefined ? digestOf(p.contentBase64) : (p.content ?? ''),
      '\r\n',
    )
  }
  chunks.push(wireMultipartClose(boundary))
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
): RawCallerHeaders {
  const out = factRequestHeadersWithDeclaredRouting(
    callerHeaders,
    plane.headers,
    plane.routingHeaders,
  )
  if (!hasParts(req) || wireMultipartBoundary(plane.headers) === null) return out
  const unframed = Object.entries(out).filter(([k]) => k.toLowerCase() !== 'content-type')
  return asRawCallerHeaders({
    ...Object.fromEntries(unframed),
    'content-type': headerCI(plane.headers, 'content-type'),
  })
}
