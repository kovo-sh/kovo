/**
 * Live seam wire shaping (split from `live-egress.ts`): structured in-memory request bodies (`multipartParts` /
 * `bodyBase64`) forwarded verbatim to the broker, round-isolated session jar handles, and the exact-value agent view
 * of a live response.
 *
 * The agent view is projected from the pre-heuristic raw capture through exact-value scrubbing of Kovo's own
 * broker-injected persona secrets ONLY: target-returned CSRF tokens, JWTs, reset tokens, signed URLs and cookies stay
 * readable. Persisted surfaces (store, transcripts, UI, receipts) keep their full heuristic `redact()`.
 */
import { createHash } from 'node:crypto'
import type { BrokerHttpRequest, BrokerMultipartPart } from '../boundary/transport/broker.ts'
import { redactExactValues, type NamedSecret } from '../redact.ts'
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

const digestOf = (base64: string): string => {
  const bytes = Buffer.from(base64, 'base64')
  return `sha256:${createHash('sha256').update(bytes).digest('hex')} bytes:${bytes.byteLength}`
}

/**
 * The recorded (fact-log / custody) request body: text bodies verbatim; binary payloads only as a content digest, so
 * transcripts and previews never carry raw upload bytes.
 */
export function recordedRequestBody(req: BodyRequest): string | undefined {
  if (req.bodyBase64 !== undefined) return `[binary body ${digestOf(req.bodyBase64)}]`
  if (!hasParts(req)) return req.body
  return JSON.stringify(
    req.multipartParts!.map(p => ({
      name: p.name,
      ...(p.filename !== undefined ? { filename: p.filename } : {}),
      ...(p.contentType !== undefined ? { contentType: p.contentType } : {}),
      ...(p.contentBase64 !== undefined
        ? { content: digestOf(p.contentBase64) }
        : { value: p.value }),
    })),
  )
}

/**
 * Broker jar handle for a caller session key (`explore:3`, prove rounds): a deterministic 32-hex digest, so any key
 * maps onto the broker's handle alphabet and distinct keys never share a jar.
 */
export function brokerSessionHandle(session: string): string {
  if (session.trim().length === 0) throw new TypeError('session key must be a non-empty string.')
  return createHash('shake256', { outputLength: 16 }).update(session).digest('hex')
}

/**
 * The live agent view of a response carrying a raw capture: body and headers from the pre-heuristic capture with only
 * the capture's exact secrets scrubbed. Responses without a capture are returned unchanged.
 */
export function projectExactScrubbedWireView(res: EngineHttpResponse): EngineHttpResponse {
  const raw = readRawCapture(res)
  if (!raw) return res
  const secrets: readonly NamedSecret[] = raw.secrets ?? []
  const headers = Object.fromEntries(
    Object.entries(raw.headers).map(([k, v]) => [k, redactExactValues(v, secrets)]),
  )
  return attachRawCapture({ ...res, headers, bodyText: redactExactValues(raw.body, secrets) }, raw)
}
