/**
 * K4 canonical write acknowledgment: how a response acknowledges a request, read only through the RFC 9110 content
 * plane (`frameResponseWireBody` -> `contentBody`). Pure, sync, zero-I/O, no module state. It never reads a raw exchange
 * body: the caller hands it the response text its sealed EvidenceView shows (`FactCustodyView.responseText`: `''` = no
 * body, `null` = pre-parsed only, cut or unobservable).
 *
 * - `no_content`: RFC 9110 frames the response with no content (`204` 15.3.5, final-hop `HEAD` 9.3.2) and the capture
 *   conforms (zero bytes, an admitted `Content-Length`, no broker cut). A complete, EMPTY acknowledgment: it reads back
 *   nothing, so it never proves a state change by itself (a durable readback must).
 * - `content`: a complete raw-wire message body, with its lossless JSON decode when it is JSON (`json_absent` else).
 * - `unobserved`: a cut, lossy or unobservable body, a blind `304`, or a bodiless frame that broke its rule (bytes on a
 *   `204`, a non-zero length). Nothing about it is credited.
 */
import {
  assessEnvelopeCompleteness,
  contentBody,
  decodeRawWireJson,
  frameResponseWireBody,
  type ResponseFrame,
} from '../evidence-view/wire-completeness.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isWholeOkStatus } from './typed-outcome.ts'

/** The final-hop request line and header planes a response's RFC 9110 framing depends on. */
export type AckFrame = Pick<
  FactExchange,
  'method' | 'status' | 'pathAndQuery' | 'requestHeaders' | 'responseHeaders'
>

export type AckJson =
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'json_absent' }
export type WriteAck =
  | { readonly kind: 'no_content' }
  | { readonly kind: 'content'; readonly text: string; readonly json: AckJson }
  | { readonly kind: 'unobserved' }

const NO_CONTENT_ACK: WriteAck = Object.freeze({ kind: 'no_content' })
const UNOBSERVED_ACK: WriteAck = Object.freeze({ kind: 'unobserved' })
const JSON_ABSENT: AckJson = Object.freeze({ kind: 'json_absent' })

const frameOf = (x: AckFrame, status: number): ResponseFrame => ({
  method: x.method.toUpperCase(),
  status,
  target: x.pathAndQuery,
  requestHeaders: Object.entries(x.requestHeaders),
  responseHeaders: Object.entries(x.responseHeaders),
})

/** RFC 9110 frames `x`'s response with no content (`204`, final-hop `HEAD`, `304`), whatever its capture holds. */
export function framesNoContent(x: AckFrame): boolean {
  if (x.status === null) return false
  return (
    frameResponseWireBody('', undefined, frameOf(x, x.status), false).kind === 'framed_no_content'
  )
}

/** A write exchange's settlement planes (status, decoded outcome, typed denial, mask, job stub) beside its frame. */
export type AckedWrite = AckFrame &
  Pick<FactExchange, 'semanticOutcome' | 'hasTypedDenialError' | 'isMasked' | 'isJobStub'>
/** `202 Accepted` (async / pending) never acknowledges a committed write (named like `fact-graph/builder.ts`). */
const HTTP_ACCEPTED = 202

/**
 * THE write acknowledgment every write-crediting oracle reads (4D-04: `resource_scoped_rbac`'s write probe,
 * `self_role_grant`'s committed `M`): a settled whole-request 2xx (never `202` / a job stub / a per-item `207` / `208`,
 * c60-5f5dd12640) with semantic `ok`, no typed denial and no mask, framed by {@link writeAck}; anything else is
 * `unobserved`. Never body substance (a bare `{"success":true}` acks): each caller proves the effect elsewhere.
 */
export function writeAcknowledgement(x: AckedWrite, text: string | null): WriteAck {
  const clean =
    isWholeOkStatus(x.status) &&
    x.status !== HTTP_ACCEPTED &&
    !x.isJobStub &&
    x.semanticOutcome === 'ok' &&
    !x.hasTypedDenialError &&
    !x.isMasked
  return clean ? writeAck(x, text) : UNOBSERVED_ACK
}

/** The canonical acknowledgment of `x`'s response, over the sealed response `text` (see the module doc). */
export function writeAck(x: AckFrame, text: string | null): WriteAck {
  if (x.status === null || text === null) return UNOBSERVED_ACK
  const framed = frameResponseWireBody(text, undefined, frameOf(x, x.status), false)
  const content = contentBody(framed)
  if (content.kind !== 'raw_wire' || assessEnvelopeCompleteness(content).kind !== 'complete')
    return UNOBSERVED_ACK
  if (framed.kind === 'framed_no_content') return NO_CONTENT_ACK
  const decoded = decodeRawWireJson(framed)
  const json: AckJson = decoded.ok ? { kind: 'json', value: decoded.value } : JSON_ABSENT
  return { kind: 'content', text: content.text, json }
}
