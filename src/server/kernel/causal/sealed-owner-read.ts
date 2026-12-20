/**
 * Sealed causal-arm readings shared by the evaluator stages (`layer: kernel`; pure, zero-I/O): the single sealed
 * `content-type` of a plane, an arm's response as a positional codec document, an owner read folded for the
 * small-domain value layer, and a request body read through the codec its sealed `content-type` names.
 */
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import type { SmallDomainOwnerRead } from './transition-value.ts'
import type { CodecDocument } from './entity-binding.ts'
import { probeBodyCodecOf, type ProbeBodyCodec } from './form-request-body.ts'
import { decodeHtmlFormDocument } from './html-form-document.ts'
import { htmlDomTextById, type HtmlDomTextReading } from '../../core/http/html-wire-codec.ts'

/** The single sealed `content-type` of one plane (`''`: none sent; `null`: unobserved or repeated). */
function sealedContentType(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  plane: 'request' | 'response',
): string | null {
  const values = p.view.wireHeaders(arm.ref, plane, 'content-type')
  if ('kind' in values || values.length > 1) return null
  const [only] = values
  return only === undefined ? '' : p.view.read(only)
}

/**
 * The arm's response read whole (an uncontradicted wire-body walk under a complete envelope, `null` otherwise): its
 * decoded JSON tree, or `not_json` (any other body).
 */
function wholeResponse(
  p: FactEvidenceProjection,
  arm: CustodyArm,
): { readonly kind: 'json'; readonly root: unknown } | { readonly kind: 'not_json' } | null {
  const walked = p.view.walkPayload(arm.ref, 'response', '')
  if (walked.kind === 'unwalked' && walked.fact.kind === 'contradicted') return null
  if (p.view.envelope(arm.ref).kind !== 'complete') return null
  const json = p.view.responseJson(arm.ref)
  return 'kind' in json ? { kind: 'not_json' } : { kind: 'json', root: p.view.read(json) }
}

/** The raw text of a response body under a single sealed `text/html` content type (`null`: anything else). */
function htmlBodyText(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const essence = sealedContentType(p, arm, 'response')?.split(';')[0]?.trim().toLowerCase()
  const text = p.view.rawBodyText(arm.ref, 'response')
  return essence !== 'text/html' || 'kind' in text ? null : p.view.read(text)
}

/**
 * The arm's complete raw-wire response as a positional codec document: its JSON tree, or (a single sealed `text/html`
 * content type and a non-JSON body) the page's named form controls (`./html-form-document.ts`, fail closed to
 * `html_document`). Anything else is `unobserved`.
 */
export function codecDocumentOf(p: FactEvidenceProjection, arm: CustodyArm): CodecDocument {
  const whole = wholeResponse(p, arm)
  if (whole === null) return { kind: 'unobserved' }
  if (whole.kind === 'json') return whole
  const html = htmlBodyText(p, arm)
  return html === null ? { kind: 'unobserved' } : decodeHtmlFormDocument(html)
}

/**
 * CC-R3 opt-in `html_dom_text`: an owner read of one element's text (`htmlDomTextById`) on a served substantive whole
 * HTML page (`served`, its reading possibly `absent` / `ambiguous`), a wire-credited `404`, or neither.
 */
export type DomTextOwnerRead =
  | { readonly kind: 'served'; readonly reading: HtmlDomTextReading }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unsettled' }

export function domTextRead(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  id: string,
): DomTextOwnerRead {
  const o = foldSealedOutcome(p.view, arm.ref)
  if (o.kind === 'ok' && o.payload === 'substantive') {
    const page = wholeResponse(p, arm)?.kind === 'not_json' ? htmlBodyText(p, arm) : null
    return page === null
      ? { kind: 'unsettled' }
      : { kind: 'served', reading: htmlDomTextById(page, id) }
  }
  return outcomeAdmits(o, 'not_found', 'credit') ? { kind: 'absent' } : { kind: 'unsettled' }
}

/**
 * A sealed owner read: a served whole JSON document or decidable HTML form page (Gap 2A W1: its forms bind the probe
 * only through `./small-domain-diff.ts`), a wire-credited `404`, or neither (truncated, duplicate key, ...).
 */
export function ownerRead(p: FactEvidenceProjection, arm: CustodyArm): SmallDomainOwnerRead {
  const o = foldSealedOutcome(p.view, arm.ref)
  if (o.kind === 'ok' && o.payload === 'substantive') {
    const document = codecDocumentOf(p, arm)
    return document.kind === 'json' || document.kind === 'html_form'
      ? { kind: 'served', url: arm.fact.pathAndQuery, document }
      : { kind: 'unsettled' }
  }
  return outcomeAdmits(o, 'not_found', 'credit') ? { kind: 'absent' } : { kind: 'unsettled' }
}

/**
 * An arm's sealed request body: absent or empty (`bodyless`), not read whole (`unread`), or its raw text with the codec
 * its single sealed `content-type` names (`codec: null`: an unobserved, repeated or unreadable media type).
 */
export type SealedRequestBody =
  | { readonly kind: 'bodyless' }
  | { readonly kind: 'unread' }
  | { readonly kind: 'text'; readonly codec: ProbeBodyCodec | null; readonly text: string }

export function sealedRequestBody(p: FactEvidenceProjection, arm: CustodyArm): SealedRequestBody {
  const body = p.view.rawBodyText(arm.ref, 'request')
  if ('kind' in body)
    return body.suffix === 'envelope_absent' ? { kind: 'bodyless' } : { kind: 'unread' }
  const text = p.view.read(body)
  if (text.length === 0) return { kind: 'bodyless' }
  const contentType = sealedContentType(p, arm, 'request')
  return { kind: 'text', codec: contentType === null ? null : probeBodyCodecOf(contentType), text }
}
