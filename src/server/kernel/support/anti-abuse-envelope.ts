/**
 * C107 W0 (R3-05, k2): the typed-code `2xx` denial reading. An exchange answering `2xx` is a denial only when its sealed
 * codec reading rests on an exact structured auth-denial code (`AUTH_DENIAL_CODE_KINDS` key). Message phrasing, status
 * hints and opaque numeric codes (`40022`) never type a denial (C107-SIGNOFF: a); any doubt fails closed.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import { foldSealedOutcome, foldStatus, outcomeIsOk } from './typed-outcome.ts'

/** The sealed `2xx` exchange is a codec denial on an exact structured auth-denial code (never prose or a number). */
export function typedEnvelopeDenial(view: EvidenceView, ref: AttestedExchangeRef): boolean {
  const sealed = foldSealedOutcome(view, ref)
  if (!(sealed.kind === 'denied' && sealed.basis === 'envelope')) return false // positive typed denial only
  const status = view.read(view.status(ref))
  if (!outcomeIsOk(foldStatus(status))) return false // a 2xx wire class only: never a REST 400 / 422 re-label
  const op = view.decodedOperation(ref)
  const text = view.rawBodyText(ref, 'response')
  const json = view.responseJson(ref)
  const type = view.wireHeaders(ref, 'response', 'content-type')
  if (!op.ok || 'kind' in text || 'kind' in json || 'kind' in type || type.length > 1) return false
  if (repeatsJsonKey(view.read(text))) return false // a last-wins fold hides a reading
  const decoded = decodeProtocolResponse(op.value, {
    status,
    headers: type.length === 1 ? { 'content-type': view.read(type[0]!) } : {},
    body: view.read(text),
    json: view.read(json),
  })
  return (
    decoded.outcome === 'denied' &&
    decoded.denial.basis === 'structured_code' &&
    decoded.denial.isTableCode
  )
}
