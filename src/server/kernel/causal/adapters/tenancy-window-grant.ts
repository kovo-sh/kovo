/**
 * P2-2C P-2b-6: the `tenancy_canary` quiet-window grant predicate and the inert-refusal reading it shares with the
 * object-binding created-ID custody gate (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist).
 * A host-declared window exchange MAY have granted access unless the sealed wire rules it out:
 *  - a cookie-free served safe read (unchanged);
 *  - a wire denial (`wireDenied`) that hands nothing on (`refusalHandsNothingOn`; an unread, truncated or non-JSON
 *    denial body may hand on anything, so it stays a grant: R3-05 c60-c48cfc8098);
 *  - an INERT REFUSAL (`inertRefusal`): a safe read that is a clean, complete client rejection (`isCleanClientRejection`:
 *    the ONE shared refusal definition of the grant window and the authz bridge: a single-operation 4xx, a whole
 *    response envelope, no method override, no `Location` / `Refresh` / `Authorization` / `Set-Cookie`) whose response
 *    hands nothing on.
 * The grant window never reads a refused hop as an issuer, so a refusal handing a fresh token on (a pending ref, a
 * session value the prober then presents) stays a grant here: a refusal is inert only when every value it may have
 * handed on is an echo of its own request, a value principal_b's anchor response itself issued, or spelled by no other
 * request of the round. A non-JSON refusal body may hand on anything (never inert).
 */
import { isVolatileTransportHeader } from '../../support/request-credentials.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import {
  documentOf,
  requestCarries,
  served,
  wireDenied,
} from '../effects/read-disclosure-effect.ts'
import { isCleanClientRejection } from './authz-wire-helpers.ts'
import { headerPieces } from './grant-window-hops.ts'
import { setsCookie } from './query-swap-denial-redirect.ts'

/** One judged round: principal_b's anchor and every cited, host-declared window and prior-run arm. */
export interface TenancyWindowRound {
  readonly anchor: CustodyArm
  readonly round: readonly CustodyArm[]
}

/** Whether window exchange `arm` may have granted access (module doc). */
export const windowMayGrant = (
  p: FactEvidenceProjection,
  arm: CustodyArm,
  r: TenancyWindowRound,
): boolean =>
  !(arm.fact.isReadOperation && served(p, arm) && !setsCookie(arm)) &&
  !(wireDenied(p, arm) && refusalHandsNothingOn(p, arm, r)) &&
  !inertRefusal(p, arm, r)

/** A safe read refused cleanly (`isCleanClientRejection`) whose response hands nothing on (module doc). */
export const inertRefusal = (
  p: FactEvidenceProjection,
  arm: CustodyArm,
  r: TenancyWindowRound,
): boolean =>
  arm.fact.isReadOperation && isCleanClientRejection(p, arm) && refusalHandsNothingOn(p, arm, r)

/**
 * The values a response may hand on (veto polarity): every string and safe-integer leaf of its decoded JSON body and
 * every piece of every non-volatile response header; `null` when the body is unread, non-JSON or holds an unsafe
 * numeral (it may hand on any value).
 */
function handedValues(p: FactEvidenceProjection, arm: CustodyArm): string[] | null {
  const out: string[] = []
  const body = p.view.rawBodyText(arm.ref, 'response')
  if ('kind' in body) {
    if (body.suffix !== 'envelope_absent') return null
  } else if (p.view.read(body) !== '') {
    const doc = documentOf(p, arm)
    if (doc.kind !== 'json') return null
    const stack: unknown[] = [doc.root]
    while (stack.length > 0) {
      const node = stack.pop()
      if (typeof node === 'string') out.push(node)
      else if (typeof node === 'number') {
        if (!Number.isSafeInteger(node)) return null
        out.push(`${node}`)
      } else if (typeof node === 'object' && node !== null) stack.push(...Object.values(node))
    }
  }
  for (const [name, value] of Object.entries(arm.fact.responseHeaders))
    if (!isVolatileTransportHeader(name.trim().toLowerCase())) out.push(...headerPieces(value))
  return out
}

/** Veto polarity: `arm`'s request (target, a header value or its body) may spell `value`, case-folded, raw or decoded. */
function requestMaySpell(p: FactEvidenceProjection, arm: CustodyArm, value: string): boolean {
  const needle = value.toLowerCase()
  const spells = (text: string): boolean => {
    if (text.toLowerCase().includes(needle)) return true
    if (!text.includes('%')) return false
    const decoded = decodeComponentOrNull(text)
    return decoded === null || decoded.toLowerCase().includes(needle)
  }
  if ([arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders)].some(spells)) return true
  const body = p.view.rawBodyText(arm.ref, 'request')
  return 'kind' in body ? body.suffix !== 'envelope_absent' : spells(p.view.read(body))
}

/**
 * Every value `arm`'s response may hand on (`handedValues`) is an echo of its own request (`requestCarries`: the sender
 * already held it), an exact value principal_b's anchor response issued (the anchor-minted id a refusal names is the
 * claimed target, never a grant: the grant window never reads the anchor as the probe's issuer either), or spelled by
 * no other request of the round (case-folded, raw or decoded; an unread request body may spell anything).
 */
export function refusalHandsNothingOn(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  r: TenancyWindowRound,
): boolean {
  const handed = handedValues(p, arm)
  if (handed === null) return false
  const anchorIssued = new Set(handedValues(p, r.anchor) ?? [])
  const others = r.round.filter(a => a !== arm && a !== r.anchor)
  return handed.every(
    v =>
      v === '' ||
      requestCarries(p, arm, v) === true ||
      anchorIssued.has(v) ||
      !others.some(a => requestMaySpell(p, a, v)),
  )
}
