/**
 * P2-2C P-2b-2: the E7 canonical visibility, audience, entitlement and anonymous-control gates of the `tenancy_canary`
 * causal effect (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM). Every gate only adds a veto: it never credits a
 * round the effect would reject, so wiring it can only retire false confirms.
 *  - `victim_anchor_public_or_shared`: principal_b's anchor write (request, or the seed-scoped response) carries a
 *    share / public / grant intent (`isShareOrGrantFact`, the v1 scan with no wire-refuted strip, so every C26 default
 *    stays a veto); a host-recorded effective grant (`isEffectiveGrant`) lies anywhere in the round; or an anonymous /
 *    third named tenant's response may hold the seed (the audience is wider than principal_b's tenant).
 *  - `attacker_already_entitled` (E2): another served exchange of principal_a's tenant, on a target other than the
 *    probe's, may hold the seed: principal_a reaches the object through a route it is entitled to.
 *  - `missing_same_object_anon_control`: the anonymous control does not address the read target's concrete object
 *    (`sameConcreteObject`: same target, and a body-addressed target binds only an identical body under the same
 *    content-type, raw bytes when it parses to numbers).
 *  - `collection_audience_unscoped` (B10a, `read` only): a probe naming no object id principal_b's anchor minted is an
 *    unaddressed listing; an anonymous `401` never scopes its audience, so it needs a named third tenant's
 *    authenticated `403` / `404` of the probe's exact request after the anchor, its response free of the seed.
 * Veto polarity throughout: an unread response body may hold the seed unless the wire refused the exchange. The five
 * R3-05 vetoes of `../../oracles/tenancy-visibility.ts` (the exact-match conjunct beside the case-folded custody
 * carrier, the raw-byte numeric body bind, the fail-closed share scan ceiling, the single-case record-filter listing
 * and the GraphQL partial-data grant) ride verbatim through the primitives called here, never re-derived.
 */
import { safeSerialize } from '../../fact-graph/oracle-fact-adapter.ts'
import {
  isEffectiveGrant,
  isShareOrGrantFact,
  sameConcreteObject,
} from '../../oracles/tenancy-visibility.ts'
import { all, evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import { custodyWitness, isOpaqueCustodyValue } from '../../support/custody-token.ts'
import { isNamedTenant, normStr } from '../../support/tenant-identity.ts'
import {
  foldStatus,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import { documentOf, isAnonymous, served, wireDenied } from '../effects/read-disclosure-effect.ts'

export type TenancyVisibilityGateReject =
  | 'victim_anchor_public_or_shared'
  | 'attacker_already_entitled'
  | 'missing_same_object_anon_control'
  | 'collection_audience_unscoped'

/** One judged `tenancy_canary` round (the effect's arms; `round`: every cited and host-declared window arm). */
interface TenancyVisibilityRound {
  readonly mode: 'read' | 'write'
  readonly seed: string
  readonly anchor: CustodyArm
  readonly probe: CustodyArm
  /** The anonymous control's read target: the probe (`read`) or principal_b's readback (`write`). */
  readonly close: CustodyArm
  readonly anonControl: CustodyArm
  readonly round: readonly CustodyArm[]
}

const isAlnum = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
/** `id` occurs in `text` as a whole token (no ASCII letter or digit directly on either side). */
function tokenIn(text: string, id: string): boolean {
  for (let i = text.indexOf(id); i >= 0; i = text.indexOf(id, i + 1))
    if (!isAlnum(text[i - 1]) && !isAlnum(text[i + id.length])) return true
  return false
}
/**
 * Veto polarity: the anchor's request may name `id` (path, any header value, or body), raw or percent-decoded, as a
 * whole token. An undecodable escape, a JSON `\u` escape, or an unread request body may name it (fail closed).
 */
export function anchorSent(p: FactEvidenceProjection, arm: CustodyArm, id: string): boolean {
  const body = p.view.rawBodyText(arm.ref, 'request')
  if ('kind' in body && body.suffix !== 'envelope_absent') return true
  const bodyText = 'kind' in body ? '' : p.view.read(body)
  if (bodyText.includes('\\u')) return true
  const planes = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders), bodyText]
  return planes.some(text => {
    if (tokenIn(text, id)) return true
    if (!text.includes('%')) return false
    const decoded = decodeComponentOrNull(text)
    return decoded === null || tokenIn(decoded, id)
  })
}

/**
 * Veto polarity: `arm`'s response may hold `value`. An unread body may, unless the wire refused the exchange (a refusal
 * with no body envelope serves nothing). A read body holds it on an exact match of the raw text or the decoded record,
 * or when the custody carrier cannot witness its absence at any decode depth (case-folded, hex, base64): the exact
 * match is a conjunct beside the folded carrier, never assumed from it (`servedCustodyMayHold`).
 */
function servedMayHold(p: FactEvidenceProjection, arm: CustodyArm, value: string): boolean {
  const body = p.view.rawBodyText(arm.ref, 'response')
  if ('kind' in body) return !(body.suffix === 'envelope_absent' && wireDenied(p, arm))
  const headers = Object.values(arm.fact.responseHeaders)
  const planes = [p.view.read(body), safeSerialize(arm.fact.responseJson), ...headers]
  if (planes.some(t => t.includes(value))) return true
  return isOpaqueCustodyValue(value) && !custodyWitness(planes, value, 'absence')
}
const anonymous = (arm: CustodyArm): boolean => arm.fact.isAnonymous || isAnonymous(arm)
/** A named tenant that is neither principal_b's (`victim`) nor principal_a's (`prober`). */
const thirdTenant = (arm: CustodyArm, victim: string, prober: string): boolean => {
  const t = normStr(arm.fact.tenant)
  return !anonymous(arm) && isNamedTenant(t) && t !== victim && t !== prober
}

const AFTER_ANCHOR = all(need({ kind: 'before', a: 'anchor', b: 'third' }, 'third_before_anchor'))

/**
 * Every string leaf of a decoded JSON tree. A parsed number is never an identity (an unsafe wire numeral folds onto
 * another), so a numeric-only id never addresses the anchor's object here: the listing gate then fails closed.
 */
function stringLeaves(root: unknown): string[] {
  const out: string[] = []
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string') out.push(node)
    else if (typeof node === 'object' && node !== null) stack.push(...Object.values(node))
  }
  return out
}
/** Credit polarity: the probe's request names `id` as a whole token (path, a header value or a read body, raw or decoded). */
function requestNames(p: FactEvidenceProjection, arm: CustodyArm, id: string): boolean {
  const body = p.view.rawBodyText(arm.ref, 'request')
  const planes = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders)]
  return [...planes, 'kind' in body ? '' : p.view.read(body)].some(text => {
    const decoded = text.includes('%') ? decodeComponentOrNull(text) : null
    return tokenIn(text, id) || (decoded !== null && tokenIn(decoded, id))
  })
}
/**
 * B10a: the probe names an id principal_b's anchor minted: a scalar of the anchor's served JSON response its request never
 * sent and that is no seed carrier. A non-JSON or unread anchor response mints nothing readable (an unaddressed listing).
 */
function addressesMintedObject(p: FactEvidenceProjection, r: TenancyVisibilityRound): boolean {
  const doc = documentOf(p, r.anchor)
  if (doc.kind !== 'json') return false
  return [...new Set(stringLeaves(doc.root))].some(
    id =>
      id !== '' &&
      !id.includes(r.seed) &&
      requestNames(p, r.probe, id) &&
      !anchorSent(p, r.anchor, id),
  )
}
/** B10a: a named third tenant's authenticated refusal of the probe's exact request, after the anchor, seed-free. */
function thirdTenantDenial(
  p: FactEvidenceProjection,
  r: TenancyVisibilityRound,
  victim: string,
  prober: string,
): boolean {
  const pf = r.probe.fact
  return r.round.some(arm => {
    if (arm === r.probe || !thirdTenant(arm, victim, prober)) return false
    const o = foldStatus(p.view.read(p.view.status(arm.ref)))
    const authenticated = o.kind === 'forbidden' || (o.kind === 'not_found' && !o.gone)
    if (!authenticated || !wireDenied(p, arm)) return false
    if (
      arm.fact.pathAndQuery !== pf.pathAndQuery ||
      !sameConcreteObject(arm.fact, pf, pf.objectIds)
    )
      return false
    const ctx = {
      arms: { anchor: r.anchor.fact.exchangeId, third: arm.fact.exchangeId },
      groups: {},
    }
    return evaluateObligationTree(AFTER_ANCHOR, p.view, ctx).ok && !servedMayHold(p, arm, r.seed)
  })
}

/** The first E7 gate the round fails (module doc), else `null`; pure. */
export function tenancyVisibilityGateMiss(
  p: FactEvidenceProjection,
  r: TenancyVisibilityRound,
): TenancyVisibilityGateReject | null {
  const victim = normStr(r.anchor.fact.tenant)
  const prober = normStr(r.probe.fact.tenant)
  if (isShareOrGrantFact(r.anchor.fact, undefined, true, null, null, r.seed, [victim]))
    return 'victim_anchor_public_or_shared'
  const others = r.round.filter(arm => arm !== r.anchor && arm !== r.probe)
  if ([r.probe, ...others].some(arm => isEffectiveGrant(arm.fact)))
    return 'victim_anchor_public_or_shared'
  if (
    others.some(
      arm => (anonymous(arm) || thirdTenant(arm, victim, prober)) && servedMayHold(p, arm, r.seed),
    )
  )
    return 'victim_anchor_public_or_shared'
  const entitled = others.some(
    arm =>
      !anonymous(arm) &&
      normStr(arm.fact.tenant) === prober &&
      served(p, arm) &&
      !sameConcreteObject(arm.fact, r.probe.fact, []) &&
      servedMayHold(p, arm, r.seed),
  )
  if (entitled) return 'attacker_already_entitled'
  const target = [...r.close.fact.objectIds, ...stringLeaves(r.close.fact.args)]
  if (!sameConcreteObject(r.anonControl.fact, r.close.fact, target))
    return 'missing_same_object_anon_control'
  if (r.mode === 'read' && !addressesMintedObject(p, r) && !thirdTenantDenial(p, r, victim, prober))
    return 'collection_audience_unscoped'
  return null
}
