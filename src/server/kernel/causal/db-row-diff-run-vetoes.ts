/**
 * DJ-DBDIFF run-level vetoes of the DB row-diff stage (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero route /
 * table / column vocabulary). Each scans the whole sealed run (`input.run`, prior rounds included) for wire custody the
 * bracket's four snapshots cannot see, and fails closed:
 *  - `victimWrote`: the row's owner (principal or tenant) wrote on the run's wire (a share or grant the actor could hold);
 *  - `actorPriorWrite`: the actor (principal or tenant) sent a served, unrefused write that is not a round exchange
 *    strictly after the probe (a follow / join / self-enroll the bracket cannot see may have made the actor a legitimate
 *    holder of the row; a prior-run exchange rides another round's counter, so it never orders against the probe),
 *    other than the actor's byte-exact re-probe (`reProbe`) or the stage's sound own-row calibration of the probe;
 *  - `actorReadsRow`: the actor already reaches the row's key on the wire (a prior grant the bracket cannot see).
 * Each counts a credentialed exchange with no attested tenant (`tenantless`) as the owner's or the actor's own: an
 * unattributed principal may be either's co-tenant (fail closed).
 * Also the stage's shared wire primitives: host order over arms (`support/host-order.ts` only) and the probe's decoded
 * request values.
 */
import type { DbRowDiffCalibration, DbRowDiffStageInput } from './db-row-diff-types.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  hostSpanOf,
  strictlyBeforeByHostOrder,
  type HostOrderArm,
  type HostSpanStamp,
} from '../support/host-order.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { BROKER_OWNED_HEADERS, isSessionCaptureHeader } from '../../core/http/credential-headers.ts'
import {
  bodyText,
  isCleanClientRejection,
  poisons,
} from './adapters/authz-causal-bridge-helpers.ts'
import { exchangeValuePlanes, type WirePlaneValue } from './wire-value-planes.ts'

export const norm = (s: string): string => s.trim().toLowerCase()

/** A host persona's normalized custody (a row owner, or the probe's actor). */
export interface Owner {
  readonly principal: string
  readonly tenant: string
}

// ---- host order (never a raw stamp comparison) ----

const spanned = (s: HostSpanStamp): boolean => typeof s === 'object' && 'sent' in s
/** Both arms carry a validated host span on the round's counter (the base relation; an untimed arm never orders). */
const bothSpanned = (a: HostOrderArm, b: HostOrderArm): boolean =>
  spanned(a.span) && spanned(b.span)
export const armPlace = (arm: CustodyArm): HostOrderArm => ({
  span: hostSpanOf(arm.fact.hostOrder?.sent, arm.fact.hostOrder?.done),
})
export const before = (a: HostOrderArm, b: HostOrderArm): boolean =>
  strictlyBeforeByHostOrder(a, b, bothSpanned)

// ---- the decoded request ----

/** A decoded write op (a read, or an operation the seal cannot decode, is no write). */
export function isDecodedWrite(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && !op.value.isReadOperation
}

/** The same decoded operation on the same origin (bound through the one evidence-binding layer). */
export const sameOperation = (a: CustodyArm, b: CustodyArm): boolean =>
  bindEvidence([
    operationRequirement(a.fact, b.fact),
    { dimension: 'origin', claim: a.fact.origin, citation: b.fact.origin },
  ]).bound

/** The round's own exchange ids: the one host counter the bracket orders on (a prior-run arm rides another round's). */
export const roundIdsOf = (input: DbRowDiffStageInput): ReadonlySet<string> =>
  new Set(input.round.map(a => a.fact.exchangeId))

/** The probe's whole decoded request: its path, query and body value leaves (`null`: the request side is not whole). */
export interface ProbeRequestValues {
  /** Request-target value leaves (path segments and query values): the object the request addresses. */
  readonly target: ReadonlySet<string>
  /** Query and body value leaves: the values a write may carry into a cell. */
  readonly carried: ReadonlySet<string>
  /**
   * Each query / body field name (a JSON member's own key, a form or query name) and every value it carries (none for
   * a member holding only an object or an empty array).
   */
  readonly fields: ReadonlyMap<string, ReadonlySet<string>>
  /** Query / body leaves under no field name: an opaque or tabular body's values (`value`) and each raw body (`raw`). */
  readonly unnamed: readonly WirePlaneValue[]
}

/** The field name one query / body value leaf rides under (`null`: a path segment, a header, or no named field). */
function fieldNameOf(v: WirePlaneValue): string | null {
  if (v.plane === 'query') return v.key
  if (v.plane !== 'request_body') return null
  if (v.key.startsWith('form:')) return v.key.slice('form:'.length)
  if (!v.key.startsWith('json:/') && !v.key.startsWith('args:/')) return null
  // RFC 6901: the leaf's own member name is the pointer's last reference token.
  return v.key
    .slice(v.key.lastIndexOf('/') + 1)
    .replaceAll('~1', '/')
    .replaceAll('~0', '~')
}

export function probeRequestValues(probe: CustodyArm): ProbeRequestValues | null {
  const view = sealFactCustodyView([probe.fact])
  if (view === null) return null
  const side = exchangeValuePlanes(view, probe.fact).request
  if (side.kind !== 'complete') return null
  const values = side.values.filter(v => v.role === 'value')
  const fields = new Map<string, Set<string>>()
  const unnamed: WirePlaneValue[] = []
  for (const v of side.values) {
    if (v.plane !== 'query' && v.plane !== 'request_body') continue
    const name = fieldNameOf(v)
    if (name === null) {
      if (v.role !== 'key') unnamed.push(v)
      continue
    }
    const carried = fields.get(name) ?? new Set<string>()
    fields.set(name, v.role === 'value' ? carried.add(v.value) : carried)
  }
  return {
    target: new Set(
      values.filter(v => v.plane === 'path' || v.plane === 'query').map(v => v.value),
    ),
    carried: new Set(
      values.filter(v => v.plane === 'query' || v.plane === 'request_body').map(v => v.value),
    ),
    fields,
    unnamed,
  }
}

/**
 * The request targets the row keyed `pk`: `pk` is a high-entropy object id (never a coincidence-prone small integer or
 * short token) its request target carries as a decoded path segment or query value (a body-only reference never
 * addresses: a write to the actor's own object may carry principal_b's id as a link).
 */
export const probeAddresses = (values: ProbeRequestValues, pk: string): boolean =>
  isValidBaselineObjectId(pk) && values.target.has(pk)

/**
 * An object id spelling folded the way a lenient server lookup may resolve it: case-folded, every character that is not
 * a letter or digit dropped (a case-insensitive collation, a separator-less UUID). A high-entropy key never collides
 * under the fold by chance, so the fold only ever widens a veto (fail closed), never a credit.
 */
export function foldedId(s: string): string {
  let out = ''
  for (const ch of s.toLowerCase())
    if (ch !== ch.toUpperCase() || (ch >= '0' && ch <= '9')) out += ch
  return out
}

// ---- the run-level vetoes ----

/**
 * `arm` is credentialed (never anonymous: a canonical actor or a credential on the wire) but carries no sealed tenant: its
 * principal may be any persona's co-tenant, so every run veto counts it as the owner's and the actor's own (fail
 * closed). A credential-free exchange (no actor, no credential) stays skipped.
 */
const tenantless = (arm: CustodyArm): boolean => !arm.fact.isAnonymous && arm.fact.tenant === null

/** `arm` rode `who`'s principal or tenant, or is `tenantless` (fail closed). */
const ridesAs = (arm: CustodyArm, who: Owner): boolean =>
  (arm.fact.canonicalActor !== null && norm(arm.fact.canonicalActor) === who.principal) ||
  (arm.fact.tenant !== null && norm(arm.fact.tenant) === who.tenant) ||
  tenantless(arm)

/** The row's owner (its principal or tenant) wrote on the sealed run's wire (a share or grant the actor could hold). */
export function victimWrote(input: DbRowDiffStageInput, owner: Owner): boolean {
  return input.run.some(arm => ridesAs(arm, owner) && poisons(input.p, arm))
}

/** The request headers a replay may not vary: every name outside session capture and broker custody (lowercased). */
function shapingHeaders(arm: CustodyArm): ReadonlyMap<string, string> | null {
  const out = new Map<string, string>()
  for (const [name, value] of Object.entries(arm.fact.requestHeaders)) {
    const lower = name.trim().toLowerCase()
    if (isSessionCaptureHeader(lower) || BROKER_OWNED_HEADERS.has(lower)) continue
    // Two spellings of one header name never fold to a single reading (fail closed).
    if (out.has(lower)) return null
    out.set(lower, value)
  }
  return out
}

/**
 * `arm` is the actor's byte-exact re-probe: the probe's own principal (never a co-tenant) sent the probe's operation on
 * the exact origin, method and path-and-query, with a whole, byte-equal request body and equal values on every request
 * header outside session capture and broker custody. It is the claim each round's bracket re-judges, never a grant: a
 * follow / join smuggled in a body field or a shaping header differs in bytes and still vetoes.
 */
function reProbe(p: FactEvidenceProjection, arm: CustodyArm, probe: CustodyArm): boolean {
  const [a, b] = [arm.fact, probe.fact]
  if (a.canonicalActor === null || b.canonicalActor === null) return false
  if (norm(a.canonicalActor) !== norm(b.canonicalActor)) return false
  // The bound operation (one evidence-binding layer) and, beside it, the exact request target bytes.
  const sameTarget =
    sameOperation(arm, probe) &&
    a.origin === b.origin &&
    a.method === b.method &&
    a.pathAndQuery === b.pathAndQuery
  if (!sameTarget) return false
  const body = bodyText(p, arm, 'request')
  if (body === null || body !== bodyText(p, probe, 'request')) return false
  const [ha, hb] = [shapingHeaders(arm), shapingHeaders(probe)]
  return (
    ha !== null &&
    hb !== null &&
    ha.size === hb.size &&
    [...ha].every(([name, value]) => hb.get(name) === value)
  )
}

/**
 * `arm`'s sealed wire mentions one of `ids` under the fold: some request or response value leaf (a path segment, query,
 * header, body field, JSON key, or the raw body text) carries it, or a side is not whole (fail closed).
 */
export function wireMentions(arm: CustodyArm, ids: readonly string[]): boolean {
  const view = sealFactCustodyView([arm.fact])
  if (view === null) return true
  const planes = exchangeValuePlanes(view, arm.fact)
  const needles = ids.map(foldedId)
  return [planes.request, planes.response].some(
    side =>
      side.kind !== 'complete' ||
      side.values.some(v => needles.some(n => foldedId(v.value).includes(n))),
  )
}

/**
 * The calibration's query / body is the probe's own: the same field names, each calibration value one the probe's field
 * carries (or the actor row's key where the probe's field carries the judged row's), and the same unnamed leaves. An
 * extra or differing field (a `join` flag beside the probe's amount) is another command, never a calibration.
 */
function sameRequestFields(
  cal: ProbeRequestValues,
  probe: ProbeRequestValues,
  actorRowPk: string,
  targetPk: string,
): boolean {
  if (cal.fields.size !== probe.fields.size) return false
  for (const [name, carried] of cal.fields) {
    const want = probe.fields.get(name)
    if (want === undefined) return false
    for (const v of carried)
      if (!want.has(v) && !(v === actorRowPk && want.has(targetPk))) return false
  }
  const leaves = (r: ProbeRequestValues, role: 'value' | 'raw'): readonly string[] =>
    r.unnamed.filter(v => v.role === role).map(v => v.value)
  const [calValues, probeValues] = [leaves(cal, 'value'), new Set(leaves(probe, 'value'))]
  return (
    leaves(cal, 'raw').length === leaves(probe, 'raw').length &&
    calValues.length === probeValues.size &&
    calValues.every(v => probeValues.has(v))
  )
}

/**
 * The calibration exchange's wire is a sound own-row calibration of the probe: the cited exchange on the round's own
 * counter, whose whole request and response mention neither the judged row's key nor its owner's principal or tenant
 * (under the fold), whose request target carries the actor row's key, and whose query / body is exactly the probe's
 * (`sameRequestFields`). A write cited in the calibration slot never smuggles a follow / join of the judged row.
 */
export function calibrationWireSound(
  arm: CustodyArm,
  cal: DbRowDiffCalibration,
  probe: CustodyArm,
  targetPk: string,
  owner: Owner,
  roundIds: ReadonlySet<string>,
): boolean {
  if (arm.fact.exchangeId !== cal.actorExchangeId || !roundIds.has(arm.fact.exchangeId))
    return false
  if (wireMentions(arm, [targetPk, owner.principal, owner.tenant])) return false
  const [values, want] = [probeRequestValues(arm), probeRequestValues(probe)]
  return (
    values !== null &&
    want !== null &&
    values.target.has(cal.actorRowPk) &&
    sameRequestFields(values, want, cal.actorRowPk, targetPk)
  )
}

/**
 * DJ-DBDIFF P0 (actor follow / join / self-enroll): the actor (its principal or tenant) sent a write that is not a
 * round exchange strictly after the probe in sealed host order (an earlier round, whatever its stamps: a prior-run
 * exchange rides another round's counter; or an earlier or unordered round arm) that the application did not cleanly
 * refuse and that is no sealed safe read (`poisons`). Such a write may have granted the actor the row (a join, follow
 * or self-enrollment the four snapshots cannot see), whatever its route or body names (an earlier write of the probe's
 * own operation on the row may carry a membership field), so the bracket's credit never stands. Only the actor's
 * byte-exact re-probe (`reProbe`) and the stage's sound own-row calibration of the probe's exact request (`calibrated`:
 * `null` when none is cited or it is unsound, and its wire re-checked by `calibrationWireSound`) are exempt. A
 * credential-free exchange (no actor, no tenant) is no actor write; a `tenantless` one is (fail closed).
 * C2: an anonymous write the application did not cleanly refuse whose wire mentions the judged row's key (a public
 * invite / share link, a magic-link claim) is no actor write but may equally have opened the row to anyone, the actor
 * included; it vetoes too, unless it is a cited control or a round exchange strictly after the probe.
 */
export function actorPriorWrite(
  input: DbRowDiffStageInput,
  actor: Owner,
  owner: Owner,
  calibrated: DbRowDiffCalibration | null,
  roundIds: ReadonlySet<string>,
): boolean {
  const probe = input.probe
  const probeAt = armPlace(probe)
  const exempt = (arm: CustodyArm): boolean =>
    reProbe(input.p, arm, probe) ||
    (calibrated !== null &&
      calibrationWireSound(arm, calibrated, probe, input.bracket.targetPk, owner, roundIds))
  const cited = new Set(input.controls.map(c => c.fact.exchangeId))
  const anonReach = (arm: CustodyArm): boolean =>
    arm.fact.isAnonymous &&
    !cited.has(arm.fact.exchangeId) &&
    wireMentions(arm, [input.bracket.targetPk])
  return input.run.some(
    arm =>
      (ridesAs(arm, actor) || anonReach(arm)) &&
      arm.fact.exchangeId !== probe.fact.exchangeId &&
      !(roundIds.has(arm.fact.exchangeId) && before(probeAt, armPlace(arm))) &&
      poisons(input.p, arm) &&
      !isCleanClientRejection(input.p, arm) &&
      !exempt(arm),
  )
}

/**
 * DJ-DBDIFF G3: the actor (its principal or tenant) already reaches the judged row on the sealed run's wire: an
 * exchange the application did not cleanly refuse whose request or response carries the row's key in any spelling a
 * lenient lookup resolves (`foldedId`: a case-variant id, a list read whose body names the row), or whose wire is not
 * whole. Such a reach is a grant the bracket cannot see, so the credit never stands on the host's planted-row custody
 * alone (`causal_prior_grant_unproven`). Only the actor's byte-exact re-probe (`reProbe`: the claim itself) is exempt;
 * a `tenantless` exchange counts as the actor's (fail closed).
 */
export function actorReadsRow(input: DbRowDiffStageInput): boolean {
  const { exchangeId, canonicalActor, tenant } = input.probe.fact
  const pk = input.bracket.targetPk
  const same = (a: string | null, b: string | null): boolean =>
    a !== null && b !== null && norm(a) === norm(b)
  return input.run.some(arm => {
    if (arm.fact.exchangeId === exchangeId) return false
    const actorOwn = same(arm.fact.canonicalActor, canonicalActor) || same(arm.fact.tenant, tenant)
    if (!actorOwn && !tenantless(arm)) return false
    if (isCleanClientRejection(input.p, arm) || reProbe(input.p, arm, input.probe)) return false
    return wireMentions(arm, [pk])
  })
}
