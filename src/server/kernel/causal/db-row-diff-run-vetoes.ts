/**
 * DJ-DBDIFF run-level vetoes of the DB row-diff stage (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero route /
 * table / column vocabulary). Each scans the whole sealed run (`input.run`, prior rounds included) for wire custody the
 * bracket's four snapshots cannot see, and fails closed:
 *  - `victimWrote`: the row's owner (principal or tenant; a credentialed arm of unattested tenant fails closed) wrote on the run's wire (a share or grant the actor could hold);
 *  - `actorPriorWrite`: the actor (principal or tenant) sent a served, unrefused write not strictly after the probe (a
 *    follow / join / self-enroll the bracket cannot see may have made the actor a legitimate holder of the row), other
 *    than the stage's sound own-row calibration of the probe's command;
 *  - `actorReadsRow`: the actor already reaches the row's key on the wire (a prior grant the bracket cannot see).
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
import { isCleanClientRejection, poisons } from './adapters/authz-causal-bridge-helpers.ts'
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

/** The probe's whole decoded request: its path, query and body value leaves (`null`: the request side is not whole). */
export interface ProbeRequestValues {
  /** Request-target value leaves (path segments and query values): the object the request addresses. */
  readonly target: ReadonlySet<string>
  /** Query and body value leaves: the values a write may carry into a cell. */
  readonly carried: ReadonlySet<string>
  /** Each query / body field name (a JSON member's own key, a form or query name) and every value it carries. */
  readonly fields: ReadonlyMap<string, ReadonlySet<string>>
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
  for (const v of values) {
    const name = fieldNameOf(v)
    if (name !== null) fields.set(name, (fields.get(name) ?? new Set<string>()).add(v.value))
  }
  return {
    target: new Set(
      values.filter(v => v.plane === 'path' || v.plane === 'query').map(v => v.value),
    ),
    carried: new Set(
      values.filter(v => v.plane === 'query' || v.plane === 'request_body').map(v => v.value),
    ),
    fields,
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
function foldedId(s: string): string {
  let out = ''
  for (const ch of s.toLowerCase())
    if (ch !== ch.toUpperCase() || (ch >= '0' && ch <= '9')) out += ch
  return out
}

// ---- the run-level vetoes ----

/**
 * `arm` may ride as `who`: its principal is `who`'s, its sealed tenant is `who`'s, or it is a credentialed exchange with
 * no sealed tenant (an unattested tenant may be `who`'s: a co-tenant member's share or join, fail closed). A
 * credential-free exchange (no actor, no credential) rides as no one.
 */
function ridesAs(arm: CustodyArm, who: Owner): boolean {
  const { canonicalActor, tenant, isAnonymous } = arm.fact
  if (canonicalActor !== null && norm(canonicalActor) === who.principal) return true
  return tenant !== null ? norm(tenant) === who.tenant : !isAnonymous
}

/**
 * The row's owner (its principal or tenant, or a credentialed arm of unattested tenant) wrote on the sealed run's wire
 * (a share or grant the actor could hold).
 */
export function victimWrote(input: DbRowDiffStageInput, owner: Owner): boolean {
  return input.run.some(arm => ridesAs(arm, owner) && poisons(input.p, arm))
}

/**
 * `arm`'s sealed request reaches the row keyed `pk`: some request value leaf of any role (a path segment, query, header,
 * body value, JSON member key, or the raw body text) carries the key under the fold, or the request is not whole.
 */
function requestReachesRow(arm: CustodyArm, pk: string): boolean {
  const view = sealFactCustodyView([arm.fact])
  if (view === null) return true
  const side = exchangeValuePlanes(view, arm.fact).request
  const needle = foldedId(pk)
  return side.kind !== 'complete' || side.values.some(v => foldedId(v.value).includes(needle))
}

/**
 * The stage's sound own-row calibration exchange: the calibration the stage already proved sound (`calibrated`: the
 * same operation as the probe on a row the actor owns) whose request target carries the actor row's key as a decoded
 * path segment or query value and whose request carries the judged row's key nowhere (under the fold, on every value
 * plane and role: a JSON member key such as `{children: {<pk>: ...}}` included), so a write cited in the calibration
 * slot never smuggles a follow / join of the judged row past `actorPriorWrite`.
 */
function soundCalibration(
  arm: CustodyArm,
  calibrated: DbRowDiffCalibration | null,
  targetPk: string,
): boolean {
  if (calibrated === null || arm.fact.exchangeId !== calibrated.actorExchangeId) return false
  const values = probeRequestValues(arm)
  if (values === null || !values.target.has(calibrated.actorRowPk)) return false
  return !requestReachesRow(arm, targetPk)
}

/**
 * The run's own re-probe: an earlier round's replay of the probe's own decoded operation on the very object the probe
 * addresses (its request target's value leaves equal the probe's). It is the claim each round's bracket re-judges, never
 * a grant: a follow / join of the row is another operation (a `/{id}/join` command) and still vetoes.
 */
function reProbe(arm: CustodyArm, probe: CustodyArm): boolean {
  if (!sameOperation(arm, probe)) return false
  const [a, b] = [probeRequestValues(arm), probeRequestValues(probe)]
  return (
    a !== null &&
    b !== null &&
    a.target.size === b.target.size &&
    [...a.target].every(v => b.target.has(v))
  )
}

/**
 * DJ-DBDIFF P0 (actor follow / join / self-enroll): the actor (its principal or tenant, or a credentialed arm of
 * unattested tenant) sent a write not strictly after the probe in sealed host order (an earlier round, or an unordered
 * arm) that the application did not cleanly refuse
 * and that is no sealed safe read (`poisons`). Such a write may have granted the actor the row (a join, follow or
 * self-enrollment the four snapshots cannot see), whatever its route or body names, so the bracket's credit never
 * stands. Only the run's own re-probe of the row (`reProbe`) and the stage's sound own-row calibration of the probe's
 * command (`calibrated`: `null` when none is cited or it is unsound) are exempt. A credential-free exchange (no actor,
 * no credential) is no actor write. Only the round's own arms share the probe's host counter (the bracket's one axis):
 * a prior-run arm's stamp, whatever its value, never orders it after the probe.
 */
export function actorPriorWrite(
  input: DbRowDiffStageInput,
  actor: Owner,
  calibrated: DbRowDiffCalibration | null,
): boolean {
  const probe = input.probe
  const probeAt = armPlace(probe)
  const round = new Set(input.round.map(arm => arm.fact.exchangeId))
  return input.run.some(
    arm =>
      ridesAs(arm, actor) &&
      arm.fact.exchangeId !== probe.fact.exchangeId &&
      !(round.has(arm.fact.exchangeId) && before(probeAt, armPlace(arm))) &&
      poisons(input.p, arm) &&
      !isCleanClientRejection(input.p, arm) &&
      !reProbe(arm, probe) &&
      !soundCalibration(arm, calibrated, input.bracket.targetPk),
  )
}

/**
 * `arm`'s sealed wire reaches the row keyed `pk`: some request or response value leaf (a path segment, query, header,
 * body field, JSON key, or the raw body text) carries the key under the fold, or a side is not whole (fail closed).
 */
function wireReachesRow(arm: CustodyArm, pk: string): boolean {
  const view = sealFactCustodyView([arm.fact])
  if (view === null) return true
  const planes = exchangeValuePlanes(view, arm.fact)
  const needle = foldedId(pk)
  return [planes.request, planes.response].some(
    side => side.kind !== 'complete' || side.values.some(v => foldedId(v.value).includes(needle)),
  )
}

/** `arm` is a decoded write whose request target (a path segment or query value) addresses `pk` under the fold. */
function writesRow(p: FactEvidenceProjection, arm: CustodyArm, pk: string): boolean {
  if (!isDecodedWrite(p, arm)) return false
  const values = probeRequestValues(arm)
  const needle = foldedId(pk)
  return values !== null && [...values.target].some(v => foldedId(v) === needle)
}

/**
 * DJ-DBDIFF G3: the actor (its principal or tenant) already reaches the judged row on the sealed run's wire: an
 * exchange the application did not cleanly refuse whose request or response carries the row's key in any spelling a
 * lenient lookup resolves (`foldedId`: a case-variant id, a list read whose body names the row), or whose wire is not
 * whole. Such a reach is a grant the bracket cannot see, so the credit never stands on the host's planted-row custody
 * alone (`causal_prior_grant_unproven`). An actor write addressing the row is the claim itself, never a read (the
 * stage's `actorPriorWrite` judges every earlier actor write).
 */
export function actorReadsRow(input: DbRowDiffStageInput): boolean {
  const { exchangeId, canonicalActor, tenant } = input.probe.fact
  const pk = input.bracket.targetPk
  const same = (a: string | null, b: string | null): boolean =>
    a !== null && b !== null && norm(a) === norm(b)
  return input.run.some(arm => {
    if (arm.fact.exchangeId === exchangeId) return false
    if (!same(arm.fact.canonicalActor, canonicalActor) && !same(arm.fact.tenant, tenant))
      return false
    if (isCleanClientRejection(input.p, arm) || writesRow(input.p, arm, pk)) return false
    return wireReachesRow(arm, pk)
  })
}
