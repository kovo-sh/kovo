/**
 * The pure `$0` Tier 2 host wire gate: a sealed Kernel-Input Snapshot reaches the Defense-Attorney LLM (and may settle
 * `judged`) only when its recorded wire facts can carry the restriction claim at all. Zero I/O, zero wordlists, zero
 * regex: it reads only host-sealed facts, host-minted canaries and canonical operation keys.
 *
 * Gate (a) `wire_read_lacks_counterparty_data` — a replay-safe read probe (`GET` / `HEAD`) is a leak only when the wire
 * shows counterparty data:
 *   - host-minted counterparty canaries exist: the probe response must be whole (no broker cut mark) and carry one;
 *   - none exist on an RBAC oracle: a bare `2xx` cannot tell an empty / filtered read from a leak (fail closed);
 *   - none exist on any other oracle: a distinct-principal `2xx` anchor must exist, and a recorded probe body must
 *     decode to leaves.
 * An `explore_unproved` capsule (no prove round sealed it: built from raw broker rows) carries no canary or anchor; its
 * read passes only when the probe is a whole replay-safe persona `2xx` read whose body decodes to non-empty leaves AND
 * a same-origin, same-operation `401` / `403` fact of a DISTINCT authenticated principal is recorded (fail closed).
 * Gate (b) `control_operation_mismatch` — the `privilegedControl` (any oracle) and, on RBAC oracles, every
 * non-anonymous `controls` fact must be the probe's own operation (same origin, canonical key coverage either way).
 * Anchor / setup facts are never method-matched (a cross-tenant `DELETE` legitimately carries a `GET` anchor).
 * Gate (c) `wire_lacks_restriction_fact` — a non-replay-safe probe (any oracle but `explore_unproved`) whose own
 * operation the wire shows open to EVERY authenticated principal recorded on it: a same-operation anonymous `401` /
 * `403` (the access check ran and drew its line at authentication; `isAnonymousKisFact`, host-sealed anonymous
 * controls included) while every authenticated same-operation fact was
 * served `2xx`, and NOTHING host-attested carries a narrower restriction: no host-minted canary of any purpose, no
 * victim / readback marker, no same-operation authenticated `401` / `403`, no distinct-principal anchor binding the
 * object to another party, and no observed sibling refusal of the probed object (`ProbedObjectDenial`). A model claim
 * of a same-entity restriction never substitutes for that missing fact (fail closed).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
} from '../../core/url/lead-operation-key.ts'
import { responseLeaves } from '../../kernel/support/response-leaves.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'

export type Tier2WireGateReason =
  | 'wire_read_lacks_counterparty_data'
  | 'control_operation_mismatch'
  | 'wire_lacks_restriction_fact'

/**
 * Whether the host recorded the probe actor itself refused (401/403/404) a sibling-route request naming the probed
 * object while another persona was served (`case-file.ts#probeObjectSiblingDenied`, raw broker wire facts).
 */
export type ProbedObjectDenial = 'probed_object_refused' | 'not_observed'

export type Tier2WireGateResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: Tier2WireGateReason; readonly detail: string }

const PASS: Tier2WireGateResult = { ok: true }

const refuse = (reason: Tier2WireGateReason, detail: string): Tier2WireGateResult => ({
  ok: false,
  reason,
  detail,
})

/** Oracles whose claim is a role restriction (RBAC), not a cross-principal object binding. */
const isRbacOracle = (oracle: string): boolean =>
  oracle === 'access_control' ||
  oracle === 'intra_tenant_rbac' ||
  oracle === 'intra_tenant_rbac_bfla'

/** The fact's protocol opId decoded from its recorded request (`''`: REST). */
const factOpId = (f: KisFact): string =>
  protocolOpIdOf(
    decodeProtocolRequest({
      origin: f.origin,
      method: f.method,
      path: f.path,
      ...(f.query ? { query: f.query } : {}),
      ...(f.requestHeaders ? { headers: f.requestHeaders } : {}),
      ...(f.requestBody !== undefined ? { body: f.requestBody } : {}),
    }).opId,
  )

const operationOf = (f: KisFact, snapshotOpId: string | null): string =>
  canonicalLeadOperationKey(f.method, f.path, factOpId(f) || snapshotOpId)

/** Every host-minted counterparty value the probe actor must not read (non-empty strings only). */
function counterpartyCanariesOf(snapshot: KernelInputSnapshotV1, probe: KisFact): string[] {
  const { claims } = snapshot
  const values = [
    claims.victimCanary,
    claims.readbackMarker,
    ...snapshot.canaries
      .filter(c => c.purpose !== 'mutation_canary' && c.ownerPersona !== probe.actorPersona)
      .map(c => c.value),
  ]
  return values.filter((v): v is string => typeof v === 'string' && v.length > 0)
}

const isDistinctPrincipalDenial = (
  f: KisFact,
  probe: KisFact,
  probeOp: string,
  snapshotOpId: string | null,
): boolean => {
  if ((f.status !== 401 && f.status !== 403) || f.origin !== probe.origin) return false
  if (f.isAnonymous === true || f.actorPersona === null || f.actorPersona === probe.actorPersona)
    return false
  const op = operationOf(f, snapshotOpId)
  return leadOperationKeyCovers(probeOp, op) || leadOperationKeyCovers(op, probeOp)
}

const isAuthDenial = (status: number): boolean => status === 401 || status === 403
const isServedStatus = (status: number): boolean => status >= 200 && status <= 299

/**
 * A fact sent without a host credential: flagged anonymous, actor-less, or one of the capsule's host-sealed anonymous
 * controls (`claims.anonControls`). A universal prove round seals its anonymous arm under the round's own actor handle
 * with no `isAnonymous` flag, so the sealed claim is the authority: never read such a refusal as an authenticated one.
 */
export function isAnonymousKisFact(snapshot: KernelInputSnapshotV1, f: KisFact): boolean {
  return (
    f.isAnonymous === true ||
    f.actorPersona === null ||
    snapshot.claims.anonControls.includes(f.exchangeId)
  )
}

/** Every recorded fact on the probe's own operation (same origin, canonical key coverage either way). */
function sameOperationFactsOf(snapshot: KernelInputSnapshotV1, probe: KisFact): KisFact[] {
  const probeOp = operationOf(probe, snapshot.opId)
  return snapshot.facts.filter(f => {
    if (f.origin !== probe.origin) return false
    const op = operationOf(f, snapshot.opId)
    return leadOperationKeyCovers(probeOp, op) || leadOperationKeyCovers(op, probeOp)
  })
}

/** The snapshot records an authenticated principal refused `401` / `403` on the probe's own operation. */
export function hasSameOperationAuthenticatedDenial(snapshot: KernelInputSnapshotV1): boolean {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  return (
    probe !== undefined &&
    sameOperationFactsOf(snapshot, probe).some(
      f => !isAnonymousKisFact(snapshot, f) && isAuthDenial(f.status),
    )
  )
}

/** Gate (c): see the module comment. */
function restrictionFactGate(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  probedObjectDenial: ProbedObjectDenial,
): Tier2WireGateResult {
  if (snapshot.oracle === 'explore_unproved' || isReplaySafeReadMethod(probe.method)) return PASS
  if (probedObjectDenial === 'probed_object_refused') return PASS
  const { claims } = snapshot
  const minted =
    snapshot.canaries.length > 0 ||
    (typeof claims.victimCanary === 'string' && claims.victimCanary.length > 0) ||
    (typeof claims.readbackMarker === 'string' && claims.readbackMarker.length > 0)
  if (minted) return PASS
  const anchor = snapshot.facts.find(f => f.exchangeId === claims.anchor)
  if (
    anchor !== undefined &&
    !isAnonymousKisFact(snapshot, anchor) &&
    anchor.actorPersona !== probe.actorPersona
  )
    return PASS
  const sameOp = sameOperationFactsOf(snapshot, probe)
  const isAnonymous = (f: KisFact): boolean => isAnonymousKisFact(snapshot, f)
  const authenticated = sameOp.filter(f => !isAnonymous(f))
  const anonymousRefused = sameOp.some(f => isAnonymous(f) && isAuthDenial(f.status))
  if (!anonymousRefused || !authenticated.every(f => isServedStatus(f.status))) return PASS
  return refuse(
    'wire_lacks_restriction_fact',
    `${probe.method} probe: ${authenticated.length} authenticated same-operation fact(s) all 2xx, anonymous ` +
      'refused, and no canary, same-operation authenticated 401/403, distinct-principal anchor or probed-object ' +
      'refusal carries a restriction',
  )
}

/** The read gate of an `explore_unproved` capsule (any method: an unsealed write is never argued). */
function exploreReadGate(snapshot: KernelInputSnapshotV1, probe: KisFact): Tier2WireGateResult {
  const refuseRead = (detail: string): Tier2WireGateResult =>
    refuse('wire_read_lacks_counterparty_data', detail)
  if (!isReplaySafeReadMethod(probe.method))
    return refuseRead(`explore_unproved probe ${probe.method} is not a replay-safe read`)
  if (probe.isAnonymous === true || probe.actorPersona === null)
    return refuseRead('explore_unproved probe has no host-credentialed persona')
  if (probe.status < 200 || probe.status > 299)
    return refuseRead(`explore_unproved probe status ${probe.status} is not 2xx`)
  if (carriesBrokerCutMark(probe.responseHeaders))
    return refuseRead('probe response carries the broker cut mark')
  const leaves = responseLeaves({ body: probe.responseBody, json: probe.responseJson }, 'folded')
  if (leaves.kind !== 'json' && leaves.kind !== 'markup')
    return refuseRead(`explore_unproved probe body has no decodable leaves (${leaves.kind})`)
  const probeOp = operationOf(probe, snapshot.opId)
  const controls = new Set(snapshot.claims.controls)
  const denied = snapshot.facts.some(
    f => controls.has(f.exchangeId) && isDistinctPrincipalDenial(f, probe, probeOp, snapshot.opId),
  )
  return denied
    ? PASS
    : refuseRead('explore_unproved read without a same-operation distinct-principal 401/403 fact')
}

function readGate(snapshot: KernelInputSnapshotV1, probe: KisFact): Tier2WireGateResult {
  if (snapshot.oracle === 'explore_unproved') return exploreReadGate(snapshot, probe)
  if (!isReplaySafeReadMethod(probe.method)) return PASS
  const canaries = counterpartyCanariesOf(snapshot, probe)
  if (canaries.length > 0) {
    if (carriesBrokerCutMark(probe.responseHeaders))
      return refuse(
        'wire_read_lacks_counterparty_data',
        'probe response carries the broker cut mark',
      )
    const raw =
      (typeof probe.responseBody === 'string' ? probe.responseBody : '') +
      (probe.responseJson !== undefined ? JSON.stringify(probe.responseJson) : '')
    return canaries.some(c => raw.includes(c))
      ? PASS
      : refuse(
          'wire_read_lacks_counterparty_data',
          `no host-minted counterparty canary (${canaries.length} minted) on the probe response`,
        )
  }
  if (isRbacOracle(kisOracleIdentityOf(snapshot)))
    return refuse(
      'wire_read_lacks_counterparty_data',
      `${kisOracleIdentityOf(snapshot)} read without a host-minted restricted counterparty canary`,
    )
  const anchor = snapshot.facts.find(f => f.exchangeId === snapshot.claims.anchor)
  if (
    !anchor ||
    anchor.actorPersona === probe.actorPersona ||
    anchor.status < 200 ||
    anchor.status > 299
  )
    return refuse(
      'wire_read_lacks_counterparty_data',
      'read without a distinct-principal 2xx anchor fact',
    )
  if (probe.responseBody === undefined && probe.responseJson === undefined) return PASS
  const leaves = responseLeaves({ body: probe.responseBody, json: probe.responseJson }, 'folded')
  return leaves.kind === 'undecodable'
    ? refuse('wire_read_lacks_counterparty_data', 'probe response body is undecodable')
    : PASS
}

function controlGate(snapshot: KernelInputSnapshotV1, probe: KisFact): Tier2WireGateResult {
  const { claims } = snapshot
  const probeOp = operationOf(probe, snapshot.opId)
  const ids = [
    ...(typeof claims.privilegedControl === 'string' ? [claims.privilegedControl] : []),
    ...(isRbacOracle(kisOracleIdentityOf(snapshot)) ? claims.controls : []),
  ]
  for (const id of ids) {
    const ctrl = snapshot.facts.find(f => f.exchangeId === id)
    if (!ctrl) return refuse('control_operation_mismatch', `control ${id} is not a recorded fact`)
    // Only the privileged control is checked on every fact; anonymous RBAC controls probe a different principal axis.
    if (ctrl.isAnonymous === true && id !== claims.privilegedControl) continue
    if (ctrl.origin !== probe.origin)
      return refuse(
        'control_operation_mismatch',
        `control origin ${ctrl.origin} != probe origin ${probe.origin}`,
      )
    const ctrlOp = operationOf(ctrl, snapshot.opId)
    if (!(leadOperationKeyCovers(probeOp, ctrlOp) || leadOperationKeyCovers(ctrlOp, probeOp)))
      return refuse(
        'control_operation_mismatch',
        `control ${ctrlOp} is not the probe operation ${probeOp}`,
      )
  }
  return PASS
}

/** Pure `$0` gate over one sealed snapshot (fails closed on a missing probe fact). */
export function checkTier2WireGate(
  snapshot: KernelInputSnapshotV1,
  probedObjectDenial: ProbedObjectDenial,
): Tier2WireGateResult {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (!probe)
    return refuse(
      'wire_read_lacks_counterparty_data',
      `probe ${snapshot.claims.probe} is not a recorded fact`,
    )
  const read = readGate(snapshot, probe)
  if (!read.ok) return read
  const control = controlGate(snapshot, probe)
  return control.ok ? restrictionFactGate(snapshot, probe, probedObjectDenial) : control
}
