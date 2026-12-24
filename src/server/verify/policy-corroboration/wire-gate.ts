/**
 * The pure `$0` Tier 2 host wire gate: a sealed Kernel-Input Snapshot reaches the Defense-Attorney LLM (and may settle
 * `judged`) only when its recorded wire facts can carry the restriction claim at all. Zero I/O, zero wordlists, zero
 * regex: it reads only host-sealed facts, host-minted canaries and canonical operation keys (`wire-facts.ts`).
 *
 * Read vs write is the DECODED protocol operation (`isReadOperation`), never the verb: a GraphQL query over `POST` is a
 * read; an operation the protocol cannot tell apart (REST `POST /search`) is a write.
 *
 * Every gate first refuses what no attorney may argue:
 *   - `wire_lacks_restriction_fact`: an access-control / tenancy claim on an object a sealed anonymous fact was served
 *     data on (the probe's exact operation and path): it is public;
 *   - `intervening_state_pollution`: the host attested a mid-run grant, role or state change (`state-pollution.ts`), on
 *     this capsule or, for an `explore_unproved` one, anywhere in the run.
 * Gate (a) `wire_read_lacks_counterparty_data` — a read probe is a leak only when the wire shows counterparty data:
 *   - host-minted canaries exist that are not the actor's own (nor proof of its own write): the probe response must be
 *     whole (no broker cut mark) and carry one its request did not, in a decoded leaf (of the claimed `readbackField`);
 *   - none exist on an RBAC oracle: a bare `2xx` cannot tell an empty / filtered read from a leak, so only the peer
 *     denial below carries it, and never over a response holding the actor's own mint (its own object);
 *   - none exist on any other oracle: a distinct-principal `2xx` anchor must exist, and a recorded probe body must
 *     decode to leaves.
 * Peer-denial read (`peerDeniedReadGate`): an `explore_unproved` capsule (no prove round sealed it: built from raw broker
 * rows) carries no canary or anchor, like a canary-less RBAC read;
 * either passes only when the probe is a whole persona `2xx` read whose body decodes to non-empty leaves AND a cited
 * control is a restricting peer denial (`restrictingPeerDenials`).
 * Gate (b) `control_operation_mismatch` — the `privilegedControl` (any oracle) and, on RBAC oracles, every
 * non-anonymous `controls` fact must be the probe's own operation (same origin, canonical key coverage either way).
 * Anchor / setup facts are never method-matched (a cross-tenant `DELETE` legitimately carries a `GET` anchor).
 * Gate (c) `wire_lacks_restriction_fact` — a write probe (any oracle but `explore_unproved`) passes only on a positive
 * host-attested restriction, fail closed on every other shape (an anonymous `302` / GraphQL `200` + `errors[]`, an
 * authenticated `409` / `422`, a `303` probe are no restriction):
 *   - the probe actor was refused a sibling request naming the probed object (`ProbedObjectDenial`);
 *   - a restricting peer denial on the probe's own operation and object;
 *   - a host mint owned by another recorded principal, or a distinct-principal anchor, binds the object to it;
 *   - an RBAC capsule carries a host-verified role premise AND an anonymous 401/403 on the probed object (the same two
 *     facts `reject-lattice.ts#readbacklessCeilingClass` admits on). An unmeasured anonymous arm is never a restriction.
 * A model claim of a same-entity restriction never substitutes for the missing fact.
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { leadOperationKeyCovers } from '../../core/url/lead-operation-key.ts'
import type { HostCanaryPurpose } from '../../kernel/support/formatted-canary-custody.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisCanary,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { statePollutionOf } from './state-pollution.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  isAuthDenial,
  isServedStatus,
  operationKeyOf,
  probedObjectServedAnonymously,
  responseLeavesOf,
  restrictingPeerDenials,
  sameOperationFactsOf,
} from './wire-facts.ts'

export type Tier2WireGateReason =
  | 'wire_read_lacks_counterparty_data'
  | 'control_operation_mismatch'
  | 'wire_lacks_restriction_fact'
  | 'intervening_state_pollution'

/**
 * Whether the host recorded the probe actor itself refused (401/403) a sibling-route request naming the probed object
 * while another persona was served that same object (`case-file.ts#probeObjectSiblingDenied`, raw broker wire facts).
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

/** The mint purpose of a prober's own mutation marker: proof of its write's effect, never of a restriction. */
const EFFECT_MINT: HostCanaryPurpose = 'attacker_mutation'

/** `counterparty`: owned by another recorded principal; `own`: the actor's, or an effect marker; else unattributed. */
type MintCustody = 'counterparty' | 'own' | 'unattributed'

function mintCustodyOf(
  snapshot: KernelInputSnapshotV1,
  mint: KisCanary,
  probe: KisFact,
): MintCustody {
  if (mint.purpose === EFFECT_MINT || mint.ownerPersona === probe.actorPersona) return 'own'
  const recorded =
    snapshot.personas.some(p => p.handle === mint.ownerPersona) ||
    snapshot.facts.some(f => f.actorPersona === mint.ownerPersona)
  return recorded ? 'counterparty' : 'unattributed'
}

/** The mints of the capsule by custody (`claims.victimCanary` without a mint record is unattributed). */
function mintsOf(snapshot: KernelInputSnapshotV1, probe: KisFact): Map<string, MintCustody> {
  const out = new Map<string, MintCustody>()
  for (const mint of snapshot.canaries)
    if (mint.value !== '') out.set(mint.value, mintCustodyOf(snapshot, mint, probe))
  const victim = snapshot.claims.victimCanary
  if (typeof victim === 'string' && victim !== '' && !out.has(victim))
    out.set(victim, 'unattributed')
  return out
}

/** Percent-decoded text (a malformed escape stays verbatim: it is still the recorded value). */
function percentDecoded(text: string): string {
  try {
    return decodeURIComponent(text)
  } catch (error) {
    if (error instanceof URIError) return text
    throw error
  }
}

/** The recorded request as folded text: path, query, headers, raw body and decoded arguments, each also unescaped. */
function requestTextOf(f: KisFact): string {
  const { requestBody: body } = f
  const parts = [
    f.path,
    ...Object.entries(f.query ?? {}).flat(),
    ...Object.values(f.requestHeaders ?? {}).map(String),
    typeof body === 'string' ? body : (JSON.stringify(body) ?? ''),
    JSON.stringify(decodedRequestOf(f).args),
  ]
  return [...parts, ...parts.map(percentDecoded)].join('\n').toLowerCase()
}

/** Gate (c): see the module comment. */
function restrictionFactGate(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  probedObjectDenial: ProbedObjectDenial,
): Tier2WireGateResult {
  if (snapshot.oracle === 'explore_unproved' || decodedRequestOf(probe).isReadOperation) return PASS
  if (probedObjectDenial === 'probed_object_refused') return PASS
  if (restrictingPeerDenials(snapshot, probe).length > 0) return PASS
  if ([...mintsOf(snapshot, probe).values()].includes('counterparty')) return PASS
  const anchor = snapshot.facts.find(f => f.exchangeId === snapshot.claims.anchor)
  if (
    anchor !== undefined &&
    !isAnonymousKisFact(snapshot, anchor) &&
    anchor.actorPersona !== probe.actorPersona
  )
    return PASS
  const sameOp = sameOperationFactsOf(snapshot, probe)
  const anonymous = sameOp.filter(f => isAnonymousKisFact(snapshot, f))
  if (
    isRbacOracle(kisOracleIdentityOf(snapshot)) &&
    snapshot.policyPremise?.hostVerified === true &&
    anonymous.some(f => f.path === probe.path && isAuthDenial(f.status))
  )
    return PASS
  return refuse(
    'wire_lacks_restriction_fact',
    `${probe.method} probe: ${sameOp.length - anonymous.length} authenticated and ${anonymous.length} anonymous ` +
      'same-operation fact(s), but no counterparty-owned canary, equal-or-higher-rank same-tenant 401/403 on the ' +
      'probed object, distinct-principal anchor, probed-object refusal or host-verified role premise beside an ' +
      'anonymous 401/403 carries a restriction',
  )
}

/**
 * The one read gate of a capsule with no counterparty canary to look for (`explore_unproved`, RBAC): the served read is
 * argued only beside a cited control in which a peer that should see at least as much was refused the same object.
 */
function peerDeniedReadGate(snapshot: KernelInputSnapshotV1, probe: KisFact): Tier2WireGateResult {
  const oracle = kisOracleIdentityOf(snapshot)
  const refuseRead = (detail: string): Tier2WireGateResult =>
    refuse('wire_read_lacks_counterparty_data', detail)
  if (!decodedRequestOf(probe).isReadOperation)
    return refuseRead(`${oracle} probe ${probe.method} is not a read operation`)
  if (isAnonymousKisFact(snapshot, probe))
    return refuseRead(`${oracle} probe has no host-credentialed persona`)
  if (!isServedStatus(probe.status))
    return refuseRead(`${oracle} probe status ${probe.status} is not 2xx`)
  if (carriesBrokerCutMark(probe.responseHeaders))
    return refuseRead('probe response carries the broker cut mark')
  const leaves = responseLeavesOf(probe)
  if (leaves.kind !== 'json' && leaves.kind !== 'markup')
    return refuseRead(`${oracle} probe body has no decodable leaves (${leaves.kind})`)
  const own = [...mintsOf(snapshot, probe)].flatMap(([v, custody]) =>
    custody === 'own' ? [v] : [],
  )
  if (own.some(v => leafCarries(leaves.leaves, v, undefined)))
    return refuseRead(`${oracle} probe was served the actor's own mint: it is its own object`)
  const controls = new Set(snapshot.claims.controls)
  return restrictingPeerDenials(snapshot, probe).some(f => controls.has(f.exchangeId))
    ? PASS
    : refuseRead(
        `${oracle} read without a host-minted restricted counterparty canary, and without a 401/403 of an ` +
          'equal-or-higher-rank same-tenant peer on the probed object',
      )
}

/** Whether the probe's decoded response carries `mint` in a leaf (of `field`, when the claim names one). */
function leafCarries(
  leaves: ReadonlyMap<string, string>,
  mint: string,
  field: string | undefined,
): boolean {
  const wanted = mint.toLowerCase()
  return [...leaves].some(
    ([path, value]) =>
      value.includes(wanted) &&
      (field === undefined || !path.startsWith('.') || `${path}#`.includes(`.${field}#`)),
  )
}

function readGate(snapshot: KernelInputSnapshotV1, probe: KisFact): Tier2WireGateResult {
  if (snapshot.oracle === 'explore_unproved') return peerDeniedReadGate(snapshot, probe)
  if (!decodedRequestOf(probe).isReadOperation) return PASS
  const refuseRead = (detail: string): Tier2WireGateResult =>
    refuse('wire_read_lacks_counterparty_data', detail)
  const minted = [...mintsOf(snapshot, probe)].flatMap(([v, custody]) =>
    custody === 'own' ? [] : [v],
  )
  if (minted.length > 0) {
    if (carriesBrokerCutMark(probe.responseHeaders))
      return refuseRead('probe response carries the broker cut mark')
    const request = requestTextOf(probe)
    const unreflected = minted.filter(v => !request.includes(v.toLowerCase()))
    const leaves = responseLeavesOf(probe)
    const decoded = leaves.kind === 'json' || leaves.kind === 'markup' ? leaves.leaves : null
    return decoded !== null &&
      unreflected.some(v => leafCarries(decoded, v, snapshot.claims.readbackField))
      ? PASS
      : refuseRead(
          `no host-minted counterparty canary (${minted.length} minted, ${minted.length - unreflected.length} ` +
            'reflected from the request) in a decoded leaf of the probe response',
        )
  }
  if (isRbacOracle(kisOracleIdentityOf(snapshot))) return peerDeniedReadGate(snapshot, probe)
  const anchor = snapshot.facts.find(f => f.exchangeId === snapshot.claims.anchor)
  if (!anchor || anchor.actorPersona === probe.actorPersona || !isServedStatus(anchor.status))
    return refuseRead('read without a distinct-principal 2xx anchor fact')
  if (probe.responseBody === undefined && probe.responseJson === undefined) return PASS
  return responseLeavesOf(probe).kind === 'undecodable'
    ? refuseRead('probe response body is undecodable')
    : PASS
}

function controlGate(snapshot: KernelInputSnapshotV1, probe: KisFact): Tier2WireGateResult {
  const { claims } = snapshot
  const probeOp = operationKeyOf(probe, snapshot.opId)
  const ids = [
    ...(typeof claims.privilegedControl === 'string' ? [claims.privilegedControl] : []),
    ...(isRbacOracle(kisOracleIdentityOf(snapshot)) ? claims.controls : []),
  ]
  for (const id of ids) {
    const ctrl = snapshot.facts.find(f => f.exchangeId === id)
    if (!ctrl) return refuse('control_operation_mismatch', `control ${id} is not a recorded fact`)
    // Only the privileged control is checked on every fact; anonymous RBAC controls probe a different principal axis.
    if (isAnonymousKisFact(snapshot, ctrl) && id !== claims.privilegedControl) continue
    if (ctrl.origin !== probe.origin)
      return refuse(
        'control_operation_mismatch',
        `control origin ${ctrl.origin} != probe origin ${probe.origin}`,
      )
    const ctrlOp = operationKeyOf(ctrl, snapshot.opId)
    if (!(leadOperationKeyCovers(probeOp, ctrlOp) || leadOperationKeyCovers(ctrlOp, probeOp)))
      return refuse(
        'control_operation_mismatch',
        `control ${ctrlOp} is not the probe operation ${probeOp}`,
      )
  }
  return PASS
}

/** An access-control / tenancy claim on an object a sealed anonymous fact was served is a claim on a public object. */
function publicObjectGate(snapshot: KernelInputSnapshotV1, probe: KisFact): Tier2WireGateResult {
  return probedObjectServedAnonymously(snapshot, probe)
    ? refuse(
        'wire_lacks_restriction_fact',
        'an anonymous caller was served the probed object: it is public',
      )
    : PASS
}

/** Mid-run state pollution refuses the claim outright: showing the attorney the grant never restores the premise. */
function statePollutionGate(snapshot: KernelInputSnapshotV1): Tier2WireGateResult {
  const code = statePollutionOf(snapshot)
  return code === null
    ? PASS
    : refuse(
        'intervening_state_pollution',
        `${code}: the run changed a grant, role or the state under test`,
      )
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
  for (const gate of [
    () => statePollutionGate(snapshot),
    () => publicObjectGate(snapshot, probe),
    () => readGate(snapshot, probe),
    () => controlGate(snapshot, probe),
  ]) {
    const result = gate()
    if (!result.ok) return result
  }
  return restrictionFactGate(snapshot, probe, probedObjectDenial)
}
