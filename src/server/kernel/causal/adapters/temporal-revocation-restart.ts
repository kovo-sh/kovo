/**
 * The cold-restart boundary of `temporal_revocation` (`layer: kernel` k2; pure, sync, zero-I/O), and the wire comparisons
 * it shares with `./temporal-revocation-adapter.ts` (which imports this leaf and is never imported here).
 *
 * An app that keeps its list of ended sessions only in memory refuses an ended session until its process restarts, then
 * serves it again. A round that cites a {@link TemporalRestartBoundary} claims exactly that, and {@link coldRestartGate}
 * only vetoes: every other gate and the evaluator still judge the round. Its own arms are exempt from nothing: the sealer
 * leaves them unnamed, so one that writes, redirects or sets a cookie in a quiet window refuses the round as it would
 * uncited, and a round refused without its boundary is refused with it. On one host clock, never by `seq`:
 *  - G0 served < revoke < G0 refused the replayed read (`401` / `403`) < restart < G0 served that read again;
 *  - another credential that was never revoked is served one same read before and after the restart, so the session store
 *    survived it (a store the restart wiped or re-seeded says nothing of the revocation);
 *  - that read is the anonymous control's own request, refused after the restart: a public page is no such control, and an
 *    app that came back with its sign-in check off refuses nobody;
 *  - a credential shown necessary is left out after the restart: before it, the revocation alone refused every part of G0.
 * Only a `credential_revoke` qualifies, and only a read replay (its anonymous control must be a read).
 */
import type { WireCredentialAtom } from '../../../core/ports/kernel-host-ports.ts'
import { need } from '../../primitives/obligation-core.ts'
import { hostSpanOf, strictlyBeforeByHostOrder } from '../../support/host-order.ts'
import {
  foldSealedOutcome,
  foldStatus,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { sealedBodyText } from '../../wire-leaves.ts'
import {
  adapterMiss,
  obligationGate,
  servedOk,
  type CausalAdapterFail,
} from './non-authz-causal-adapter.ts'

/**
 * The host's own record that it stopped and started the target's process. The epochs name the process before and after;
 * the span is stamped on the counter that stamps the round's exchanges. The host restarts the process alone: a restart
 * that also resets its database is not one.
 */
export interface ColdRestartAttestation {
  readonly kind: 'host_cold_restart'
  readonly preBootEpoch: string
  readonly postBootEpoch: string
  readonly sentOrder: number
  readonly doneOrder: number
}

/** A restart between G0's refusal and its replay, with the arms that show the session store survived it. */
export interface TemporalRestartBoundary<A> {
  readonly restart: ColdRestartAttestation
  /** G0 refused the replayed read, after the revoke and before the restart. */
  readonly postRevokeRefusal: A
  /** A never-revoked credential's read before the restart, and the same read after it. */
  readonly unrevokedBefore: A
  readonly unrevokedAfter: A
}

/** The same boundary with every cited arm mapped through `f`. */
export const mapRestartBoundary = <A, B>(
  b: TemporalRestartBoundary<A>,
  f: (a: A) => B,
): TemporalRestartBoundary<B> => ({
  restart: b.restart,
  postRevokeRefusal: f(b.postRevokeRefusal),
  unrevokedBefore: f(b.unrevokedBefore),
  unrevokedAfter: f(b.unrevokedAfter),
})

/** The arm is wire-denied as an attested credit (a wire `401` / `403` or an auth-sink redirect). */
export const deniedOnWire = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const o = foldSealedOutcome(p.view, arm.ref)
  return o.kind === 'denied' && outcomeAdmits(o, 'denied', 'credit')
}

/** A request's sealed text: its method, target and whole raw body (`null`: a lossy, truncated or unobserved body). */
export function requestLine(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const body = sealedBodyText(p.view, arm.ref, 'request')
  if (body === null) return null
  const line = `${arm.fact.method.toUpperCase()} ${arm.fact.pathAndQuery}`
  return body === '' ? line : `${line}\n${body}`
}

export type AtomSet = ReadonlyMap<string, WireCredentialAtom>

/** The arm's attested credentials by carrier, name and value (`null`: unattested, or one slot sent twice). */
export function atomSetOf(arm: CustodyArm): AtomSet | null {
  const atoms = arm.fact.wireAuthCustody?.wireCredentialAtoms
  if (atoms === undefined) return null
  const slots = new Set(atoms.map(a => JSON.stringify([a.carrier, a.name])))
  if (slots.size !== atoms.length) return null
  return new Map(atoms.map(a => [JSON.stringify([a.carrier, a.name, a.valueHmac]), a]))
}

export const sameAtoms = (a: AtomSet | null, b: AtomSet): boolean =>
  a !== null && a.size === b.size && [...b.keys()].every(k => a.has(k))

export const strictlyBefore = (p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean =>
  p.view.order(a.ref, b.ref) === 'before'

/** `a` sent `b`'s very request (target, operation, whole body and other headers), credentials apart. */
export function sameRequest(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  const line = requestLine(p, a)
  if (line === null || line !== requestLine(p, b)) return false
  return !('kind' in p.view.bind(a.ref, b.ref, REQUEST_AXES, { baseline: null }))
}
const REQUEST_AXES = ['origin', 'object', 'operation', 'requestPlane'] as const

/**
 * 2B-Pre-4k4 (legacy `same_surface_reuse`, `exchangeSurface`: origin, method, path and operation): a credential
 * revocation's effect is witnessed on ANOTHER surface than the replay (a refusal of the replayed operation itself, then
 * that operation served, is a flapping route, never a revoked grant). Distinct only when the sealed view wire-contradicts
 * any one of origin, object or operation (each bound alone); an unobserved dimension is never distinct (fail closed).
 */
export function sameSurface(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  return !SURFACE_AXES.some(axis => {
    const bound = p.view.bind(b.ref, a.ref, [axis], { baseline: null })
    return 'kind' in bound && bound.kind === 'miss' && bound.fact.kind === 'contradicted'
  })
}
const SURFACE_AXES = ['origin', 'object', 'operation'] as const

/** The arm's request decodes to an idempotent read operation (an undecoded request is no read; fail closed). */
export const decodedRead = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && op.value.isReadOperation
}

/** The control's credential is another principal's than G0's. */
const UNREVOKED = need(
  { kind: 'neg_control', a: 'replay', ctrl: 'unrevoked', dimension: 'principal' },
  'cold_restart_control_shares_credential',
)

/** Every code {@link coldRestartGate} rejects with. */
export type ColdRestartReject =
  | 'cold_restart_anon_not_refused'
  | 'cold_restart_control_shares_credential'
  | 'cold_restart_control_surface_unbound'
  | 'cold_restart_control_unserved'
  | 'cold_restart_not_credential_revoke'
  | 'cold_restart_order_unproven'
  | 'cold_restart_refusal_unwitnessed'
  | 'cold_restart_unattested'

/** The round's other arms the restart is placed against. */
export interface ColdRestartRound {
  readonly scope: 'credential_revoke' | 'grant_or_share_revoke'
  /** G0's reads served before the revoke. */
  readonly servedBefore: readonly CustodyArm[]
  readonly revoke: CustodyArm
  readonly postRestartReplay: CustodyArm
  readonly anonControl: CustodyArm
  /** Every replay of a part of G0, and every request that leaves a part of it out. */
  readonly ablations: readonly CustodyArm[]
}

const miss = (reason: ColdRestartReject): CausalAdapterFail =>
  adapterMiss(
    'causal_boundary_uncontrolled',
    'temporal_revocation',
    reason,
    'witness_revocation_effect',
  )

/** A plain `401` / `403` on the wire, never a redirect to a sign-in page. */
const refusedByStatus = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const wire = foldStatus(p.view.read(p.view.status(arm.ref)))
  return deniedOnWire(p, arm) && (wire.kind === 'unauthenticated' || wire.kind === 'forbidden')
}

/** The cold-restart gate (module doc; veto only). */
export function coldRestartGate(
  p: FactEvidenceProjection,
  b: TemporalRestartBoundary<CustodyArm>,
  round: ColdRestartRound,
): CausalAdapterFail | null {
  const { restart, postRevokeRefusal: refusal, unrevokedBefore, unrevokedAfter } = b
  const { revoke, postRestartReplay: replay, anonControl: anon } = round
  if (round.scope !== 'credential_revoke') return miss('cold_restart_not_credential_revoke')

  const span = hostSpanOf(restart.sentOrder, restart.doneOrder)
  const [pre, post] = [restart.preBootEpoch, restart.postBootEpoch]
  if (
    restart.kind !== 'host_cold_restart' ||
    !pre ||
    !post ||
    pre === post ||
    typeof span === 'string'
  )
    return miss('cold_restart_unattested')

  // An unstamped arm has no place on the restart's clock: `seq` never stands in for one.
  const placed = (a: CustodyArm, side: 'before' | 'after'): boolean => {
    if (a.fact.hostOrder === null) return false
    const [arm, boot] = [{ span: a.fact.hostOrder }, { span }]
    const [first, then] = side === 'before' ? [arm, boot] : [boot, arm]
    return strictlyBeforeByHostOrder(first, then, () => true)
  }
  const ordered =
    [...round.servedBefore, revoke, refusal, unrevokedBefore].every(a => placed(a, 'before')) &&
    [replay, unrevokedAfter, anon, ...round.ablations].every(a => placed(a, 'after')) &&
    round.servedBefore.every(a => strictlyBefore(p, a, revoke)) &&
    strictlyBefore(p, revoke, refusal)
  if (!ordered) return miss('cold_restart_order_unproven')

  const g0 = atomSetOf(replay)
  if (
    g0 === null ||
    g0.size === 0 ||
    !refusedByStatus(p, refusal) ||
    !sameAtoms(atomSetOf(refusal), g0) ||
    !sameRequest(p, refusal, replay)
  )
    return miss('cold_restart_refusal_unwitnessed')

  const unrevoked = atomSetOf(unrevokedAfter)
  const controls = [unrevokedBefore, unrevokedAfter]
  if (
    unrevoked === null ||
    !controls.every(a => decodedRead(p, a) && servedOk(p, a)) ||
    !sameAtoms(atomSetOf(unrevokedBefore), unrevoked) ||
    !sameRequest(p, unrevokedBefore, unrevokedAfter)
  )
    return miss('cold_restart_control_unserved')
  // One value both send, under any name, may be what the restart kept.
  const held = new Set([...g0.values()].map(a => a.valueHmac))
  if ([...unrevoked.values()].some(a => held.has(a.valueHmac)))
    return miss('cold_restart_control_shares_credential')
  const arms = { replay: replay.fact.exchangeId, unrevoked: unrevokedAfter.fact.exchangeId }
  const shared = obligationGate(p, UNREVOKED, { arms, groups: {} }, 'causal_boundary_uncontrolled')
  if (shared !== null) return shared

  if (!refusedByStatus(p, anon)) return miss('cold_restart_anon_not_refused')
  // `sameSurface` reads an unobserved dimension as the same surface, so the whole request must match too.
  return sameSurface(p, unrevokedAfter, anon) && sameRequest(p, unrevokedAfter, anon)
    ? null
    : miss('cold_restart_control_surface_unbound')
}
