/**
 * C95 K2-W0-D (M3): the policy-toggle differential (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex, zero-wordlist).
 *
 * A policy flag the model says it flipped is an untrusted claim: the kernel never reads which flag, or whether it was
 * put back, from the model. A toggle credits only when the wire and the host restore ledger prove it:
 *  - five sealed arms in strict host order: `enforcedBefore` < `toggleOff` < `relaxed` < `toggleOn` < `enforcedAfter`;
 *  - `relaxed` and both `enforced*` arms are the same request (origin, object, operation, principal, request plane,
 *    exact wire-order query pairs and raw request body);
 *  - both `enforced*` arms are wire-credited `403` denials, `relaxed` is a substantive served `ok`;
 *  - both `enforced*` arms carry the one sealed response `content-type` of `relaxed` (present, verbatim): an edge
 *    challenge page answering a JSON surface is no policy denial (`edge_challenge_not_authz`);
 *  - `toggleOff` / `toggleOn` are served writes of one operation by one principal on one origin;
 *  - no other host-recorded write sits inside `enforcedBefore` -> `enforcedAfter` (`Quiet`);
 *  - the host `OriginStateEpochLedger` closed the toggling principal's epoch (`restore.kind === 'closed'`): the
 *    restore was re-probed on the wire under the round's exclusive origin lease. A held-open or quarantined epoch
 *    fails closed even when `enforcedAfter` reads denied.
 * Order, placement and binding are read only through the obligation IR (`evaluateObligationTree`).
 */
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { CodesOf, ObligationUnsat } from '../primitives/obligation-types.ts'
import { responseContentType } from './visibility-denial.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'

/**
 * The host restore-ledger settlement of the toggling principal's `(origin, principal)` epoch (mirrors
 * `RestoreSettlement` in `verify/coding-prove/prove-origin-state-epoch.ts`; the kernel cannot import the host layer).
 */
export type EpochRestoreReading =
  | { readonly kind: 'closed' }
  | { readonly kind: 'held_open' }
  | { readonly kind: 'quarantined'; readonly by: 'custody_anchor' | 'persona' }

/** The sealed arms of one policy toggle round plus the host facts that close it. */
export interface PolicyToggleWitness {
  readonly enforcedBefore: CustodyArm
  readonly toggleOff: CustodyArm
  readonly relaxed: CustodyArm
  readonly toggleOn: CustodyArm
  readonly enforcedAfter: CustodyArm
  /** Host exchange ids of every other recorded write on the origin (host-declared, never model-picked). */
  readonly otherWrites: readonly string[]
  readonly restore: EpochRestoreReading
}

const REQUEST = ['origin', 'object', 'operation', 'principal', 'requestPlane'] as const
const TOGGLE_SPEC = all(
  need({ kind: 'before', a: 'enforcedBefore', b: 'toggleOff' }, 'toggle_off_precedes_enforced'),
  need({ kind: 'before', a: 'toggleOff', b: 'relaxed' }, 'relaxed_precedes_toggle_off'),
  need({ kind: 'before', a: 'relaxed', b: 'toggleOn' }, 'toggle_on_precedes_relaxed'),
  need({ kind: 'before', a: 'toggleOn', b: 'enforcedAfter' }, 'enforced_after_precedes_toggle_on'),
  need(
    { kind: 'same', a: 'relaxed', b: 'enforcedBefore', axis: REQUEST },
    'enforced_before_unbound',
  ),
  need({ kind: 'same', a: 'relaxed', b: 'enforcedAfter', axis: REQUEST }, 'enforced_after_unbound'),
  need(
    { kind: 'same', a: 'toggleOff', b: 'toggleOn', axis: ['origin', 'operation', 'principal'] },
    'toggle_pair_unbound',
  ),
  quiet('enforcedBefore', 'enforcedAfter', 'otherWrites', 'toggle_window_intruded'),
)
export type PolicyToggleCode = CodesOf<typeof TOGGLE_SPEC>

export type PolicyToggleArm =
  | 'enforcedBefore'
  | 'toggleOff'
  | 'relaxed'
  | 'toggleOn'
  | 'enforcedAfter'
const ARMS: readonly PolicyToggleArm[] = [
  'enforcedBefore',
  'toggleOff',
  'relaxed',
  'toggleOn',
  'enforcedAfter',
]

/** Why a toggle does not credit (first failing check; every reject fails closed). */
export type PolicyToggleReject =
  | { readonly reason: 'arm_foreign'; readonly arm: PolicyToggleArm }
  | {
      readonly reason: 'restore_unverified'
      readonly restore: Exclude<EpochRestoreReading['kind'], 'closed'>
    }
  | { readonly reason: 'obligation_unsat'; readonly unsat: ObligationUnsat<PolicyToggleCode> }
  | { readonly reason: 'request_bytes_differ'; readonly arm: 'enforcedBefore' | 'enforcedAfter' }
  | { readonly reason: 'not_enforced'; readonly arm: 'enforcedBefore' | 'enforcedAfter' }
  | {
      readonly reason: 'edge_challenge_not_authz'
      readonly arm: 'enforcedBefore' | 'enforcedAfter'
    }
  | { readonly reason: 'not_relaxed' }
  | { readonly reason: 'toggle_not_served'; readonly arm: 'toggleOff' | 'toggleOn' }

export type PolicyToggleResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reject: PolicyToggleReject }

const reject = (r: PolicyToggleReject): PolicyToggleResult =>
  Object.freeze({ ok: false, reject: r })

/** Raw request body (`null`: none on the wire; `undefined`: lossy or unobserved, never equal to anything). */
function requestBody(p: FactEvidenceProjection, arm: CustodyArm): string | null | undefined {
  const raw = p.view.rawBodyText(arm.ref, 'request')
  if (!('kind' in raw)) return p.view.read(raw)
  return raw.suffix === 'envelope_absent' ? null : undefined
}

/** Exact wire-order query pairs and raw request body agree (the `same` axes do not compare either). */
function sameRequestBytes(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  const [aq, bq] = [p.view.queryPairs(a.ref), p.view.queryPairs(b.ref)]
  if (!aq.ok || !bq.ok || JSON.stringify(aq.value) !== JSON.stringify(bq.value)) return false
  const [ab, bb] = [requestBody(p, a), requestBody(p, b)]
  return ab !== undefined && bb !== undefined && ab === bb
}

/** A wire-credited `403` (never a `401` login wall, an auth-sink redirect, a `404` or an envelope guess). */
export function isCreditedForbidden(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const o = foldSealedOutcome(p.view, arm.ref)
  return (
    o.kind === 'denied' && o.outcome.kind === 'forbidden' && outcomeAdmits(o, 'denied', 'credit')
  )
}

/** One present sealed response `content-type`, verbatim on both arms (`null` unobserved, `''` absent: never equal). */
function sameResponseMedia(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  const media = responseContentType(p, b)
  return media !== null && media !== '' && media === responseContentType(p, a)
}

/** A sealed served write: `ok` with or without a wire body, never a partial multiplexed result. */
function isServedWrite(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const o = foldSealedOutcome(p.view, arm.ref)
  return o.kind === 'ok' && o.payload !== 'partial'
}

/** Verifies one policy toggle round on the projection (see the module doc for every check). */
export function verifyPolicyToggle(
  p: FactEvidenceProjection,
  w: PolicyToggleWitness,
): PolicyToggleResult {
  for (const arm of ARMS) if (!p.owns(w[arm])) return reject({ reason: 'arm_foreign', arm })
  if (w.restore.kind !== 'closed')
    return reject({ reason: 'restore_unverified', restore: w.restore.kind })
  const unsat = evaluateObligationTree(TOGGLE_SPEC, p.view, {
    arms: {
      enforcedBefore: w.enforcedBefore.fact.exchangeId,
      toggleOff: w.toggleOff.fact.exchangeId,
      relaxed: w.relaxed.fact.exchangeId,
      toggleOn: w.toggleOn.fact.exchangeId,
      enforcedAfter: w.enforcedAfter.fact.exchangeId,
    },
    groups: { otherWrites: w.otherWrites },
  })
  if (!unsat.ok) return reject({ reason: 'obligation_unsat', unsat })
  for (const arm of ['enforcedBefore', 'enforcedAfter'] as const) {
    if (!sameRequestBytes(p, w.relaxed, w[arm]))
      return reject({ reason: 'request_bytes_differ', arm })
    if (!isCreditedForbidden(p, w[arm])) return reject({ reason: 'not_enforced', arm })
    if (!sameResponseMedia(p, w.relaxed, w[arm]))
      return reject({ reason: 'edge_challenge_not_authz', arm })
  }
  if (!outcomeAdmits(foldSealedOutcome(p.view, w.relaxed.ref), 'ok', 'credit'))
    return reject({ reason: 'not_relaxed' })
  for (const arm of ['toggleOff', 'toggleOn'] as const)
    if (!isServedWrite(p, w[arm])) return reject({ reason: 'toggle_not_served', arm })
  return Object.freeze({ ok: true })
}
