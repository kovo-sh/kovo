/**
 * C104a W0-E: the `retained_private_read` causal effect primitive (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist) for the Wave 1 revocation adapters. It witnesses that a credential the host revoked still
 * reads a private resource, judged only on one sealed fact projection:
 *  - `served`: the credential's read of the resource BEFORE the revocation, served whole as a JSON document;
 *  - `revocation`: the same principal's served write the host drove to revoke that credential (host-declared, never
 *    model-picked: which exchange revokes is auth custody, not a kernel guess);
 *  - `replay`: the byte-identical request (origin, operation, object, principal, request plane) AFTER the revocation,
 *    served whole with the canonically identical document and the same non-trivial string / number leaf at `fieldPath`
 *    (a revocation page, a generic envelope or a changed document is never retention);
 *  - `anonControl`: an anonymous read of the replay's target after the revocation is a wire denial (a `401` / `403` or
 *    a login / SSO-sink redirect) that never shows the leaf, so the resource is private and the replay's credential, not
 *    public access, served it.
 * Its own requests never send the leaf (an echo is no retention), the host-declared other writes stay outside both
 * windows, and every cited body must be whole (a truncated envelope is unobserved, never absent). Every failure is a
 * typed UNSAT in the evaluator's `CausalRejectCode` shape; the leaf carries no host entropy (`entropyBits: 0`).
 */
import { all, evaluateObligationTree, need, quiet } from '../../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../../primitives/obligation-types.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import { boundedCanonicalEqual } from '../../support/bounded-json-walk.ts'
import { readCodecPath, type CodecPath } from '../entity-binding.ts'
import { definePureEffectModule, type EffectDischarge } from './effect-module-contract.ts'
import {
  documentOf,
  isAnonymous,
  requestCarries,
  responseShows,
  served,
  wireDenied,
} from './read-disclosure-effect.ts'

export interface RetainedPrivateReadEffect {
  /** The credential's read before the revocation; `replay` repeats its exact request after it. */
  readonly served: CustodyArm
  /** The same principal's served write that revoked the credential (host-declared). */
  readonly revocation: CustodyArm
  readonly replay: CustodyArm
  readonly anonControl: CustodyArm
  /** The private leaf both reads serve (positional codec path). */
  readonly fieldPath: CodecPath
  /** Every other host-recorded write on the origin (host-declared, never model-picked). */
  readonly otherWrites: readonly string[]
}

/** The stage move per `causal_*` code this leaf can fail in (the evaluator's `CausalStageMoveByCode` subset). */
export interface RetainedReadStageMove {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
}
export type RetainedReadRejectCode = keyof RetainedReadStageMove
export type RetainedReadReject =
  | 'arm_foreign'
  | 'effect_omits_probe'
  | 'replay_anonymous'
  | 'anon_not_anonymous'
  | 'revocation_not_served_write'
  | 'served_read_unserved'
  | 'replay_unserved'
  | 'leaf_unread'
  | 'trivial_leaf'
  | 'leaf_mismatch'
  | 'document_drift'
  | 'replay_echoes_leaf'
  | 'anon_not_denied'
  | 'anon_exposed'
/** A fail-closed miss no obligation leaf reports (shape of the evaluator's `CausalPrimitiveMiss`). */
export interface RetainedReadMiss<C extends RetainedReadRejectCode = RetainedReadRejectCode> {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'retained_private_read'
  readonly reason: RetainedReadReject
  readonly nextMove: RetainedReadStageMove[C]
}
export type RetainedReadEffectResult =
  | { readonly ok: true; readonly entropyBits: 0 }
  | {
      readonly ok: false
      readonly rejectCode: RetainedReadRejectCode
      readonly unsat: ObligationUnsat<string> | RetainedReadMiss
    }
type Fail = Extract<RetainedReadEffectResult, { readonly ok: false }>

const STAGE_MOVE: RetainedReadStageMove = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const miss = (rejectCode: RetainedReadRejectCode, reason: RetainedReadReject): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'retained_private_read',
      reason,
      nextMove: STAGE_MOVE[rejectCode],
    }),
  })
const unwitnessed = (reason: RetainedReadReject): Fail => miss('causal_effect_unwitnessed', reason)

const REPLAYED_REQUEST = ['origin', 'operation', 'object', 'principal', 'requestPlane'] as const
const TARGET = ['origin', 'operation', 'object'] as const
const RETAINED_ROUND = all(
  need({ kind: 'before', a: 'served', b: 'revocation' }, 'retained_read_after_revocation'),
  need({ kind: 'before', a: 'revocation', b: 'replay' }, 'retained_replay_before_revocation'),
  need({ kind: 'before', a: 'revocation', b: 'anon' }, 'retained_anon_before_revocation'),
  need(
    { kind: 'same', a: 'served', b: 'replay', axis: REPLAYED_REQUEST },
    'retained_replay_unbound',
  ),
  need(
    { kind: 'same', a: 'revocation', b: 'replay', axis: ['origin', 'principal'] },
    'retained_revocation_foreign_principal',
  ),
  need({ kind: 'same', a: 'replay', b: 'anon', axis: TARGET }, 'retained_anon_unbound'),
  need({ kind: 'whole', a: 'served' }, 'retained_read_not_whole'),
  need({ kind: 'whole', a: 'replay' }, 'retained_replay_not_whole'),
  need({ kind: 'whole', a: 'anon' }, 'retained_anon_not_whole'),
  quiet('served', 'replay', 'otherWrites', 'retained_window_intruded'),
  quiet('revocation', 'anon', 'otherWrites', 'retained_anon_window_intruded'),
)

/** Canonical text of the retained scalar (`42` and `"42"` share it, so a coerced echo or leak still vetoes). */
const leafText = (value: string | number): string => String(value)

/**
 * Judges one `retained_private_read` effect for the claim's `probe` (the post-revocation replay) on a sealed
 * projection (module doc). Pure and synchronous: the same effect over the same projection always yields the same result.
 */
export function evaluateRetainedReadEffect(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: RetainedPrivateReadEffect,
): RetainedReadEffectResult {
  const arms = [e.served, e.revocation, e.replay, e.anonControl]
  if (!p.owns(probe) || !arms.every(arm => p.owns(arm)))
    return miss('causal_spec_malformed', 'arm_foreign')
  if (probe.fact.exchangeId !== e.replay.fact.exchangeId)
    return miss('causal_spec_malformed', 'effect_omits_probe')
  const r = evaluateObligationTree(RETAINED_ROUND, p.view, {
    arms: {
      served: e.served.fact.exchangeId,
      revocation: e.revocation.fact.exchangeId,
      replay: e.replay.fact.exchangeId,
      anon: e.anonControl.fact.exchangeId,
    },
    groups: { otherWrites: e.otherWrites },
  })
  if (!r.ok) return Object.freeze({ ok: false, rejectCode: 'causal_effect_unwitnessed', unsat: r })
  if (isAnonymous(e.replay)) return unwitnessed('replay_anonymous')
  if (!isAnonymous(e.anonControl)) return unwitnessed('anon_not_anonymous')
  const op = p.view.decodedOperation(e.revocation.ref)
  if (!op.ok || op.value.isReadOperation || !served(p, e.revocation))
    return unwitnessed('revocation_not_served_write')
  if (!served(p, e.served)) return unwitnessed('served_read_unserved')
  if (!served(p, e.replay)) return unwitnessed('replay_unserved')
  const before = documentOf(p, e.served)
  const after = documentOf(p, e.replay)
  const was = readCodecPath(before, e.fieldPath)
  const is = readCodecPath(after, e.fieldPath)
  if (!was.ok || !is.ok) return unwitnessed('leaf_unread')
  if (was.leaf.kind !== 'string' && was.leaf.kind !== 'number') return unwitnessed('trivial_leaf')
  if (is.leaf.kind !== was.leaf.kind || is.leaf.value !== was.leaf.value)
    return unwitnessed('leaf_mismatch')
  if (
    before.kind !== 'json' ||
    after.kind !== 'json' ||
    !boundedCanonicalEqual(before.root, after.root)
  )
    return unwitnessed('document_drift')
  const text = leafText(was.leaf.value)
  if (requestCarries(p, e.replay, text) !== false) return unwitnessed('replay_echoes_leaf')
  if (!wireDenied(p, e.anonControl)) return unwitnessed('anon_not_denied')
  if (responseShows(p, e.anonControl, text)) return unwitnessed('anon_exposed')
  return Object.freeze({ ok: true, entropyBits: 0 })
}

/**
 * The discovered `retained_private_read` module (`generated-effects-index.ts`): judged for the claim's probe replay.
 * `dimension`-bounded: the claim's `authn` control is the anonymous denial the leaf re-checks on its own target.
 */
export const retainedReadEffectModule = definePureEffectModule({
  kind: 'retained_private_read',
  boundary: 'dimension',
  evaluate: (
    ctx,
    retained: RetainedPrivateReadEffect,
  ): EffectDischarge<ObligationUnsat<string> | RetainedReadMiss> =>
    evaluateRetainedReadEffect(ctx.projection, ctx.probe, retained),
})
