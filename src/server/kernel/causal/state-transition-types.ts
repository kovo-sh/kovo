/**
 * The custody bar of a small-domain state transition (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist), keyed by how the owner reads bind to the probe's own object (`TransitionReadBinding`). Arms:
 * `baseline` = ownerBefore, `readback` = ownerAfter, `outsider` = the third-tenant write control, optional `check` = the
 * owner's cited re-read. The typed delta's `TYPED_ROUND` stays in `./evaluator.ts`; transition custody shares only the
 * leaf constants of `./evaluator-stage-kit.ts`.
 */
import { all, need, quiet } from '../primitives/obligation-core.ts'
import { exactResourceKey } from '../support/resource-identity.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import { OBSERVER_IS_OTHER, OWN_TARGET_DELTA } from './evaluator-stage-kit.ts'
import { ROUND_REQUEST } from './evaluator-helpers.ts'

/**
 * How the owner reads bind to the probe's own object: `rest_resource`, a read of the probe's own REST object on its
 * origin and resource key (CC-R3: `restObjectUnbound`; the exact JSON delta is lifted off this bar to
 * `TRANSITION_REST_DELTA`, owed only by a read with a JSON state, so a wire-credited `404` after a delete binds); or `form_origin` (Gap 2A W1, Track 3), an HTML read or
 * a dependent-child existence on the probe's origin, bound to the probe only in the value layer (its one form targeting
 * the probe's request line, `./small-domain-diff.ts`, the parent in the probe's form body, `./linked-existence.ts`, or
 * an opted-in DOM text element, `./state-transition-stage.ts`). Neither ever reaches `TYPED_ROUND`.
 */
export type TransitionReadBinding = 'rest_resource' | 'form_origin'

/** The readback is served on the probe's origin (both bindings; `rest_resource` adds `restObjectUnbound`). */
const WRITE_READBACK_ORIGIN = need(
  { kind: 'same', a: 'write', b: 'readback', axis: ['origin'] },
  'round_readback_unbound',
)

/**
 * CC-R3: the `rest_resource` binding the exact delta carried, without its JSON state: the probe and the readback both
 * decode as REST requests on the same byte-exact resource key (`exactResourceKey`, the delta's `rest_resource`
 * address), whatever their methods. `true`: unbound (a non-REST or undecoded request, or another resource).
 */
export function restObjectUnbound(
  p: FactEvidenceProjection,
  write: CustodyArm,
  readback: CustodyArm,
): boolean {
  const rest = (arm: CustodyArm): string | null => {
    const op = p.view.decodedOperation(arm.ref)
    if (!op.ok || op.value.transport !== 'rest') return null
    return exactResourceKey({ pathAndQuery: arm.fact.pathAndQuery })
  }
  const [w, r] = [rest(write), rest(readback)]
  return w === null || w !== r
}

/**
 * PGT-D: the `TYPED_ROUND` order, binding and quiet bar minus the entropy ledger, plus an outsider control that is not
 * the owner. CC-R3: both bindings share it; a `rest_resource` read adds `restObjectUnbound` (and, with a JSON state,
 * `TRANSITION_REST_DELTA`), a `form_origin` read its value-layer binding.
 */
const TRANSITION_BAR = all(
  need({ kind: 'before', a: 'create', b: 'baseline' }, 'round_baseline_precedes_create'),
  need({ kind: 'before', a: 'baseline', b: 'write' }, 'round_write_precedes_baseline'),
  need({ kind: 'before', a: 'write', b: 'readback' }, 'round_readback_precedes_write'),
  need(
    { kind: 'same', a: 'baseline', b: 'readback', axis: ROUND_REQUEST },
    'round_readback_unbound',
  ),
  WRITE_READBACK_ORIGIN,
  need({ ...OBSERVER_IS_OTHER, a: 'write', ctrl: 'readback' }, 'effect_observer_is_actor'),
  need({ ...OBSERVER_IS_OTHER, a: 'write', ctrl: 'create' }, 'effect_entity_self_created'),
  need({ ...OBSERVER_IS_OTHER, a: 'create', ctrl: 'outsider' }, 'transition_outsider_is_owner'),
  need({ kind: 'whole', a: 'baseline' }, 'effect_baseline_not_whole'),
  quiet('create', 'baseline', 'otherWrites', 'effect_entity_regranted'),
  quiet('baseline', 'readback', 'otherWrites', 'effect_window_intruded'),
)

/** The custody tree of each read binding (total over `TransitionReadBinding`). */
export const TRANSITION_CUSTODY = Object.freeze({
  rest_resource: TRANSITION_BAR,
  form_origin: TRANSITION_BAR,
} as const satisfies { readonly [K in TransitionReadBinding]: unknown })

/**
 * CC-R3: the exact positional REST delta (`OWN_TARGET_DELTA`) a `rest_resource` read owes whenever its readback carries
 * a JSON state (a field or rehome target); only a self existence (owner-after: a wire-credited `404`) is exempt, its
 * absence judged by the value layer.
 */
export const TRANSITION_REST_DELTA = OWN_TARGET_DELTA
/** A field transition's owner-after read is whole too (an existence transition may read a vanished `404`). */
export const TRANSITION_AFTER_WHOLE = need(
  { kind: 'whole', a: 'readback' },
  'effect_readback_not_whole',
)
/** The owner's cited re-read lies between the baseline and the probe, on the baseline's request, whole. */
export const TRANSITION_RE_READ = all(
  need({ kind: 'before', a: 'baseline', b: 'check' }, 'transition_check_precedes_baseline'),
  need({ kind: 'before', a: 'check', b: 'write' }, 'transition_write_precedes_check'),
  need(
    { kind: 'same', a: 'baseline', b: 'check', axis: ROUND_REQUEST },
    'transition_check_unbound',
  ),
  need({ kind: 'whole', a: 'check' }, 'transition_check_not_whole'),
)
