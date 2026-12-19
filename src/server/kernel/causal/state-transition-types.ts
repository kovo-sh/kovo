/**
 * The custody bar of a small-domain state transition (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist), keyed by how the owner reads bind to the probe's own object (`TransitionReadBinding`). Arms:
 * `baseline` = ownerBefore, `readback` = ownerAfter, `outsider` = the third-tenant write control, optional `check` = the
 * owner's cited re-read. The typed delta's `TYPED_ROUND` stays in `./evaluator.ts`; transition custody shares only the
 * leaf constants of `./evaluator-stage-kit.ts`.
 */
import { all, need, quiet } from '../primitives/obligation-core.ts'
import { OBSERVER_IS_OTHER, OWN_TARGET_DELTA } from './evaluator-stage-kit.ts'
import { ROUND_REQUEST } from './evaluator-helpers.ts'

/**
 * How the owner reads bind to the probe's own object: `rest_resource`, a JSON read's exact REST resource delta
 * (R3-05); or `form_origin` (Gap 2A W1, Track 3), an HTML read or a dependent-child existence on the probe's origin,
 * bound to the probe only in the value layer (its one form targeting the probe's request line, `./small-domain-diff.ts`,
 * or the parent in the probe's form body, `./linked-existence.ts`). A `form_origin` read never reaches `TYPED_ROUND`.
 */
export type TransitionReadBinding = 'rest_resource' | 'form_origin'

const HTML_FORM_ORIGIN = need(
  { kind: 'same', a: 'write', b: 'readback', axis: ['origin'] },
  'round_readback_unbound',
)

/**
 * PGT-D: the `TYPED_ROUND` order, binding and quiet bar minus the entropy ledger, plus an outsider control that is not
 * the owner; `target` is the binding leaf of the read's `TransitionReadBinding`.
 */
const transitionCustody = <T extends typeof OWN_TARGET_DELTA | typeof HTML_FORM_ORIGIN>(
  target: T,
) =>
  all(
    need({ kind: 'before', a: 'create', b: 'baseline' }, 'round_baseline_precedes_create'),
    need({ kind: 'before', a: 'baseline', b: 'write' }, 'round_write_precedes_baseline'),
    need({ kind: 'before', a: 'write', b: 'readback' }, 'round_readback_precedes_write'),
    need(
      { kind: 'same', a: 'baseline', b: 'readback', axis: ROUND_REQUEST },
      'round_readback_unbound',
    ),
    target,
    need({ ...OBSERVER_IS_OTHER, a: 'write', ctrl: 'readback' }, 'effect_observer_is_actor'),
    need({ ...OBSERVER_IS_OTHER, a: 'write', ctrl: 'create' }, 'effect_entity_self_created'),
    need({ ...OBSERVER_IS_OTHER, a: 'create', ctrl: 'outsider' }, 'transition_outsider_is_owner'),
    need({ kind: 'whole', a: 'baseline' }, 'effect_baseline_not_whole'),
    quiet('create', 'baseline', 'otherWrites', 'effect_entity_regranted'),
    quiet('baseline', 'readback', 'otherWrites', 'effect_window_intruded'),
  )

/** The custody tree of each read binding (total over `TransitionReadBinding`). */
export const TRANSITION_CUSTODY = Object.freeze({
  rest_resource: transitionCustody(OWN_TARGET_DELTA),
  form_origin: transitionCustody(HTML_FORM_ORIGIN),
} as const satisfies { readonly [K in TransitionReadBinding]: unknown })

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
