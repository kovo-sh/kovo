/**
 * Gap 2A W2 (Move 6) kernel bridge (`layer: kernel`; pure, sync, zero-I/O): the host-order custody of the owner's
 * calibration cycle a `small_domain_transition` cites when its HTML probe is an action-button write
 * (`<button name value>`) whose form body never names the field it flips.
 *
 * The probe field (`CalibratedSubmitterField`) cites, by sealed arm, the owner's create of an independent calibration
 * entity, the owner's HTML read of its page, the owner's submission of the identical declared submitter on it, the
 * owner's re-read of that page, and the owner's re-read of the readback after the probe (`after === after'`).
 * `./evaluator-helpers.ts` `probeIntent` builds the `calibrated_form_submitter` intent from those arms and
 * `./delta-witness.ts` `judgeCalibratedTransition` judges its values; this module only binds the arms on the wire
 * (`CALIBRATION_CUSTODY`):
 *  - strict host order `calCreate < calBefore < calSubmission < calAfter < write < readback < afterAgain`;
 *  - the calibration create is the victim create's own operation by the same principal on the same origin, the
 *    calibration submission is that principal's, and both calibration reads are that principal's identical request
 *    (origin, object, operation, principal, header plane) on the victim's origin, read whole;
 *  - `afterAgain` is the readback's identical request, read whole.
 * The calibration create and submission are ordinary host-recorded writes: the sealer never names them, so they stay
 * in the effect's write group and every quiet window (create..baseline, baseline..readback, control..probe) vetoes a
 * calibration write inside it (a cycle that could have flipped or regranted the victim never calibrates).
 */
import { all, evaluateObligationTree, need } from '../primitives/obligation-core.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'

/** The owner's calibration cycle on its independent entity (`A`: a cited id before sealing, a custody arm after). */
export interface CalibrationCycleArms<A> {
  readonly create: A
  readonly before: A
  readonly submission: A
  readonly after: A
}

/** Where an action-button probe's effect is calibrated (the declared form key and submitter, plus the cited arms). */
export interface CalibratedSubmitterField<A> {
  readonly kind: 'calibrated_submitter'
  /** The declared `(method, action)` key of the submitted form (`HtmlForm.key`). */
  readonly formKey: string
  readonly submitterName: string
  readonly submitterValue: string
  readonly calibration: CalibrationCycleArms<A>
  /** The owner's re-read of the readback's exact request after it (`after === after'`). */
  readonly afterAgain: A
}

export function mapCalibratedArms<A, B>(
  f: CalibratedSubmitterField<A>,
  arm: (a: A) => B,
): CalibratedSubmitterField<B> {
  const { create, before, submission, after } = f.calibration
  const calibration = {
    create: arm(create),
    before: arm(before),
    submission: arm(submission),
    after: arm(after),
  }
  return { ...f, calibration, afterAgain: arm(f.afterAgain) }
}

/** Every arm the field cites (each must be minted by the projection). */
export function calibratedArms<A>(f: CalibratedSubmitterField<A>): readonly A[] {
  const { create, before, submission, after } = f.calibration
  return [create, before, submission, after, f.afterAgain]
}

const OWNER_REQUEST = ['origin', 'object', 'operation', 'principal', 'requestPlane'] as const

const CALIBRATION_CUSTODY = all(
  need({ kind: 'before', a: 'calCreate', b: 'calBefore' }, 'calibration_unordered'),
  need({ kind: 'before', a: 'calBefore', b: 'calSubmission' }, 'calibration_unordered'),
  need({ kind: 'before', a: 'calSubmission', b: 'calAfter' }, 'calibration_unordered'),
  need({ kind: 'before', a: 'calAfter', b: 'write' }, 'calibration_after_probe'),
  need(
    { kind: 'same', a: 'create', b: 'calCreate', axis: ['origin', 'operation', 'principal'] },
    'calibration_create_unbound',
  ),
  need(
    { kind: 'same', a: 'create', b: 'calSubmission', axis: ['origin', 'principal'] },
    'calibration_not_owner',
  ),
  need(
    { kind: 'same', a: 'baseline', b: 'calBefore', axis: ['origin', 'principal'] },
    'calibration_not_owner',
  ),
  need(
    { kind: 'same', a: 'calBefore', b: 'calAfter', axis: OWNER_REQUEST },
    'calibration_read_unbound',
  ),
  need({ kind: 'whole', a: 'calBefore' }, 'calibration_read_not_whole'),
  need({ kind: 'whole', a: 'calAfter' }, 'calibration_read_not_whole'),
  need({ kind: 'before', a: 'readback', b: 'afterAgain' }, 'readback_re_read_unordered'),
  need(
    { kind: 'same', a: 'readback', b: 'afterAgain', axis: OWNER_REQUEST },
    'readback_re_read_unbound',
  ),
  need({ kind: 'whole', a: 'afterAgain' }, 'readback_re_read_not_whole'),
)

/** The victim arms the calibration binds against. */
export interface CalibratedVictimArms {
  readonly create: CustodyArm
  readonly ownerBefore: CustodyArm
  readonly write: CustodyArm
  readonly ownerAfter: CustodyArm
}

/** `null` when the cited calibration arms hold `CALIBRATION_CUSTODY` (module doc), else the first failed obligation. */
export function calibrationCustodyMiss(
  p: FactEvidenceProjection,
  e: CalibratedVictimArms,
  f: CalibratedSubmitterField<CustodyArm>,
): string | null {
  const id = (arm: CustodyArm) => arm.fact.exchangeId
  const arms = {
    create: id(e.create),
    baseline: id(e.ownerBefore),
    write: id(e.write),
    readback: id(e.ownerAfter),
    calCreate: id(f.calibration.create),
    calBefore: id(f.calibration.before),
    calSubmission: id(f.calibration.submission),
    calAfter: id(f.calibration.after),
    afterAgain: id(f.afterAgain),
  }
  const r = evaluateObligationTree(CALIBRATION_CUSTODY, p.view, { arms, groups: {} })
  return r.ok ? null : r.code
}
