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
 *  - the calibration create is the principal_b create's own operation by the same principal on the same origin, the
 *    calibration submission is that principal's, and both calibration reads are that principal's identical request
 *    (origin, object, operation, principal, header plane) on principal_b's origin, read whole;
 *  - `afterAgain` is the readback's identical request, read whole.
 * The calibration create and submission are ordinary host-recorded writes: the sealer never names them, so they stay
 * in the effect's write group and every quiet window (create..baseline, baseline..readback, control..probe) vetoes a
 * calibration write inside it (a cycle that could have flipped or regranted principal_b never calibrates).
 */
import { all, evaluateObligationTree, need } from '../primitives/obligation-core.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'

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

/**
 * CC-R3 `P_cal` / `P_cal2`: one owner command on the calibration entity and the owner's whole read of it after.
 */
export interface CommandCycleArms<A> {
  readonly submission: A
  readonly after: A
}

/**
 * CC-R3 `P_cal` / `P_cal2`: where a REST/JSON command probe (bodyless or JSON, naming no value it sets) is calibrated:
 * the owner's create and read of an independent calibration entity, then two identical owner commands on it, each
 * followed by the owner's read (`COMMAND_CUSTODY`), plus the owner's re-read of the readback after the probe.
 */
export interface CalibratedCommandField<A> {
  readonly kind: 'calibrated_command'
  readonly calibration: {
    readonly create: A
    readonly before: A
    readonly cycles: readonly [CommandCycleArms<A>, CommandCycleArms<A>]
  }
  readonly afterAgain: A
}

/** Every owner-calibrated probe field (an HTML action-button submitter or a REST/JSON command). */
export type CalibratedProbeField<A> = CalibratedSubmitterField<A> | CalibratedCommandField<A>

export function mapCalibratedArms<A, B>(
  f: CalibratedProbeField<A>,
  arm: (a: A) => B,
): CalibratedProbeField<B> {
  if (f.kind === 'calibrated_command') {
    const { create, before, cycles } = f.calibration
    const cycle = (c: CommandCycleArms<A>) => ({
      submission: arm(c.submission),
      after: arm(c.after),
    })
    const calibration = {
      create: arm(create),
      before: arm(before),
      cycles: [cycle(cycles[0]), cycle(cycles[1])] as const,
    }
    return { kind: f.kind, calibration, afterAgain: arm(f.afterAgain) }
  }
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
export function calibratedArms<A>(f: CalibratedProbeField<A>): readonly A[] {
  if (f.kind === 'calibrated_command') {
    const { create, before, cycles } = f.calibration
    const turns = cycles.flatMap(c => [c.submission, c.after])
    return [create, before, ...turns, f.afterAgain]
  }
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

/**
 * CC-R3 `P_cal` / `P_cal2` custody: strict host order
 * `calCreate < calBefore < cmd1 < after1 < cmd2 < after2 < write < readback < afterAgain`; the calibration create is
 * the principal_b create's own operation by the same principal on the same origin; both commands are that principal's
 * identical request (origin, object, operation, principal, header plane) on one entity; every calibration read is the
 * owner's identical request on principal_b's origin, read whole; `afterAgain` is the readback's identical request.
 */
const COMMAND_CUSTODY = all(
  need({ kind: 'before', a: 'calCreate', b: 'calBefore' }, 'calibration_unordered'),
  need({ kind: 'before', a: 'calBefore', b: 'cmd1' }, 'calibration_unordered'),
  need({ kind: 'before', a: 'cmd1', b: 'after1' }, 'calibration_unordered'),
  need({ kind: 'before', a: 'after1', b: 'cmd2' }, 'calibration_unordered'),
  need({ kind: 'before', a: 'cmd2', b: 'after2' }, 'calibration_unordered'),
  need({ kind: 'before', a: 'after2', b: 'write' }, 'calibration_after_probe'),
  need(
    { kind: 'same', a: 'create', b: 'calCreate', axis: ['origin', 'operation', 'principal'] },
    'calibration_create_unbound',
  ),
  need(
    { kind: 'same', a: 'create', b: 'cmd1', axis: ['origin', 'principal'] },
    'calibration_not_owner',
  ),
  need({ kind: 'same', a: 'cmd1', b: 'cmd2', axis: OWNER_REQUEST }, 'calibration_command_unbound'),
  need(
    { kind: 'same', a: 'baseline', b: 'calBefore', axis: ['origin', 'principal'] },
    'calibration_not_owner',
  ),
  need(
    { kind: 'same', a: 'calBefore', b: 'after1', axis: OWNER_REQUEST },
    'calibration_read_unbound',
  ),
  need(
    { kind: 'same', a: 'calBefore', b: 'after2', axis: OWNER_REQUEST },
    'calibration_read_unbound',
  ),
  need({ kind: 'whole', a: 'calBefore' }, 'calibration_read_not_whole'),
  need({ kind: 'whole', a: 'after1' }, 'calibration_read_not_whole'),
  need({ kind: 'whole', a: 'after2' }, 'calibration_read_not_whole'),
  need({ kind: 'before', a: 'readback', b: 'afterAgain' }, 'readback_re_read_unordered'),
  need(
    { kind: 'same', a: 'readback', b: 'afterAgain', axis: OWNER_REQUEST },
    'readback_re_read_unbound',
  ),
  need({ kind: 'whole', a: 'afterAgain' }, 'readback_re_read_not_whole'),
)

/** The principal_b arms the calibration binds against. */
export interface CalibratedVictimArms {
  readonly create: CustodyArm
  readonly ownerBefore: CustodyArm
  readonly write: CustodyArm
  readonly ownerAfter: CustodyArm
}

/**
 * `null` when the cited calibration arms hold their custody tree (`CALIBRATION_CUSTODY` for an action-button submitter,
 * `COMMAND_CUSTODY` for a REST/JSON command), else the first failed obligation. A REST/JSON calibration credits a
 * command as the cause of its entity's move only when that command was executed: each cited owner command must be a
 * served substantive `2xx` (`ok` / `credit`, the probe's own bar), else `calibration_command_unserved` (a refused
 * command beside an organic, e.g. scheduled, flip never calibrates). An action-button calibration submission owes the
 * probe's own bar too (`smallDomainStage`: a served `2xx` or a non-auth-sink redirect, a PRG candidate its `calAfter`
 * re-read witnesses), else `calibration_submission_unserved` (a refused or auth-sunk submission never calibrates).
 */
export function calibrationCustodyMiss(
  p: FactEvidenceProjection,
  e: CalibratedVictimArms,
  f: CalibratedProbeField<CustodyArm>,
): string | null {
  const id = (arm: CustodyArm) => arm.fact.exchangeId
  const victim = {
    create: id(e.create),
    baseline: id(e.ownerBefore),
    write: id(e.write),
    readback: id(e.ownerAfter),
    calCreate: id(f.calibration.create),
    calBefore: id(f.calibration.before),
    afterAgain: id(f.afterAgain),
  }
  if (f.kind === 'calibrated_command') {
    const [first, second] = f.calibration.cycles
    const arms = {
      ...victim,
      cmd1: id(first.submission),
      after1: id(first.after),
      cmd2: id(second.submission),
      after2: id(second.after),
    }
    const r = evaluateObligationTree(COMMAND_CUSTODY, p.view, { arms, groups: {} })
    if (!r.ok) return r.code
    const served = (c: CommandCycleArms<CustodyArm>) =>
      outcomeAdmits(foldSealedOutcome(p.view, c.submission.ref), 'ok', 'credit')
    return served(first) && served(second) ? null : 'calibration_command_unserved'
  }
  const arms = {
    ...victim,
    calSubmission: id(f.calibration.submission),
    calAfter: id(f.calibration.after),
  }
  const r = evaluateObligationTree(CALIBRATION_CUSTODY, p.view, { arms, groups: {} })
  if (!r.ok) return r.code
  const o = foldSealedOutcome(p.view, f.calibration.submission.ref)
  const served =
    outcomeAdmits(o, 'ok', 'credit') || (o.kind === 'other' && o.outcome.kind === 'redirect')
  return served ? null : 'calibration_submission_unserved'
}
