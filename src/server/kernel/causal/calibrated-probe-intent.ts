/**
 * CC-R3 (`layer: kernel`; pure, sync, zero-I/O): builds the owner-calibrated small-domain probe intent from sealed arms,
 * split out of `./evaluator-helpers.ts` `probeIntent`. An HTML action-button probe (`calibrated_submitter`) yields the
 * `calibrated_form_submitter` intent; a REST/JSON command (`calibrated_command`: bodyless or a JSON body naming no value
 * it sets) yields `calibrated_json_command`, judged against the owner's `P_cal` / `P_cal2` (or DJ-3 `P_term`, its
 * `settle`: `commandSettleOf`) commands on an independent calibration entity (`./transition-value.ts`
 * `judgeCalibratedCommand`). The principals are the sealed arms' attested
 * actors (an anonymous arm attests none); a body read through no codec, or of the other plane's codec, binds nothing.
 */
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import {
  commandSettleOf,
  type CalibratedProbeField,
  type CommandCycleArms,
} from './calibrated-submitter-custody.ts'
import {
  codecDocumentOf,
  ownerRead,
  sealedRequestBody,
  type SealedRequestBody,
} from './sealed-owner-read.ts'
import type {
  CommandSettle,
  JsonCommandBody,
  JsonCommandCycle,
} from './terminal-command-calibration.ts'
import type { SmallDomainOwnerRead, SmallDomainProbeIntent } from './transition-value.ts'

const actor = ({ fact }: CustodyArm): string =>
  fact.isAnonymous ? '' : (fact.canonicalActor ?? '')

const lineOf = ({ fact }: CustodyArm) => ({
  origin: fact.origin,
  method: fact.method.trim().toUpperCase(),
  pathAndQuery: fact.pathAndQuery,
})

/** A REST/JSON command body: none, or JSON text read through its sealed `application/json` codec. */
function commandBody(body: SealedRequestBody): JsonCommandBody | null {
  if (body.kind === 'bodyless') return body
  return body.kind === 'text' && body.codec?.kind === 'json'
    ? { kind: 'json', text: body.text }
    : null
}

/** DJ-3: the owner's settled second command, with `P_term`'s untouched control `C0` read whole (`null`: unsettled). */
function commandSettle(
  p: FactEvidenceProjection,
  field: Extract<CalibratedProbeField<CustodyArm>, { readonly kind: 'calibrated_command' }>,
): CommandSettle<SmallDomainOwnerRead> | null {
  const kind = commandSettleOf(p, field)
  const { control } = field.calibration
  if (kind !== 'terminal_refused') return kind === null ? null : { kind }
  if (control === undefined) return null
  const createResponse = codecDocumentOf(p, control.create)
  return {
    kind,
    control: {
      createResponse,
      before: ownerRead(p, control.before),
      after: ownerRead(p, control.after),
    },
  }
}

/**
 * The calibrated intent of a probe whose field is owner-calibrated (`probeBody`: the probe's sealed request body;
 * `create`: principal_b's create). A body that does not match the field's plane is `body_unbound` (fail closed).
 */
export function calibratedProbeIntent(
  p: FactEvidenceProjection,
  probeBody: SealedRequestBody,
  create: CustodyArm,
  field: CalibratedProbeField<CustodyArm>,
): SmallDomainProbeIntent {
  const cal = field.calibration
  const principals = (submitter: CustodyArm) => ({
    targetOwner: actor(create),
    calibrationCreator: actor(cal.create),
    calibrationSubmitter: actor(submitter),
  })
  if (field.kind === 'calibrated_command') {
    const body = commandBody(probeBody)
    const [first, second] = field.calibration.cycles
    const cycle = (
      c: CommandCycleArms<CustodyArm>,
    ): JsonCommandCycle<SmallDomainOwnerRead> | null => {
      const b = commandBody(sealedRequestBody(p, c.submission))
      return b === null
        ? null
        : { submission: lineOf(c.submission), body: b, after: ownerRead(p, c.after) }
    }
    const [c1, c2] = [cycle(first), cycle(second)]
    // Both owner commands must be the owner's: the second submitter is judged as the calibration submitter too.
    const submitters = [actor(first.submission), actor(second.submission)]
    const settle = commandSettle(p, field)
    if (body === null || c1 === null || c2 === null || submitters[0] !== submitters[1] || !settle)
      return { kind: 'body_unbound' }
    return {
      kind: 'calibrated_json_command',
      body,
      calibration: {
        principals: principals(first.submission),
        createResponse: codecDocumentOf(p, cal.create),
        before: ownerRead(p, cal.before),
        cycles: [c1, c2],
        settle,
      },
      afterAgain: ownerRead(p, field.afterAgain),
    }
  }
  if (probeBody.kind !== 'text' || !probeBody.codec || probeBody.codec.kind === 'json')
    return { kind: 'body_unbound' }
  const calBody = sealedRequestBody(p, field.calibration.submission)
  if (calBody.kind !== 'text' || !calBody.codec || calBody.codec.kind === 'json')
    return { kind: 'body_unbound' }
  return {
    kind: 'calibrated_form_submitter',
    body: { codec: probeBody.codec, text: probeBody.text },
    formKey: field.formKey,
    submitterName: field.submitterName,
    submitterValue: field.submitterValue,
    calibration: {
      principals: principals(field.calibration.submission),
      createResponse: codecDocumentOf(p, cal.create),
      before: ownerRead(p, cal.before),
      submission: lineOf(field.calibration.submission),
      body: { codec: calBody.codec, text: calBody.text },
      after: ownerRead(p, field.calibration.after),
    },
    afterAgain: ownerRead(p, field.afterAgain),
  }
}
