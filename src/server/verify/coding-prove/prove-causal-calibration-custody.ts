/**
 * Gap 2A W2 (Move 6) host calibration custody (`layer: verify`, host-only, pure): which recorded exchanges a
 * `small_domain_transition` cites when its HTML probe is an action-button write (`<button name=action value=approve>`)
 * whose form body never names the field it flips. The kernel's `calibrated_form_submitter` intent
 * (`delta-witness.ts` `judgeCalibratedTransition`) judges such a probe only against the owner's own submission of the
 * identical declared submitter on an independent, owner-created calibration entity; this module only cites it:
 *  - `body_field`: the probe's form body names the target control (or carries no declared submitter): the existing
 *    `request_path` intent, unchanged;
 *  - `calibrated_submitter`: the probe's form body carries exactly one submitter a baseline form declares (the field's
 *    own form or a sibling action-button form), and the owner's calibration cycle (a create of the claim's own create
 *    line, a read of another page, the owner's submission of that exact submitter, the owner's re-read of that page)
 *    sits strictly before the probe in host order, with the owner's re-read of the readback after it
 *    (`after === after'`);
 *  - `calibrated_command` (CC-R3 `P_cal` / `P_cal2`): a REST/JSON command naming no field, cited by
 *    `./prove-causal-command-calibration.ts`;
 *  - `refused`: an action-button probe whose custody is incomplete or not the owner's (typed reason).
 * Every cited exchange is a host-recorded fact selected by host persona custody (never a script-named id), so a
 * calibration submitted by any other principal, or carrying another submitter value, is never selected. The host never
 * judges a value: the kernel decides form binding, entity independence and the directional calibration bar.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { CodecDocument, HtmlSubmitter } from '../../kernel/causal/entity-binding.ts'
import {
  probeBodyCodecOf,
  readFormBodyField,
  type FormBodyCodec,
} from '../../kernel/causal/form-request-body.ts'
import type { SmallDomainFieldTarget } from './prove-transition-target-derivation.ts'
import {
  commandCalibrationOf,
  type CommandCalibrationCustody,
} from './prove-causal-command-calibration.ts'
import { latestRecorded } from './prove-causal-disclosure-producer.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { headerOf } from './prove-wire-diff.ts'

/** The claim exchanges the custody reads (`SmallDomainClaim` structurally). */
interface CalibrationClaim {
  readonly probe: RecordedProveExchange
  readonly create: RecordedProveExchange
  readonly baseline: RecordedProveExchange
  readonly readback: RecordedProveExchange
}

export type CalibrationCustodyRefusal =
  | 'submitter_ambiguous'
  | 'calibration_not_owner'
  | 'calibration_submission_missing'
  | 'calibration_before_missing'
  | 'calibration_after_missing'
  | 'calibration_create_missing'
  | 'readback_re_read_missing'

/** The owner's calibration cycle on its independent entity, in strict host order (all before the probe). */
export interface CalibrationCycle {
  readonly create: RecordedProveExchange
  readonly before: RecordedProveExchange
  readonly submission: RecordedProveExchange
  readonly after: RecordedProveExchange
}

export type ProbeIntentCustody =
  | { readonly kind: 'body_field' }
  | {
      readonly kind: 'calibrated_submitter'
      readonly formKey: string
      readonly submitter: HtmlSubmitter
      readonly calibration: CalibrationCycle
      /** The owner's re-read of the readback's exact request after it (`after === after'`). */
      readonly afterAgain: RecordedProveExchange
    }
  | CommandCalibrationCustody
  | { readonly kind: 'refused'; readonly reason: CalibrationCustodyRefusal }

const refused = (reason: CalibrationCustodyRefusal): ProbeIntentCustody => ({
  kind: 'refused',
  reason,
})

const sameRequest = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery === b.pathAndQuery

/** A recorded request's form body through the codec its `content-type` names (`null`: none, JSON or unread). */
function formBodyOf(
  e: RecordedProveExchange,
): { readonly codec: FormBodyCodec; readonly text: string } | null {
  const contentType = headerOf(e.requestHeaders, 'content-type')
  const codec = contentType === undefined ? null : probeBodyCodecOf(contentType)
  if (codec === null || codec.kind === 'json' || e.requestBody === undefined) return null
  return { codec, text: e.requestBody }
}

const carries = (e: RecordedProveExchange, s: HtmlSubmitter): boolean => {
  const body = formBodyOf(e)
  if (body === null) return false
  const read = readFormBodyField(body.codec, body.text, s.name)
  return read.ok && read.value === s.value
}

/** The page declares the form keyed `formKey` with the submitter `s` (the calibration entity's own page). */
const declares = (doc: CodecDocument, formKey: string, s: HtmlSubmitter): boolean =>
  doc.kind === 'html_form' &&
  doc.forms.some(
    f => f.key === formKey && f.submitters.some(d => d.name === s.name && d.value === s.value),
  )

/**
 * Plans the probe's intent custody (module doc); `decode` is the settlement's sealed decode of a recorded response. A
 * probe left on `body_field` by the form custody cites the owner's CC-R3 `P_cal` / `P_cal2` REST/JSON command cycle
 * when one is recorded (`./prove-causal-command-calibration.ts`).
 */
export function probeIntentCustodyOf(
  exchanges: readonly RecordedProveExchange[],
  claim: CalibrationClaim,
  target: SmallDomainFieldTarget,
  decode: (exchange: RecordedProveExchange) => CodecDocument,
): ProbeIntentCustody {
  const form = formIntentCustodyOf(exchanges, claim, target, decode)
  if (form.kind !== 'body_field') return form
  return commandCalibrationOf(exchanges, claim, target, decode) ?? form
}

function formIntentCustodyOf(
  exchanges: readonly RecordedProveExchange[],
  claim: CalibrationClaim,
  target: SmallDomainFieldTarget,
  decode: (exchange: RecordedProveExchange) => CodecDocument,
): ProbeIntentCustody {
  const [form, control] = target.fieldPath
  const baseline = decode(claim.baseline)
  const body = formBodyOf(claim.probe)
  if (target.fieldPath.length !== 2 || form?.kind !== 'key' || control?.kind !== 'key')
    return { kind: 'body_field' }
  if (baseline.kind !== 'html_form' || body === null) return { kind: 'body_field' }
  const named = readFormBodyField(body.codec, body.text, control.key)
  if (named.ok || named.reason !== 'field_absent') return { kind: 'body_field' }
  // The submitter may sit in any form the baseline declares (an action-button form beside the field's edit form): the
  // kernel binds the probe's request line to the cited form key and judges it.
  const carried = baseline.forms.flatMap(f =>
    f.submitters
      .filter(s => carries(claim.probe, s))
      .map(submitter => ({ formKey: f.key, submitter })),
  )
  if (carried.length === 0) return { kind: 'body_field' }
  const [only] = carried
  if (only === undefined || carried.length !== 1) return refused('submitter_ambiguous')
  const { formKey, submitter } = only
  const owner = claim.create.actorPersona
  if (owner === claim.probe.actorPersona) return refused('calibration_not_owner')
  const ownerBefore = (e: RecordedProveExchange, seq: number) =>
    e.actorPersona === owner && e.seq < seq && e.exchangeId !== claim.probe.exchangeId
  const submission = latestRecorded(
    exchanges,
    e =>
      ownerBefore(e, claim.probe.seq) &&
      e.origin === claim.probe.origin &&
      e.method.toUpperCase() === claim.probe.method.toUpperCase() &&
      carries(e, submitter),
  )
  if (submission === undefined) return refused('calibration_submission_missing')
  const before = latestRecorded(
    exchanges,
    e =>
      ownerBefore(e, submission.seq) &&
      isBodilessReadMethod(e.method) &&
      !sameRequest(e, claim.baseline) &&
      declares(decode(e), formKey, submitter),
  )
  if (before === undefined) return refused('calibration_before_missing')
  const after = exchanges.find(
    e =>
      ownerBefore(e, claim.probe.seq) &&
      e.seq > submission.seq &&
      sameRequest(e, before) &&
      isBodilessReadMethod(e.method),
  )
  if (after === undefined) return refused('calibration_after_missing')
  const create = latestRecorded(
    exchanges,
    e =>
      ownerBefore(e, before.seq) &&
      e.exchangeId !== claim.create.exchangeId &&
      sameRequest(e, claim.create),
  )
  if (create === undefined) return refused('calibration_create_missing')
  const afterAgain = latestRecorded(
    exchanges,
    e => e.actorPersona === owner && e.seq > claim.readback.seq && sameRequest(e, claim.readback),
  )
  if (afterAgain === undefined) return refused('readback_re_read_missing')
  return {
    kind: 'calibrated_submitter',
    formKey,
    submitter,
    calibration: { create, before, submission, after },
    afterAgain,
  }
}
