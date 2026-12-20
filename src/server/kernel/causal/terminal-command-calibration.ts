/**
 * DJ-3 owner-calibrated probes (`layer: kernel`; pure, sync, zero-I/O, zero-regex, zero-wordlist): the calibration
 * witnesses a small-domain probe that never names the value it sets is judged against, the positional JSON delta every
 * command cycle is read through, and the two DJ-3 bars over decoded documents:
 *  - `P_term` (`judgeTerminalCommandCalibration`): a one-way REST/JSON command whose owner `cmd2` the wire refused as a
 *    well-formed state conflict / validation refusal (`./calibrated-submitter-custody.ts` `commandSettleOf`: never an
 *    auth denial, a throttle, a `404`, a malformed `400`, a `412` or a `5xx`) calibrates only when `after2` holds every
 *    non-volatile leaf of `after1`, the field is no counter (`small_integer`), and the owner's untouched sibling control
 *    `C0` (an independent owner entity read before `cmd1` and after `cmd2`, `TERMINAL_CONTROL`) held the calibration's
 *    before value throughout (a timer or scheduler moving every pending entity moves `C0` too);
 *  - the HTML calibrated subset (`calibratedSubmitterSubsetMiss`): the closed-domain positions the probe changed are
 *    exactly those the owner's own calibration submission changed (calibrated side effects, reproduced whole).
 * Owner calibration (`ownerCalibrated`, `independentCalibrationEntity`): the victim's owner, never the prober, made
 * the calibration on an independent entity (another server-minted handle at the victim's entity path).
 */
import {
  bindCreatedEntity,
  readCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type CodecPathSegment,
  type EntityBinding,
} from './entity-binding.ts'
import type { FormBodyCodec } from './form-request-body.ts'
import type { RecordedRequest } from '../support/observed-operation.ts'

/** A recorded form submission's or command's request line (its body binds only through the sealed intent). */
export type FormSubmissionLine = Omit<RecordedRequest, 'requestBody'>

/** A REST/JSON command's body: none, or a JSON text identical on every calibrated cycle. */
export type JsonCommandBody =
  | { readonly kind: 'bodyless' }
  | { readonly kind: 'json'; readonly text: string }

/** Host-attested principals: the victim entity's owner, the calibration entity's creator and its submitter. */
export interface CalibrationPrincipals {
  readonly targetOwner: string
  readonly calibrationCreator: string
  readonly calibrationSubmitter: string
}

/**
 * Gap 2A W2 (Move 6): the owner's own submission of the identical declared form key and submitter on an independent,
 * owner-created calibration entity (bound at principal_b's `entityPath`), with its owner reads `R` before and after.
 */
export interface OwnerCalibrationWitness<R> {
  readonly principals: CalibrationPrincipals
  /** The host-observed (server-minted) create response of the calibration entity. */
  readonly createResponse: CodecDocument
  readonly before: R
  readonly submission: FormSubmissionLine
  readonly body: { readonly codec: FormBodyCodec; readonly text: string }
  readonly after: R
}

/** One owner command of a `calibrated_json_command` calibration and the owner's read `R` of the entity after it. */
export interface JsonCommandCycle<R> {
  readonly submission: FormSubmissionLine
  readonly body: JsonCommandBody
  readonly after: R
}

/**
 * How the owner's second command settled (`./calibrated-submitter-custody.ts` `commandSettleOf`): a served substantive
 * `2xx` (`P_cal2`: terminal, idempotent or toggle), or a wire-credited state refusal of an already-applied one-way
 * command (`P_term`), judged beside the owner's untouched sibling control `C0` (its create and reads `R`).
 */
export type CommandSettleKind = 'repeat_served' | 'terminal_refused'
export type CommandSettle<R> =
  | { readonly kind: 'repeat_served' }
  | {
      readonly kind: 'terminal_refused'
      readonly control: {
        readonly createResponse: CodecDocument
        readonly before: R
        readonly after: R
      }
    }

/**
 * The owner-calibrated probe intents over owner reads `R`: (Gap 2A W2, HTML only) a form body carrying one declared
 * action-button submitter, or (CC-R3 / DJ-3) a bodyless or JSON command judged against the owner's two identical
 * commands on an independent calibration entity.
 */
export type CalibratedProbeIntent<R> =
  | {
      readonly kind: 'calibrated_form_submitter'
      readonly body: { readonly codec: FormBodyCodec; readonly text: string }
      /** The declared `(method, action)` key of the submitted form (`HtmlForm.key`). */
      readonly formKey: string
      readonly submitterName: string
      readonly submitterValue: string
      readonly calibration: OwnerCalibrationWitness<R>
      /** The owner's re-read of the readback after the probe (`after === after'`). */
      readonly afterAgain: R
    }
  | {
      readonly kind: 'calibrated_json_command'
      readonly body: JsonCommandBody
      readonly calibration: {
        readonly principals: CalibrationPrincipals
        readonly createResponse: CodecDocument
        readonly before: R
        /** `P_cal` then `P_cal2` / `P_term`: the owner's two identical commands, each with the owner's read after it. */
        readonly cycles: readonly [JsonCommandCycle<R>, JsonCommandCycle<R>]
        readonly settle: CommandSettle<R>
      }
      readonly afterAgain: R
    }

/** The victim's owner, not the prober, created the calibration entity and submitted every calibration write. */
export function ownerCalibrated(p: CalibrationPrincipals, actorIds: readonly string[]): boolean {
  const { targetOwner, calibrationCreator, calibrationSubmitter } = p
  return (
    targetOwner.length > 0 &&
    calibrationCreator === targetOwner &&
    calibrationSubmitter === targetOwner &&
    !actorIds.includes(targetOwner)
  )
}

/** The calibration entity's server-minted binding at `entityPath`, another handle than the victim's (`null`: none). */
export function independentCalibrationEntity(
  createResponse: CodecDocument,
  entityPath: CodecPath,
  victim: EntityBinding,
): EntityBinding | null {
  const cal = bindCreatedEntity(createResponse, entityPath)
  if (!cal.ok) return null
  const same =
    cal.binding.handle.kind === victim.handle.kind &&
    cal.binding.handle.value === victim.handle.value
  return same ? null : cal.binding
}

/** A JSON scalar as the kernel's codec leaf (`null`: a container; JSON never holds a non-finite number). */
function jsonScalar(v: unknown): CodecLeaf | null {
  if (v === null) return { kind: 'null' }
  if (typeof v === 'string') return { kind: 'string', value: v }
  if (typeof v === 'boolean') return { kind: 'boolean', value: v }
  return typeof v === 'number' && Number.isFinite(v) ? { kind: 'number', value: v } : null
}

/** A codec path's position key, independent of how its segment objects were spelled. */
export const positionKey = (path: CodecPath): string =>
  JSON.stringify(path.map(s => (s.kind === 'key' ? ['k', s.key] : ['i', s.index])))

/** Every non-root scalar of a JSON tree by exact position (`null`: no JSON tree, or a shared / cyclic node). */
export function jsonScalarLeaves(doc: CodecDocument): ReadonlyMap<string, CodecLeaf> | null {
  if (doc.kind !== 'json') return null
  const out = new Map<string, CodecLeaf>()
  const seen = new Set<object>()
  const stack: { readonly node: unknown; readonly path: CodecPath }[] = [
    { node: doc.root, path: [] },
  ]
  for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
    const { node, path } = top
    if (typeof node !== 'object' || node === null) {
      const leaf = jsonScalar(node)
      if (leaf !== null && path.length > 0) out.set(positionKey(path), leaf)
      continue
    }
    if (seen.has(node)) return null
    seen.add(node)
    const children: readonly (readonly [CodecPathSegment, unknown])[] = Array.isArray(node)
      ? node.map((child: unknown, index) => [{ kind: 'index', index }, child] as const)
      : Object.entries(node).map(([key, child]) => [{ kind: 'key', key }, child] as const)
    for (const [segment, child] of children) stack.push({ node: child, path: [...path, segment] })
  }
  return out
}

export const sameJsonLeaf = (a: CodecLeaf | undefined, b: CodecLeaf | undefined): boolean =>
  a === undefined || b === undefined
    ? a === b
    : a.kind === b.kind && (a.kind === 'null' || (b.kind !== 'null' && a.value === b.value))

/** Every position two JSON readings disagree on (held by one side only, or held differently). */
export const changedPositions = (
  a: ReadonlyMap<string, CodecLeaf>,
  b: ReadonlyMap<string, CodecLeaf>,
): readonly string[] =>
  [...new Set([...a.keys(), ...b.keys()])].filter(k => !sameJsonLeaf(a.get(k), b.get(k)))

/** The non-volatile changed positions of one cycle (`null`: a read is no positional JSON tree). */
export function cycleChanges(
  before: CodecDocument,
  after: CodecDocument,
  reRead: CodecDocument | null,
): {
  readonly changed: ReadonlySet<string>
  readonly after: ReadonlyMap<string, CodecLeaf>
} | null {
  const [base, now] = [jsonScalarLeaves(before), jsonScalarLeaves(after)]
  const again = reRead === null ? base : jsonScalarLeaves(reRead)
  if (base === null || now === null || again === null) return null
  const volatile = new Set(changedPositions(base, again))
  return { changed: new Set(changedPositions(base, now).filter(k => !volatile.has(k))), after: now }
}

/**
 * DJ-3 HTML calibrated subset: every closed-domain position the probe changed (`probeChanged`, position keys) is one the
 * owner's calibration submission changed too (`calChanged`), and the calibration moved no position the probe left
 * alone (the submitter's calibrated delta, reproduced whole); any other change is unexplained (`ambiguous_field_path`).
 */
export function calibratedSubmitterSubsetMiss(
  calChanged: ReadonlySet<string>,
  probeChanged: ReadonlySet<string>,
): 'ambiguous_field_path' | null {
  const within = (a: ReadonlySet<string>, b: ReadonlySet<string>) => [...a].every(k => b.has(k))
  return within(probeChanged, calChanged) && within(calChanged, probeChanged)
    ? null
    : 'ambiguous_field_path'
}

/**
 * DJ-3 `P_term` over decoded documents, for a calibration whose owner `cmd2` was a wire-credited state refusal: the
 * field's declared domain kind, the calibration entity's reads before `cmd1` and after each command, and the untouched
 * control `C0`'s reads before `cmd1` and after `cmd2` (custody: `./calibrated-submitter-custody.ts`).
 */
export interface TerminalCommandCalibrationInput {
  readonly domainKind: 'boolean' | 'reference' | 'enum' | 'small_integer'
  readonly fieldPath: CodecPath
  readonly calBefore: CodecDocument
  readonly after1: CodecDocument
  readonly after2: CodecDocument
  readonly controlBefore: CodecDocument
  readonly controlAfter: CodecDocument
}

export type TerminalCommandCalibrationReject =
  | 'calibration_command_unserved'
  | 'calibration_control_drifted'
  | 'calibration_not_idempotent'

/**
 * Judges `P_term`, fail closed:
 *  1. the field is no counter: a `small_integer` refusal never stands in for a served `P_cal2` (a monotonic counter
 *     refusing a repeat still ticks on the next served one) -> `calibration_command_unserved`;
 *  2. `C0` reads the calibration's before value at the field before `cmd1` and still after `cmd2` ->
 *     `calibration_control_drifted`;
 *  3. `after2` holds every leaf of `after1` except the positions `C0` drifted on (volatile without any write) ->
 *     `calibration_not_idempotent`.
 */
export function judgeTerminalCommandCalibration(
  input: TerminalCommandCalibrationInput,
):
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: TerminalCommandCalibrationReject } {
  const no = (reason: TerminalCommandCalibrationReject) => ({ ok: false, reason }) as const
  if (input.domainKind === 'small_integer') return no('calibration_command_unserved')
  const field = positionKey(input.fieldPath)
  const at = (doc: CodecDocument): CodecLeaf | undefined => {
    const r = readCodecPath(doc, input.fieldPath)
    return r.ok ? r.leaf : undefined
  }
  const [calBefore, c0] = [at(input.calBefore), at(input.controlBefore)]
  const drift = cycleChanges(input.controlBefore, input.controlAfter, null)
  if (calBefore === undefined || !sameJsonLeaf(c0, calBefore) || drift === null)
    return no('calibration_control_drifted')
  if (drift.changed.has(field)) return no('calibration_control_drifted')
  const settle = cycleChanges(input.after1, input.after2, null)
  if (settle === null || [...settle.changed].some(k => !drift.changed.has(k)))
    return no('calibration_not_idempotent')
  return { ok: true }
}
