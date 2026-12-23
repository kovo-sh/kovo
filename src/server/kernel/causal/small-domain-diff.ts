/**
 * Gap 2A W1 (`GAP2A-W1-FORM-SMALL-DOMAIN`, Moves 2 + 4; `layer: kernel` k2; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist): the multi-leaf HTML `CodecDocument` delta of a small-domain transition and its WHATWG form binding.
 *
 * An HTML owner read is evidence about the probe only through the ONE `<form>` it declares whose resolved submission
 * target (`FormKey`: method, then `action` resolved against the read's own URL and `<base href>`, fragment dropped) is
 * exactly the probe's request line (no URL-prefix matching: a `POST /projects/7/comments` never binds the parent
 * `/projects/7` form). Every read must declare exactly one such form and no form with an undecidable target
 * (`ambiguous_form_control`: `method=dialog`, a colliding `(method, action)`, a submitter override, or a query nonce
 * that changed between reads), and the observed field must sit in it (`probe_form_unbound`).
 *
 * The delta is every control position whose reading differs between the owner's before and after reads, with the
 * markup-declared `ControlDomain` of each side. Co-mutated `unbounded_text` controls (a hidden `decided_at`, a rotated
 * token) are tolerated; EVERY closed-domain position (`<select>`, radio group, checkbox) that changed must sit in the
 * bound form and be bound by the probe body (its name once, carrying exactly the after value; a checkbox only to its
 * `on` value), else `ambiguous_field_path`. A changed ambiguous reading is undecidable (`ambiguous_field_path`). A
 * closed-domain after value that names the acting principal (`actor_principal_value`, R3-1) is a self-enrollment the
 * probe's own identity explains, never a cross-principal write.
 */
import {
  formControlAt,
  readCodecPath,
  sameCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type ControlDomain,
  type HtmlControlReading,
  type HtmlFormControl,
  type HtmlSubmitter,
} from './entity-binding.ts'
import { readFormBodyField, type FormBodyCodec } from './form-request-body.ts'
import {
  isObservedOperation,
  operationsAgree,
  requestOperation,
} from '../support/observed-operation.ts'
import { asJson, repeatsJsonKey } from '../support/json-leaves.ts'
import { sameKeyCarrier, uniqueKeySlot } from '../support/key-address-planes.ts'
import {
  decodeKeyAddressSlots,
  foldRequestHeaders,
  type KeyAddressCarrier,
} from '../support/object-address-planes.ts'
import {
  calibratedSubmitterSubsetMiss,
  changedPositions,
  cycleChanges,
  jsonScalarLeaves,
  positionKey,
  sameJsonLeaf,
  type FormSubmissionLine,
  type JsonCommandBody,
} from './terminal-command-calibration.ts'

type HtmlFormDocument = Extract<CodecDocument, { readonly kind: 'html_form' }>

/** The probe's recorded request line and the acting principal's attested identities (`./delta-witness.ts` witness). */
export interface ProbeSubmission extends FormSubmissionLine {
  /** Attested identities of the acting principal (the R3-1 self-ID veto). */
  readonly actorIds: readonly string[]
}

/** One served owner read of an HTML page: the decoded page and the request target it was read at. */
export interface HtmlOwnerRead {
  readonly url: string
  readonly document: HtmlFormDocument
}

export type HtmlFormTransitionReject =
  | 'ambiguous_form_control'
  | 'probe_form_unbound'
  | 'field_domain_unbounded'
  | 'after_outside_control_domain'
  | 'ambiguous_field_path'
  | 'actor_principal_value'

/** One control position the delta changed, with each side's reading (`null`: absent on that side). */
export interface ChangedControl {
  readonly path: CodecPath
  readonly before: HtmlControlReading | null
  readonly after: HtmlControlReading | null
}

/** Every position whose reading differs between two pages (value, domain state, or presence), in after-then-before order. */
export function computeSmallDomainDelta(
  before: HtmlFormDocument,
  after: HtmlFormDocument,
): readonly ChangedControl[] {
  const find = (doc: HtmlFormDocument, path: CodecPath): HtmlFormControl | undefined =>
    doc.controls.find(c => sameCodecPath(c.path, path))
  const paths = [...after.controls, ...before.controls].map(c => c.path)
  const seen = new Set<string>()
  const out: ChangedControl[] = []
  for (const path of paths) {
    const id = JSON.stringify(path)
    if (seen.has(id)) continue
    seen.add(id)
    const [b, a] = [find(before, path)?.reading ?? null, find(after, path)?.reading ?? null]
    if (!sameReading(b, a)) out.push(Object.freeze({ path, before: b, after: a }))
  }
  return out
}

function sameReading(a: HtmlControlReading | null, b: HtmlControlReading | null): boolean {
  if (a === null || b === null) return a === b
  if (a.kind === 'ambiguous') return b.kind === 'ambiguous' && a.spelling === b.spelling
  if (b.kind === 'ambiguous') return false
  return a.value === b.value && JSON.stringify(a.domain) === JSON.stringify(b.domain)
}

const closedDomain = (d: ControlDomain): boolean => d.kind !== 'unbounded_text'

/** The document URL origin stand-in: a target resolving to any other origin never equals the probe's line. */
const DOCUMENT_ORIGIN = 'http://document.invalid'

/**
 * WHATWG form submission target of a declared `(method, action)` on a page read at `url` with `base`: an absent or
 * empty `action` is the document's own URL (never the base), anything else parses against the base URL (itself
 * resolved against the document). `null`: unparseable, another origin or scheme.
 */
function resolveAction(url: string, base: string | null, action: string | null): string | null {
  if (!url.startsWith('/') || !URL.canParse(url, DOCUMENT_ORIGIN)) return null
  const doc = new URL(url, DOCUMENT_ORIGIN)
  if (base !== null && !URL.canParse(base, doc)) return null
  const baseUrl = base === null ? doc : new URL(base, doc)
  if (action !== null && !URL.canParse(action, baseUrl)) return null
  const target = action === null ? doc : new URL(action, baseUrl)
  if (target.origin !== DOCUMENT_ORIGIN) return null
  return `${target.pathname}${target.search}`
}

type DeclaredTarget = Extract<
  HtmlFormDocument['forms'][number]['target'],
  { readonly kind: 'declared' }
>

/**
 * A declared form target submits the probe: the same method and exactly its request line, and that line decodes
 * (`requestOperation`, fail closed on a repeated query key or an opaque codec) as the probe's own observed operation.
 */
function submitsProbe(
  read: HtmlOwnerRead,
  target: DeclaredTarget,
  probe: FormSubmissionLine,
): boolean {
  const line = resolveAction(read.url, read.document.base, target.action)
  if (line === null) return false
  const probeOp = requestOperation(probe)
  const formOp = requestOperation({ ...probe, method: target.method, pathAndQuery: line })
  return (
    target.method === probe.method.trim().toUpperCase() &&
    line === probe.pathAndQuery &&
    isObservedOperation(probeOp) &&
    isObservedOperation(formOp) &&
    operationsAgree(formOp, probeOp)
  )
}

/** The key of the ONE form of `read` whose resolved target is the probe's line (`null`: none, several, or undecidable). */
export function boundFormKey(read: HtmlOwnerRead, probe: FormSubmissionLine): string | null {
  const { forms } = read.document
  if (forms.some(f => f.target.kind === 'ambiguous')) return null
  const hits = forms.filter(
    f => f.target.kind === 'declared' && submitsProbe(read, f.target, probe),
  )
  return hits.length === 1 ? hits[0]!.key : null
}

/**
 * Every read declares exactly one form whose resolved target is the probe's request line (`ambiguous_form_control`
 * otherwise), and that form holds the observed field (`probe_form_unbound`).
 */
export function formBindingMiss(
  reads: readonly HtmlOwnerRead[],
  fieldPath: CodecPath,
  probe: ProbeSubmission,
): 'ambiguous_form_control' | 'probe_form_unbound' | null {
  const keys = reads.map(r => boundFormKey(r, probe))
  if (keys.some(k => k === null)) return 'ambiguous_form_control'
  const formKey = fieldPath[0]
  return formKey?.kind === 'key' && keys.every(k => k === formKey.key) ? null : 'probe_form_unbound'
}

/** The value the probe body writes for one control name (`null`: absent, repeated, or undecodable). */
function bodyValue(codec: FormBodyCodec, text: string, name: string): string | null {
  const read = readFormBodyField(codec, text, name)
  return read.ok ? read.value : null
}

/** A changed closed-domain position the probe body binds: its name once, carrying exactly its after value. */
function boundByBody(c: ChangedControl, codec: FormBodyCodec, text: string): boolean {
  const name = c.path[1]
  if (c.after === null || c.after.kind !== 'value' || name?.kind !== 'key') return false
  const sent = bodyValue(codec, text, name.key)
  const d = c.after.domain
  if (d.kind === 'checkbox_boolean') return d.checked && sent === d.on
  return sent === c.after.value
}

/** The control's after value is a member of THIS read's own declared domain (never a union across reads). */
function inOwnDomain(reading: HtmlControlReading): boolean {
  if (reading.kind !== 'value') return false
  const d = reading.domain
  switch (d.kind) {
    case 'select_options':
    case 'radio_options':
      return d.options.includes(reading.value)
    case 'checkbox_boolean':
      return reading.value === (d.checked ? d.on : '')
    case 'unbounded_text':
      return false
    default: {
      const unreachable: never = d
      throw new TypeError(`unknown control domain ${JSON.stringify(unreachable)}`)
    }
  }
}

export interface HtmlFormTransition {
  readonly before: HtmlOwnerRead
  /** The owner's pre-probe re-read, when cited. */
  readonly reRead: HtmlOwnerRead | null
  readonly after: HtmlOwnerRead
  readonly fieldPath: CodecPath
  readonly submission: ProbeSubmission
  readonly body: { readonly codec: FormBodyCodec; readonly text: string }
}

/**
 * Judges the HTML-specific bar of a small-domain transition (module doc) after the value layer read the field: form
 * binding on every read, the field's own closed domain per read, and the closed-domain multi-leaf delta.
 */
export function judgeHtmlFormTransition(t: HtmlFormTransition): HtmlFormTransitionReject | null {
  const reads = [t.before, ...(t.reRead === null ? [] : [t.reRead]), t.after]
  const unbound = formBindingMiss(reads, t.fieldPath, t.submission)
  if (unbound !== null) return unbound
  const formKey = t.fieldPath[0]!
  if (formKey.kind !== 'key') return 'probe_form_unbound'
  for (const r of [t.before, t.after]) {
    const at = formControlAt(r.document, t.fieldPath)
    if (at === undefined || at.control.reading.kind !== 'value') return 'ambiguous_form_control'
    if (!closedDomain(at.control.reading.domain)) return 'field_domain_unbounded'
    if (!inOwnDomain(at.control.reading)) return 'after_outside_control_domain'
  }
  for (const c of computeSmallDomainDelta(t.before.document, t.after.document)) {
    if ([c.before, c.after].some(r => r?.kind === 'ambiguous')) return 'ambiguous_field_path'
    const domains = [c.before, c.after].flatMap(r => (r?.kind === 'value' ? [r.domain] : []))
    if (!domains.some(closedDomain)) continue
    if (c.path[0]?.kind !== 'key' || c.path[0].key !== formKey.key) return 'ambiguous_field_path'
    if (!boundByBody(c, t.body.codec, t.body.text)) return 'ambiguous_field_path'
    const after = c.after
    if (
      after?.kind === 'value' &&
      after.value.length > 0 &&
      t.submission.actorIds.includes(after.value)
    )
      return 'actor_principal_value'
  }
  return null
}

/** Gap 2A W2: one owner cycle of a calibrated submitter: its form submission and every HTML read around it. */
export interface CalibratedCycle {
  readonly before: HtmlOwnerRead
  readonly after: HtmlOwnerRead
  readonly submission: FormSubmissionLine
  readonly body: { readonly codec: FormBodyCodec; readonly text: string }
}

/**
 * Gap 2A W2 (Move 6): an action-button form write whose body never names the field it flips, judged against the
 * owner's own submission of the identical declared form key and submitter on an independent calibration entity.
 */
export interface CalibratedSubmitterTransition {
  /** The declared `(method, action)` key of the submitted form, identical on the target and calibration pages. */
  readonly formKey: string
  readonly submitter: HtmlSubmitter
  readonly fieldPath: CodecPath
  /** The probe on the victim entity: `reRead` is the owner's post-control re-read, `afterAgain` its `after'`. */
  readonly target: CalibratedCycle & {
    readonly reRead: HtmlOwnerRead
    readonly afterAgain: HtmlOwnerRead
    readonly actorIds: readonly string[]
  }
  readonly calibration: CalibratedCycle
}

export type CalibratedSubmitterReject =
  | 'ambiguous_form_control'
  | 'probe_form_unbound'
  | 'submitter_undeclared'
  | 'submitter_body_unbound'
  | 'field_domain_unbounded'
  | 'after_outside_control_domain'
  | 'ambiguous_field_path'
  | 'stability_drift'
  | 'readback_unstable'
  | 'no_transition'
  | 'calibration_no_transition'
  | 'calibration_before_mismatch'
  | 'calibration_value_mismatch'
  | 'actor_principal_value'

/** Every read of a cycle binds its submission line to exactly the one form keyed `formKey`. */
function cycleFormMiss(
  reads: readonly HtmlOwnerRead[],
  submission: FormSubmissionLine,
  formKey: string,
): 'ambiguous_form_control' | 'probe_form_unbound' | null {
  for (const r of reads) {
    const key = boundFormKey(r, submission)
    if (key === null) return 'ambiguous_form_control'
    if (key !== formKey) return 'probe_form_unbound'
  }
  return null
}

/**
 * The baseline's bound form declares the submitter, and submits no control of its name (whose entry the body's one
 * `(name, value)` could be instead of the activated button's).
 */
function declaresSubmitter(read: HtmlOwnerRead, formKey: string, s: HtmlSubmitter): boolean {
  const form = read.document.forms.find(f => f.key === formKey)
  const named = read.document.controls.some(c => sameCodecPath(c.path, submitterPath(formKey, s)))
  return (
    !named &&
    form !== undefined &&
    form.submitters.some(d => d.name === s.name && d.value === s.value)
  )
}

const submitterPath = (formKey: string, s: HtmlSubmitter): CodecPath => [
  { kind: 'key', key: formKey },
  { kind: 'key', key: s.name },
]

/** The body carries the submitter's name exactly once, with exactly its value. */
function bodyCarriesSubmitter(body: CalibratedCycle['body'], s: HtmlSubmitter): boolean {
  switch (body.codec.kind) {
    case 'form_urlencoded':
    case 'multipart_form':
      return bodyValue(body.codec, body.text, s.name) === s.value
    default:
      // HTML-only scope: a JSON body never carries a form submitter.
      return false
  }
}

/** The observed field's reading on one read: a value of its own closed, markup-declared domain in a decidable form. */
function closedFieldReading(
  read: HtmlOwnerRead,
  fieldPath: CodecPath,
): Extract<HtmlControlReading, { readonly kind: 'value' }> | CalibratedSubmitterReject {
  const at = formControlAt(read.document, fieldPath)
  if (at === undefined || at.form.target.kind !== 'declared') return 'ambiguous_form_control'
  const reading = at.control.reading
  if (reading.kind !== 'value') return 'ambiguous_form_control'
  if (!closedDomain(reading.domain)) return 'field_domain_unbounded'
  return inOwnDomain(reading) ? reading : 'after_outside_control_domain'
}

/** The closed-domain positions that changed between two pages (`null`: a changed reading is ambiguous). */
function closedChanges(before: HtmlOwnerRead, after: HtmlOwnerRead): readonly CodecPath[] | null {
  const out: CodecPath[] = []
  for (const c of computeSmallDomainDelta(before.document, after.document)) {
    if ([c.before, c.after].some(r => r?.kind === 'ambiguous')) return null
    if ([c.before, c.after].some(r => r?.kind === 'value' && closedDomain(r.domain)))
      out.push(c.path)
  }
  return out
}

/** The closed-domain positions that changed between two pages, by position key (`null`: an ambiguous change). */
function closedKeys(before: HtmlOwnerRead, after: HtmlOwnerRead): ReadonlySet<string> | null {
  const changed = closedChanges(before, after)
  return changed === null ? null : new Set(changed.map(positionKey))
}

/**
 * Judges a calibrated action-button transition (Move 6), fail closed on every invariant:
 *  1. every target and calibration read binds its cycle's request line to the one form keyed `formKey` (the declared
 *     key itself is identical on both pages); each baseline declares `(name, value)` on that form, and each body
 *     carries it exactly once;
 *  2. the calibration's closed-domain delta holds the field, from the target's exact baseline reading to `v_cal`;
 *  3. the owner's post-control re-read changed no closed-domain position, the target's closed-domain delta holds the
 *     field with `after === v_cal` (directional: `approve` never confirms `pending -> rejected`) and exactly the positions
 *     the calibration changed (DJ-3 `calibratedSubmitterSubsetMiss`), and `after'` changed no closed-domain position;
 *  4. every body is a form body (a JSON body never carries a submitter).
 */
export function judgeCalibratedSubmitter(
  t: CalibratedSubmitterTransition,
): CalibratedSubmitterReject | null {
  const { target, calibration: cal, formKey, submitter, fieldPath } = t
  const targetReads = [target.before, target.reRead, target.after, target.afterAgain]
  const unbound =
    cycleFormMiss(targetReads, target.submission, formKey) ??
    cycleFormMiss([cal.before, cal.after], cal.submission, formKey)
  if (unbound !== null) return unbound
  if (![target.before, cal.before].every(r => declaresSubmitter(r, formKey, submitter)))
    return 'submitter_undeclared'
  if (![target.body, cal.body].every(b => bodyCarriesSubmitter(b, submitter)))
    return 'submitter_body_unbound'
  const readings: HtmlControlReading[] = []
  for (const r of [
    target.before,
    target.after,
    cal.before,
    cal.after,
    target.reRead,
    target.afterAgain,
  ]) {
    const reading = closedFieldReading(r, fieldPath)
    if (typeof reading === 'string') return reading
    readings.push(reading)
  }
  const [before, after, calBefore, calAfter] = readings
  if (!before || !after || !calBefore || !calAfter) return 'ambiguous_form_control'
  const field = positionKey(fieldPath)
  const [drift, calChanged, changed, later] = [
    closedKeys(target.before, target.reRead),
    closedKeys(cal.before, cal.after),
    closedKeys(target.before, target.after),
    closedKeys(target.after, target.afterAgain),
  ]
  if (drift?.size !== 0) return 'stability_drift'
  if (!calChanged?.has(field))
    return calChanged?.size === 0 ? 'calibration_no_transition' : 'ambiguous_field_path'
  if (!sameReading(calBefore, before)) return 'calibration_before_mismatch'
  if (!changed?.has(field)) return changed?.size === 0 ? 'no_transition' : 'ambiguous_field_path'
  const unexplained = calibratedSubmitterSubsetMiss(calChanged, changed)
  if (unexplained !== null) return unexplained
  if (!sameReading(after, calAfter)) return 'calibration_value_mismatch'
  if (later?.size !== 0) return 'readback_unstable'
  const value = after.kind === 'value' ? after.value : ''
  if (value.length > 0 && target.actorIds.includes(value)) return 'actor_principal_value'
  return null
}

/** The probe's side of a JSON delta: its decoded request body and the owner's later reads of the readback. */
export interface JsonDeltaProbe {
  /** The probe's request body as a positional document (`unobserved`: bodyless, a form, or a repeated key). */
  readonly request: CodecDocument
  /** Every owner read of the readback's request after the readback (`after === after'`, host-ordered). */
  readonly persisted: readonly CodecDocument[]
}

/**
 * Gap 2A/2B sign-off Gap 4b (the JSON multi-field delta, enforced on kernel replay from the sealed reads rather than
 * only by the host's target derivation). Positions the baseline and its pre-probe re-read (`reRead`) already disagree
 * on are volatile (no write separates those reads) and never count. The field must be a changed position; when it is
 * the ONE changed position the readback binds. CC-R3 (key-aligned multi-field, `multiFieldMiss`): more changed
 * positions bind only when the probe body names the field key-aligned, and every changed position is named key-aligned
 * with exactly its after value (`D_req`) or is a probe-disjoint side effect, and every later owner read still holds
 * every changed position. Anything else, or a read that is no positional JSON tree, is `ambiguous_field_path` (fail
 * closed). `null` when neither read is JSON (the HTML bar, `judgeHtmlFormTransition`, judges a page) or it binds.
 */
export function jsonFieldDeltaMiss(
  before: CodecDocument,
  reRead: CodecDocument | null,
  after: CodecDocument,
  fieldPath: CodecPath,
  probe: JsonDeltaProbe,
): 'ambiguous_field_path' | null {
  if (before.kind !== 'json' && after.kind !== 'json') return null
  const [base, now] = [jsonScalarLeaves(before), jsonScalarLeaves(after)]
  const again = reRead === null ? base : jsonScalarLeaves(reRead)
  if (base === null || now === null || again === null) return 'ambiguous_field_path'
  const volatile = new Set(changedPositions(base, again))
  const changed = changedPositions(base, now).filter(k => !volatile.has(k))
  const field = positionKey(fieldPath)
  if (!changed.includes(field)) return 'ambiguous_field_path'
  if (changed.length === 1) return null
  return multiFieldMiss(changed, field, now, probe)
}

/**
 * CC-R3 key-aligned multi-field delta (pure structure: zero wordlists, zero caps). Each changed position is named by
 * the probe body at its own path with exactly its after value, or is probe-disjoint: the body holds no leaf there and
 * no text of its string / number after value under any key (a predicted counter or version smuggled elsewhere is no
 * side effect). The field itself must be named. A non-empty persistence witness must hold every changed position at
 * its after value: a side effect of a denied request repeats under the negative controls, so it never persists.
 */
function multiFieldMiss(
  changed: readonly string[],
  field: string,
  now: ReadonlyMap<string, CodecLeaf>,
  probe: JsonDeltaProbe,
): 'ambiguous_field_path' | null {
  const request = jsonScalarLeaves(probe.request)
  const texts = requestTexts(probe.request)
  if (request === null || texts === null || probe.persisted.length === 0)
    return 'ambiguous_field_path'
  if (!request.has(field)) return 'ambiguous_field_path'
  for (const k of changed) {
    const [named, value] = [request.get(k), now.get(k)]
    if (named !== undefined ? !sameJsonLeaf(named, value) : smuggled(value, texts))
      return 'ambiguous_field_path'
  }
  for (const doc of probe.persisted) {
    const later = jsonScalarLeaves(doc)
    if (later === null || changed.some(k => !sameJsonLeaf(later.get(k), now.get(k))))
      return 'ambiguous_field_path'
  }
  return null
}

/** A string / number after value whose text the request carries as some scalar or key (a boolean / null names none). */
const smuggled = (value: CodecLeaf | undefined, texts: ReadonlySet<string>): boolean =>
  (value?.kind === 'string' || value?.kind === 'number') && texts.has(String(value.value))

/** Every object key and scalar text of a JSON request body (`null`: no JSON tree). */
function requestTexts(doc: CodecDocument): ReadonlySet<string> | null {
  if (doc.kind !== 'json') return null
  const out = new Set<string>()
  const stack: unknown[] = [doc.root]
  for (let node = stack.pop(); node !== undefined; node = stack.pop()) {
    if (Array.isArray(node)) stack.push(...(node as unknown[]))
    else if (typeof node === 'object' && node !== null)
      for (const [key, child] of Object.entries(node)) {
        out.add(key)
        stack.push(child)
      }
    else out.add(String(node))
  }
  return out
}

/** One command on one entity: its request line, its body, and the entity's server-minted handle. */
export interface JsonCommandLine {
  readonly submission: FormSubmissionLine
  readonly body: JsonCommandBody
  readonly handle: string
}

/**
 * CC-R3 `P_cal` / `P_cal2`: a REST/JSON command (a bodyless or JSON write whose body never names the value it sets)
 * judged against the owner's two identical commands on an independent calibration entity. The caller read every field
 * value in its declared domain; this judges the structural bar on the decoded documents.
 */
export interface JsonCommandCalibration {
  readonly fieldPath: CodecPath
  readonly actorIds: readonly string[]
  readonly target: JsonCommandLine & {
    readonly before: CodecDocument
    readonly reRead: CodecDocument
    readonly after: CodecDocument
    readonly afterAgain: CodecDocument
  }
  readonly calibration: {
    readonly before: CodecDocument
    readonly first: JsonCommandLine & { readonly after: CodecDocument }
    readonly second: JsonCommandLine & { readonly after: CodecDocument }
  }
}

export type JsonCommandCalibrationReject =
  | 'calibration_command_mismatch'
  | 'calibration_no_transition'
  | 'calibration_before_mismatch'
  | 'calibration_value_mismatch'
  | 'calibration_not_idempotent'
  | 'ambiguous_field_path'
  | 'stability_drift'
  | 'no_transition'
  | 'readback_unstable'
  | 'actor_principal_value'

/** The single path segment index that is exactly `handle` (`null`: none, several, or only in the query). */
function handleSegment(path: readonly string[], handle: string): number | null {
  const hits = path.flatMap((seg, i) => (seg === handle ? [i] : []))
  return hits.length === 1 ? hits[0]! : null
}

/**
 * The two request lines are one command on two entities: same body, and `b`'s line rebased onto `a`'s handle (its ONE
 * handle segment replaced, at the index of `a`'s ONE handle segment; a handle in a query or absent fails closed) is
 * exactly `a`'s line and decodes (`requestOperation`) as `a`'s own observed operation (`operationsAgree`); or both are
 * body-keyed commands equal up to the swap of their one map-key handle at one carrier ({@link sameBodyKeyCommand}).
 */
function sameCommand(a: JsonCommandLine, b: JsonCommandLine): boolean {
  return samePathCommand(a, b) || sameBodyKeyCommand(a, b)
}

/** The carrier of the ONE JSON map-key slot spelling `c.handle` (sent once, never in the request target), or `null`. */
function bodyKeyCarrier(c: JsonCommandLine): KeyAddressCarrier | null {
  const { pathAndQuery, method } = c.submission
  if (c.body.kind !== 'json' || c.body.text.split(c.handle).length !== 2) return null
  if (pathAndQuery.toLowerCase().includes(c.handle.toLowerCase())) return null
  const plane = decodeKeyAddressSlots({
    method,
    target: pathAndQuery,
    headers: foldRequestHeaders({ 'content-type': 'application/json' }),
    attestedAuthHeaders: [],
    body: c.body.text,
  })
  const match = plane.gap === null ? uniqueKeySlot(plane, c.handle) : null
  return match?.kind === 'slot' ? match.slot.carrier : null
}

/**
 * DJ-BHW S1: two body-keyed commands on one request line (origin, method, target) are one command on two entities when
 * each names its own handle at ONE JSON map-key slot at the same carrier and `b`'s body with its one handle swapped for
 * `a`'s is exactly `a`'s body, decoding as `a`'s own observed operation. A path-addressed command never matches here.
 */
function sameBodyKeyCommand(a: JsonCommandLine, b: JsonCommandLine): boolean {
  const [la, lb] = [a.submission, b.submission]
  const [ka, kb] = [bodyKeyCarrier(a), bodyKeyCarrier(b)]
  if (ka === null || kb === null || !sameKeyCarrier(ka, kb) || b.body.kind !== 'json') return false
  const rebased = b.body.text.replaceAll(b.handle, a.handle)
  const op = requestOperation({ ...la, requestBody: rebased })
  return (
    la.origin === lb.origin &&
    la.method === lb.method &&
    la.pathAndQuery === lb.pathAndQuery &&
    a.body.kind === 'json' &&
    rebased === a.body.text &&
    isObservedOperation(op)
  )
}

/** The path-addressed command parity (see {@link sameCommand}). */
function samePathCommand(a: JsonCommandLine, b: JsonCommandLine): boolean {
  const [la, lb] = [a.submission, b.submission]
  const [sa, sb] = [
    la.pathAndQuery.split('?')[0]!.split('/'),
    lb.pathAndQuery.split('?')[0]!.split('/'),
  ]
  const [ia, ib] = [handleSegment(sa, a.handle), handleSegment(sb, b.handle)]
  const query = (l: FormSubmissionLine): string =>
    l.pathAndQuery.slice(l.pathAndQuery.split('?')[0]!.length)
  const rebased = sb.map((seg, i) => (i === ib ? a.handle : seg)).join('/') + query(lb)
  const body = (c: JsonCommandLine): string | undefined =>
    c.body.kind === 'json' ? c.body.text : undefined
  const [opA, opB] = [
    requestOperation({ ...la, requestBody: body(a) }),
    requestOperation({ ...lb, pathAndQuery: rebased, requestBody: body(b) }),
  ]
  return (
    ia !== null &&
    ia === ib &&
    body(a) === body(b) &&
    isObservedOperation(opA) &&
    isObservedOperation(opB) &&
    operationsAgree(opA, opB) &&
    lb.origin === la.origin &&
    lb.method === la.method &&
    rebased === la.pathAndQuery
  )
}

/**
 * Judges a calibrated REST/JSON command, fail closed on every invariant:
 *  1. the probe and both owner commands are one command on their own entities (`sameCommand`);
 *  2. `P_cal`: the owner's first command moves the calibration field from the target's exact baseline value to `v_cal`;
 *  3. `P_cal2`: the owner's second identical command leaves it at `v_cal` (a terminal / idempotent set) or returns it
 *     to the baseline (a 2-cycle toggle); a value that moves on again is a monotonic counter (`calibration_not_idempotent`);
 *  4. the owner's pre-probe re-read held the field, the probe moved it to exactly `v_cal` (directional), and every
 *     other target change is a position the owner's own first command also changed (a calibrated side effect);
 *  5. `after'` holds every target change, and `v_cal` never names the acting principal.
 */
export function judgeJsonCommandCalibration(
  t: JsonCommandCalibration,
): JsonCommandCalibrationReject | null {
  const { target, calibration: cal } = t
  if (![cal.first, cal.second].every(c => sameCommand(target, c)))
    return 'calibration_command_mismatch'
  const field = positionKey(t.fieldPath)
  const value = (doc: CodecDocument): CodecLeaf | undefined => jsonScalarLeaves(doc)?.get(field)
  const [before, reRead, after] = [target.before, target.reRead, target.after].map(value)
  const [calBefore, vCal, calSecond] = [cal.before, cal.first.after, cal.second.after].map(value)
  if (before === undefined || vCal === undefined || calSecond === undefined)
    return 'ambiguous_field_path'
  if (sameJsonLeaf(calBefore, vCal)) return 'calibration_no_transition'
  if (!sameJsonLeaf(calBefore, before)) return 'calibration_before_mismatch'
  if (!sameJsonLeaf(calSecond, vCal) && !sameJsonLeaf(calSecond, calBefore))
    return 'calibration_not_idempotent'
  if (!sameJsonLeaf(reRead, before)) return 'stability_drift'
  if (sameJsonLeaf(after, before)) return 'no_transition'
  if (!sameJsonLeaf(after, vCal)) return 'calibration_value_mismatch'
  const [probe, owner] = [
    cycleChanges(target.before, target.after, target.reRead),
    cycleChanges(cal.before, cal.first.after, null),
  ]
  if (probe === null || owner === null || ![...probe.changed].every(k => owner.changed.has(k)))
    return 'ambiguous_field_path'
  const later = jsonScalarLeaves(target.afterAgain)
  if (
    later === null ||
    [...probe.changed].some(k => !sameJsonLeaf(later.get(k), probe.after.get(k)))
  )
    return 'readback_unstable'
  return vCal.kind === 'string' && vCal.value.length > 0 && t.actorIds.includes(vCal.value)
    ? 'actor_principal_value'
    : null
}

/** Where a JSON probe body carries one value (`uniqueProbeValueLeaf`). */
export type ProbeValueLeaf =
  | { readonly kind: 'unique'; readonly path: CodecPath }
  | { readonly kind: 'absent' }
  | { readonly kind: 'ambiguous' }
  | { readonly kind: 'unread' }

/**
 * The ONE scalar leaf of a JSON request body typed-equal to `value`. Every object key and every scalar whose text reads
 * as the value counts toward uniqueness (a second copy under any key or type, or the value smuggled as a key, is
 * `ambiguous`); a lone textual copy of another type is `absent`; a non-JSON or repeated-key body is `unread`.
 */
export function uniqueProbeValueLeaf(text: string, value: CodecLeaf): ProbeValueLeaf {
  const doc = jsonDocument(text)
  if (doc.kind !== 'json') return { kind: 'unread' }
  const needle = value.kind === 'null' ? 'null' : String(value.value)
  let hits = 0
  let typed: CodecPath | null = null
  const stack: { readonly node: unknown; readonly path: CodecPath }[] = [
    { node: doc.root, path: [] },
  ]
  for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
    const { node, path } = top
    if (Array.isArray(node)) {
      node.forEach((child, index) =>
        stack.push({ node: child, path: [...path, { kind: 'index', index }] }),
      )
    } else if (typeof node === 'object' && node !== null) {
      for (const [key, child] of Object.entries(node)) {
        if (key === needle) hits += 1
        stack.push({ node: child, path: [...path, { kind: 'key', key }] })
      }
    } else if (String(node) === needle) {
      hits += 1
      const read = readCodecPath(doc, path)
      if (read.ok && sameJsonLeaf(read.leaf, value)) typed = path
    }
  }
  if (hits > 1) return { kind: 'ambiguous' }
  return typed === null ? { kind: 'absent' } : { kind: 'unique', path: typed }
}

/** A request body as a positional document (a non-JSON or repeated-key body has no codec paths). */
export function jsonDocument(text: string): CodecDocument {
  if (repeatsJsonKey(text)) return { kind: 'unobserved' }
  const root = asJson(text)
  return root === undefined ? { kind: 'unobserved' } : { kind: 'json', root }
}

/**
 * K8: the key-only parent of the entity handle (`entityPath` without its last step, e.g. `data` for `data.id`) a JSON
 * probe body leaves out (the body writes `{"archived": true}` where every owner read serves `data.archived`). ALL hold:
 * the parent is non-empty and key-only (no array index), `fieldPath` lies strictly below it, and the probe body is a
 * JSON object that lacks the parent's first key (a body already holding `data` is never re-rooted). `null` otherwise.
 */
export function strippedEntityParent(
  request: CodecDocument,
  entityPath: CodecPath,
  fieldPath: CodecPath,
): CodecPath | null {
  const parent = entityPath.slice(0, -1)
  const head = parent[0]
  if (head?.kind !== 'key' || parent.some(s => s.kind !== 'key')) return null
  if (fieldPath.length <= parent.length) return null
  if (!sameCodecPath(fieldPath.slice(0, parent.length), parent)) return null
  if (request.kind !== 'json') return null
  const root = request.root
  if (typeof root !== 'object' || root === null || Array.isArray(root)) return null
  return Object.hasOwn(root, head.key) ? null : parent
}

/** K8: the JSON probe body re-rooted under its stripped entity parent (`strippedEntityParent`; `null`: unchanged). */
export function underEntityParent(request: CodecDocument, parent: CodecPath | null): CodecDocument {
  if (parent === null || request.kind !== 'json') return request
  let root: unknown = request.root
  for (let i = parent.length - 1; i >= 0; i--) {
    const step = parent[i]!
    if (step.kind !== 'key') return request
    root = Object.fromEntries([[step.key, root]])
  }
  return { kind: 'json', root }
}

/** K8: `intentPath` names `fieldPath` itself, or exactly its path relative to the stripped entity `parent`. */
export function namesFieldUnder(
  parent: CodecPath | null,
  intentPath: CodecPath,
  fieldPath: CodecPath,
): boolean {
  if (sameCodecPath(intentPath, fieldPath)) return true
  return parent !== null && sameCodecPath(intentPath, fieldPath.slice(parent.length))
}
