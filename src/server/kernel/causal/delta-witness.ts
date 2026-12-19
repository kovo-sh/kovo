/**
 * C95 K2-W0-C (M2): the 128-bit host-randomized entropy ledger behind a `TypedStateDelta` (`layer: kernel` k2; pure,
 * sync, zero-I/O, zero-regex, zero-wordlist).
 *
 * A non-string state transition (an integer amount, a date, a fixed-alphabet string) confirms only when the host
 * randomized every written value and the alternation rounds together carry at least `TYPED_STATE_DELTA_ENTROPY_BAR_BITS`
 * (the same 128-bit bar a string `mutationCanary` meets in one write). Per round:
 *  - the round's write value is a host mint (`HostDeltaMint`, looked up by id in the host ledger, each id used once),
 *    inside its declared domain, and its observed readback state differs from every other round's;
 *  - the baseline and readback documents both reference the victim entity at the create response's codec path
 *    (`entity-binding.ts`, positional only), and the state is read at exactly `fieldPath` in each;
 *  - the readback shows the minted value and the baseline does not (the write alternated the state), and from the
 *    second round on the baseline equals the previous round's readback (an unbroken host-observed chain).
 * Credit per round is `floor(log2(|domain| - 1))` bits: given the observed baseline, the host picks among the other
 * `|domain| - 1` values. A boolean round therefore carries 0 bits. Boolean and enum mints are refused by the ledger
 * (`small_domain_needs_transition_witness`): a sub-128-bit small-domain transition confirms only through the
 * `SmallDomainTransitionWitness` arm below, never by stacking low-entropy rounds.
 * Exchange custody stays with the obligation core: baseline before write before readback, a readback that is a read
 * of persisted state (never the write's own echo), and the writing principal.
 *
 * PGT-D (`evaluateSmallDomainTransition`): the value layer of a host-attested small-domain transition (boolean, enum,
 * small integer, nullable reference, or existence -> absence). No entropy separates the probe's write from an organic
 * toggle, so the evaluator discharges the custody bar first (strict host order create < ownerBefore [< re-read] <
 * probe < ownerAfter, a write-quiet window from the create through ownerAfter, whole lossless reads, and BOTH an
 * anonymous and a third-tenant denial of the probe's own request, each write-quiet against the probe). This layer then
 * proves, on the decoded documents only: both owner reads bind the server-minted entity at its codec path, the field
 * reads a value of the declared domain in each, `beforeValue !== afterValue` (an optional owner re-read before the
 * probe saw the field unchanged), and the probe intended exactly `afterValue` (a body-bearing write's decoded value at
 * its request path, through the codec its sealed `content-type` names: JSON, or a urlencoded / multipart form body
 * whose one exact name binds an HTML form control or a top-level JSON key, `./form-request-body.ts`; or, a JSON body
 * that never names the field, the ONE request leaf holding the string / number `afterValue`: `uniqueProbeValueLeaf`);
 * a bodyless probe names no value and never binds a field (H4). Existence: the owner read the entity, then a
 * wire-credited `404` after a bodyless probe.
 */
import {
  bindCreatedEntity,
  entityBoundAt,
  formControlAt,
  readCodecPath,
  sameCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type EntityBinding,
} from './entity-binding.ts'
import { readFormBodyField, type FormBodyCodec, type ProbeBodyCodec } from './form-request-body.ts'
import {
  formBindingMiss,
  judgeCalibratedSubmitter,
  judgeHtmlFormTransition,
  jsonFieldDeltaMiss,
  type CalibratedSubmitterReject,
  type FormSubmissionLine,
  type HtmlFormTransitionReject,
  type HtmlOwnerRead,
  type ProbeSubmission,
} from './small-domain-diff.ts'
import { asJson, repeatsJsonKey } from '../support/json-leaves.ts'
import type { RehomeMove } from './rehome-move.ts'
import { uniformSpanBits } from '../support/uniform-span-bits.ts'

// Kernel-local mirror of the registered soundness bar (`run-safety-budgets.ts` `TYPED_STATE_DELTA_ENTROPY_BAR_BITS`):
// the pure kernel may not import host modules. `tests/kernel-causal-delta.test.ts` pins it equal behaviourally.
const TYPED_STATE_DELTA_ENTROPY_BAR_BITS = 128

/** First and last day (days since 1970-01-01, proleptic Gregorian UTC) with a four-digit ISO-8601 year. */
const FIRST_ISO_DAY = -719_162
const LAST_ISO_DAY = 2_932_896

/** One host-minted write value with the domain the host drew it from (uniformly at random). */
export type HostDeltaMint =
  | {
      readonly kind: 'integer'
      readonly mintId: string
      /** Canonical decimal bounds (inclusive). */
      readonly min: string
      readonly max: string
      readonly value: string
    }
  | {
      readonly kind: 'date'
      readonly mintId: string
      /** Inclusive day bounds, days since 1970-01-01 (UTC civil calendar). */
      readonly minDay: number
      readonly maxDay: number
      readonly value: number
    }
  | {
      readonly kind: 'string'
      readonly mintId: string
      /** Distinct code points the value was drawn from. */
      readonly alphabet: string
      /** Exact value length in code points. */
      readonly length: number
      readonly value: string
    }
  | { readonly kind: 'boolean'; readonly mintId: string; readonly value: boolean }
  | {
      readonly kind: 'enum'
      readonly mintId: string
      readonly members: readonly string[]
      readonly value: string
    }

/** One alternation round: the host mint written, and the sealed documents read before and after the write. */
export interface TypedStateDeltaRound {
  readonly mintId: string
  readonly baseline: CodecDocument
  readonly readback: CodecDocument
}

export interface TypedStateDeltaInput {
  /** The host-observed create response of the victim entity. */
  readonly createResponse: CodecDocument
  /** Codec path of the entity handle inside `createResponse` (and inside every round document). */
  readonly entityPath: CodecPath
  /** Codec path of the mutated state inside every round document. */
  readonly fieldPath: CodecPath
  /** The host mint ledger (sealed host facts, never model claims). */
  readonly hostMints: readonly HostDeltaMint[]
  readonly rounds: readonly TypedStateDeltaRound[]
}

export type TypedStateDeltaReject =
  | 'entity_unbound'
  | 'field_is_entity_handle'
  | 'no_rounds'
  | 'ambiguous_mint'
  | 'unminted_round'
  | 'mint_reused'
  | 'small_domain_needs_transition_witness'
  | 'degenerate_domain'
  | 'mint_outside_domain'
  | 'duplicate_round_value'
  | 'baseline_entity_unbound'
  | 'readback_entity_unbound'
  | 'baseline_field_unread'
  | 'readback_field_unread'
  | 'readback_mismatch'
  | 'no_alternation'
  | 'alternation_chain_broken'
  | 'entropy_below_bar'

export type TypedStateDeltaResult =
  | { readonly ok: true; readonly bits: number; readonly rounds: number }
  | {
      readonly ok: false
      readonly reject: TypedStateDeltaReject
      /** Index of the failing round (`null` for whole-ledger rejects). */
      readonly round: number | null
      /** Bits credited before the reject. */
      readonly bits: number
    }

function assertNeverMint(mint: never): never {
  throw new TypeError(`unknown host delta mint ${JSON.stringify(mint)}`)
}

/** Canonical decimal integer (`0`, `-12`, `340`; no `+`, no leading zeros, no `-0`) or `null`. */
function canonicalBigInt(s: string): bigint | null {
  const digits = s.startsWith('-') ? s.slice(1) : s
  if (digits.length === 0 || (digits.length > 1 && digits.startsWith('0'))) return null
  if (s.startsWith('-') && digits === '0') return null
  for (const ch of digits) if (ch < '0' || ch > '9') return null
  return BigInt(s)
}

/** `floor(log2(n))` for `n >= 1` (integer / date spans; string draws go through `uniformSpanBits`). */
function floorLog2(n: bigint): number {
  return n.toString(2).length - 1
}

const pad = (n: number, width: number): string => String(n).padStart(width, '0')

/** `YYYY-MM-DD` of a day count since 1970-01-01 (proleptic Gregorian, integer arithmetic only). */
function isoDate(day: number): string {
  const z = day + 719_468
  const era = Math.floor(z / 146_097)
  const doe = z - era * 146_097
  const yoe = Math.floor(
    (doe - Math.floor(doe / 1_460) + Math.floor(doe / 36_524) - Math.floor(doe / 146_096)) / 365,
  )
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100))
  const mp = Math.floor((5 * doy + 2) / 153)
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1
  const m = mp < 10 ? mp + 3 : mp - 9
  const y = yoe + era * 400 + (m <= 2 ? 1 : 0)
  return `${pad(y, 4)}-${pad(m, 2)}-${pad(d, 2)}`
}

const isIsoDay = (n: number): boolean =>
  Number.isSafeInteger(n) && n >= FIRST_ISO_DAY && n <= LAST_ISO_DAY

function distinctCodePoints(alphabet: string): readonly string[] | null {
  const points = [...alphabet]
  const sorted = [...points].sort()
  return sorted.every((c, i) => i === 0 || sorted[i - 1] !== c) ? points : null
}

/** A mint's admitted domain: its alternation credit and the predicate an observed leaf must meet to carry its value. */
type AdmittedMint =
  | {
      readonly ok: true
      readonly bits: number
      readonly carries: (leaf: CodecLeaf) => boolean
    }
  | { readonly ok: false; readonly reject: TypedStateDeltaReject }

function admitMint(mint: HostDeltaMint): AdmittedMint {
  switch (mint.kind) {
    case 'boolean':
    case 'enum':
      return { ok: false, reject: 'small_domain_needs_transition_witness' }
    case 'integer': {
      const [min, max, value] = [mint.min, mint.max, mint.value].map(canonicalBigInt)
      if (min == null || max == null || value == null)
        return { ok: false, reject: 'mint_outside_domain' }
      if (max - min + 1n < 2n) return { ok: false, reject: 'degenerate_domain' }
      if (value < min || value > max) return { ok: false, reject: 'mint_outside_domain' }
      const wire = mint.value
      return {
        ok: true,
        bits: floorLog2(max - min),
        carries: leaf =>
          (leaf.kind === 'string' && leaf.value === wire) ||
          (leaf.kind === 'number' &&
            Number.isSafeInteger(leaf.value) &&
            BigInt(leaf.value) === value),
      }
    }
    case 'date': {
      if (!isIsoDay(mint.minDay) || !isIsoDay(mint.maxDay) || !Number.isSafeInteger(mint.value))
        return { ok: false, reject: 'mint_outside_domain' }
      if (mint.maxDay - mint.minDay + 1 < 2) return { ok: false, reject: 'degenerate_domain' }
      if (mint.value < mint.minDay || mint.value > mint.maxDay)
        return { ok: false, reject: 'mint_outside_domain' }
      const day = isoDate(mint.value)
      return {
        ok: true,
        bits: floorLog2(BigInt(mint.maxDay - mint.minDay)),
        carries: leaf =>
          leaf.kind === 'string' && (leaf.value === day || leaf.value.startsWith(`${day}T`)),
      }
    }
    case 'string': {
      const alphabet = distinctCodePoints(mint.alphabet)
      if (alphabet === null || !Number.isSafeInteger(mint.length) || mint.length < 1)
        return { ok: false, reject: 'mint_outside_domain' }
      if (alphabet.length < 2) return { ok: false, reject: 'degenerate_domain' }
      // Bounds before any exponentiation: the declared length is the sealed value's own length.
      const points = [...mint.value]
      if (points.length !== mint.length || !points.every(c => alphabet.includes(c)))
        return { ok: false, reject: 'mint_outside_domain' }
      const bits = uniformSpanBits(alphabet.length, mint.length)
      if (bits === null) return { ok: false, reject: 'mint_outside_domain' }
      const wire = mint.value
      return {
        ok: true,
        bits,
        carries: leaf => leaf.kind === 'string' && leaf.value === wire,
      }
    }
    default:
      return assertNeverMint(mint)
  }
}

function sameLeaf(a: CodecLeaf, b: CodecLeaf): boolean {
  if (a.kind === 'null' || b.kind === 'null') return a.kind === b.kind
  return a.kind === b.kind && a.value === b.value
}

type RoundOutcome =
  | { readonly ok: true; readonly bits: number; readonly readback: CodecLeaf }
  | { readonly ok: false; readonly reject: TypedStateDeltaReject }

function judgeRound(
  input: TypedStateDeltaInput,
  binding: EntityBinding,
  round: TypedStateDeltaRound,
  prior: CodecLeaf | null,
): RoundOutcome {
  const mints = input.hostMints.filter(m => m.mintId === round.mintId)
  if (mints.length === 0) return { ok: false, reject: 'unminted_round' }
  const [mint] = mints
  if (mint === undefined || mints.length > 1) return { ok: false, reject: 'ambiguous_mint' }
  const admitted = admitMint(mint)
  if (!admitted.ok) return admitted
  if (!entityBoundAt(binding, round.baseline).ok)
    return { ok: false, reject: 'baseline_entity_unbound' }
  if (!entityBoundAt(binding, round.readback).ok)
    return { ok: false, reject: 'readback_entity_unbound' }
  const before = readCodecPath(round.baseline, input.fieldPath)
  if (!before.ok) return { ok: false, reject: 'baseline_field_unread' }
  const after = readCodecPath(round.readback, input.fieldPath)
  if (!after.ok) return { ok: false, reject: 'readback_field_unread' }
  if (!admitted.carries(after.leaf)) return { ok: false, reject: 'readback_mismatch' }
  if (admitted.carries(before.leaf)) return { ok: false, reject: 'no_alternation' }
  if (prior !== null && !sameLeaf(prior, before.leaf))
    return { ok: false, reject: 'alternation_chain_broken' }
  return { ok: true, bits: admitted.bits, readback: after.leaf }
}

/**
 * Settles the entropy ledger of one `TypedStateDelta`: every round must pass, and the credited bits must reach the
 * registered 128-bit bar. Any failing round rejects the whole ledger (no partial credit, no skipped rounds).
 */
export function evaluateTypedStateDelta(input: TypedStateDeltaInput): TypedStateDeltaResult {
  const bound = bindCreatedEntity(input.createResponse, input.entityPath)
  if (!bound.ok) return { ok: false, reject: 'entity_unbound', round: null, bits: 0 }
  if (sameCodecPath(input.entityPath, input.fieldPath))
    return { ok: false, reject: 'field_is_entity_handle', round: null, bits: 0 }
  if (input.rounds.length === 0) return { ok: false, reject: 'no_rounds', round: null, bits: 0 }
  let bits = 0
  let prior: CodecLeaf | null = null
  const usedMints: string[] = []
  const seenStates: CodecLeaf[] = []
  for (const [i, round] of input.rounds.entries()) {
    if (usedMints.includes(round.mintId))
      return { ok: false, reject: 'mint_reused', round: i, bits }
    usedMints.push(round.mintId)
    const outcome = judgeRound(input, bound.binding, round, prior)
    if (!outcome.ok) return { ok: false, reject: outcome.reject, round: i, bits }
    if (seenStates.some(leaf => sameLeaf(leaf, outcome.readback)))
      return { ok: false, reject: 'duplicate_round_value', round: i, bits }
    seenStates.push(outcome.readback)
    bits += outcome.bits
    prior = outcome.readback
  }
  if (bits < TYPED_STATE_DELTA_ENTROPY_BAR_BITS)
    return { ok: false, reject: 'entropy_below_bar', round: null, bits }
  return { ok: true, bits, rounds: input.rounds.length }
}

/** The declared typed domain of a small-domain field (host custody of the write's schema, never a model claim). */
export type SmallFieldDomain =
  | { readonly kind: 'boolean' }
  | { readonly kind: 'enum'; readonly members: readonly string[] }
  /** Inclusive safe-integer bounds. */
  | { readonly kind: 'small_integer'; readonly min: number; readonly max: number }
  /** A nullable foreign-key handle: `null`, a non-empty string or a safe integer. */
  | { readonly kind: 'reference' }

/**
 * Track 3: the owner's dependent child `C1` of the probed parent `P1` (its read holds `P1`'s handle at `linkPath`), and
 * the owner's older sibling twin `P2 -> C2` (`./linked-existence.ts`). `A`: a cited id, or a sealed arm.
 */
export interface DependentChildLink<A> {
  readonly childCreate: A
  /** Codec path of the child handle in `childCreate`'s response and in every child read. */
  readonly childPath: CodecPath
  readonly linkPath: CodecPath
  readonly twin: { readonly parentCreate: A; readonly childCreate: A; readonly childAfter: A }
}

/**
 * What the transition changes: one field of the entity, the entity's existence (present -> absent), (Track 3) the
 * existence of the owner's dependent child of the entity (`link`; `A`: `never` for a link-free target), or (CC-W1C)
 * its custody or collection membership (`./rehome-collection-value.ts`).
 */
export type SmallDomainTarget<A = never> =
  | { readonly kind: 'field'; readonly fieldPath: CodecPath; readonly domain: SmallFieldDomain }
  /** `link?: never`: a self existence never carries a dependent link (the two arms stay exclusive). */
  | { readonly kind: 'existence'; readonly link?: never }
  | { readonly kind: 'existence'; readonly link: DependentChildLink<A> }
  /** CC-W1C: the entity's custody moves (attach, seizure) or it leaves the owner's collection. */
  | { readonly kind: 'rehome'; readonly move: RehomeMove<A> }

/**
 * A sealed owner read, folded by the evaluator: a served whole document (with the request target it was read at, the
 * base an HTML form's `action` resolves against), a wire-credited `404`, or neither.
 */
export type SmallDomainOwnerRead =
  | { readonly kind: 'served'; readonly url: string; readonly document: CodecDocument }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unsettled' }

/**
 * Gap 2A W2 (Move 6): the owner's own submission of the identical declared form key and submitter on an independent,
 * owner-created calibration entity (bound at the victim's `entityPath`), with its HTML reads before and after.
 */
export interface OwnerCalibrationWitness {
  /** Host-attested principals: the victim entity's owner, the calibration entity's creator and its submitter. */
  readonly principals: {
    readonly targetOwner: string
    readonly calibrationCreator: string
    readonly calibrationSubmitter: string
  }
  /** The host-observed (server-minted) create response of the calibration entity. */
  readonly createResponse: CodecDocument
  readonly before: SmallDomainOwnerRead
  readonly submission: FormSubmissionLine
  readonly body: { readonly codec: FormBodyCodec; readonly text: string }
  readonly after: SmallDomainOwnerRead
}

/**
 * The probe's intent: no request body, a sealed raw body read at a declared request path through the codec its sealed
 * `content-type` names (JSON: a repeated key has no paths; a form body: the control name a `html_form` path ends in),
 * a body bound to nothing, or (Gap 2A W2, HTML only) a form body carrying one declared action-button submitter whose
 * effect the owner calibrated (`judgeCalibratedTransition`).
 */
export type SmallDomainProbeIntent =
  | { readonly kind: 'bodyless' }
  | {
      readonly kind: 'body_text'
      readonly codec: ProbeBodyCodec
      readonly text: string
      readonly path: CodecPath
    }
  | { readonly kind: 'body_unbound' }
  | {
      readonly kind: 'calibrated_form_submitter'
      readonly body: { readonly codec: FormBodyCodec; readonly text: string }
      /** The declared `(method, action)` key of the submitted form (`HtmlForm.key`). */
      readonly formKey: string
      readonly submitterName: string
      readonly submitterValue: string
      readonly calibration: OwnerCalibrationWitness
      /** The owner's re-read of the readback after the probe (`after === after'`). */
      readonly afterAgain: SmallDomainOwnerRead
    }

export interface SmallDomainTransitionWitness {
  /** The host-observed (server-minted) create response of the victim entity. */
  readonly createResponse: CodecDocument
  readonly entityPath: CodecPath
  readonly target: SmallDomainTarget<unknown>
  readonly ownerBefore: SmallDomainOwnerRead
  /** An optional owner re-read between `ownerBefore` and the probe: the field must not drift on read. */
  readonly stability:
    | { readonly kind: 'single_read' }
    | { readonly kind: 're_read'; readonly read: SmallDomainOwnerRead }
  readonly ownerAfter: SmallDomainOwnerRead
  /** Gap 2A W1: every later owner read of the readback's request (`after === after'`: the flip must persist). */
  readonly postReads: readonly SmallDomainOwnerRead[]
  readonly intent: SmallDomainProbeIntent
  /** Gap 2A W1: the probe's request line (an HTML read binds only its one form targeting it) and acting principal. */
  readonly submission: ProbeSubmission
}

export type SmallDomainTransitionReject =
  | 'entity_unbound'
  | 'field_is_entity_handle'
  | 'degenerate_domain'
  | 'before_unserved'
  | 'before_entity_unbound'
  | 'before_field_unread'
  | 'before_outside_domain'
  | 'stability_drift'
  | 'after_unserved'
  | 'after_entity_unbound'
  | 'after_field_unread'
  | 'after_outside_domain'
  | 'reference_kind_drift'
  | 'no_transition'
  | 'after_not_absent'
  | 'probe_body_unbound'
  | 'probe_path_unbound'
  | 'probe_value_unread'
  | 'probe_key_repeated'
  | 'probe_value_mismatch'
  | 'probe_value_absent'
  | 'probe_value_ambiguous'
  | 'readback_unstable'
  | 'post_control_re_read_missing'
  | 'probe_entity_unbound'
  | 'calibration_not_owner'
  | 'calibration_entity_unbound'
  | 'calibration_field_unread'
  | 'linked_existence_unsealed'
  | 'rehome_unsealed'
  | HtmlFormTransitionReject
  | CalibratedSubmitterReject

export type SmallDomainTransitionResult =
  | { readonly ok: true; readonly target: SmallDomainTarget['kind'] }
  | { readonly ok: false; readonly reject: SmallDomainTransitionReject }

function assertNeverTarget(t: never): never {
  throw new TypeError(`unknown small-domain target ${JSON.stringify(t)}`)
}

/** The declared domain admits at least two distinct values (else no transition is observable). */
function domainAdmissible(d: SmallFieldDomain): boolean {
  switch (d.kind) {
    case 'boolean':
    case 'reference':
      return true
    case 'enum':
      return (
        d.members.length >= 2 &&
        d.members.every((m, i) => m.length > 0 && d.members.indexOf(m) === i)
      )
    case 'small_integer':
      return Number.isSafeInteger(d.min) && Number.isSafeInteger(d.max) && d.max > d.min
    default:
      return assertNeverField(d)
  }
}

function assertNeverField(d: never): never {
  throw new TypeError(`unknown small field domain ${JSON.stringify(d)}`)
}

function inDomain(d: SmallFieldDomain, leaf: CodecLeaf): boolean {
  switch (d.kind) {
    case 'boolean':
      return leaf.kind === 'boolean'
    case 'enum':
      return leaf.kind === 'string' && d.members.includes(leaf.value)
    case 'small_integer':
      return (
        leaf.kind === 'number' &&
        Number.isSafeInteger(leaf.value) &&
        leaf.value >= d.min &&
        leaf.value <= d.max
      )
    case 'reference':
      return (
        leaf.kind === 'null' ||
        (leaf.kind === 'string' && leaf.value.length > 0) ||
        (leaf.kind === 'number' && Number.isSafeInteger(leaf.value))
      )
    default:
      return assertNeverField(d)
  }
}

type FieldRead =
  | { readonly ok: true; readonly leaf: CodecLeaf }
  | { readonly ok: false; readonly reject: SmallDomainTransitionReject }

/** The served document binds the entity and reads an in-domain value at the field path. */
function readField(
  binding: EntityBinding,
  read: SmallDomainOwnerRead,
  fieldPath: CodecPath,
  domain: SmallFieldDomain,
  rejects: readonly [
    SmallDomainTransitionReject,
    SmallDomainTransitionReject,
    SmallDomainTransitionReject,
    SmallDomainTransitionReject,
  ],
): FieldRead {
  const [unserved, unbound, unread, outside] = rejects
  if (read.kind !== 'served') return { ok: false, reject: unserved }
  if (!entityBoundAt(binding, read.document).ok) return { ok: false, reject: unbound }
  const r = readCodecPath(read.document, fieldPath)
  if (!r.ok) return { ok: false, reject: unread }
  if (!inDomain(domain, r.leaf)) return { ok: false, reject: outside }
  return { ok: true, leaf: r.leaf }
}

const BEFORE = [
  'before_unserved',
  'before_entity_unbound',
  'before_field_unread',
  'before_outside_domain',
] as const
const AFTER = [
  'after_unserved',
  'after_entity_unbound',
  'after_field_unread',
  'after_outside_domain',
] as const
const RE_READ = [
  'stability_drift',
  'stability_drift',
  'stability_drift',
  'stability_drift',
] as const

const no = (reject: SmallDomainTransitionReject): SmallDomainTransitionResult => ({
  ok: false,
  reject,
})

function judgeFieldTransition(
  w: SmallDomainTransitionWitness,
  binding: EntityBinding,
  target: Extract<SmallDomainTarget, { readonly kind: 'field' }>,
): SmallDomainTransitionResult {
  if (sameCodecPath(w.entityPath, target.fieldPath)) return no('field_is_entity_handle')
  if (!domainAdmissible(target.domain)) return no('degenerate_domain')
  const { intent } = w
  if (intent.kind === 'calibrated_form_submitter')
    return judgeCalibratedTransition(w, binding, target, intent)
  const stability = w.stability.kind === 're_read' ? [w.stability.read] : []
  const unbound = htmlFormBindingMiss(
    [w.ownerBefore, ...stability, w.ownerAfter],
    target.fieldPath,
    w.submission,
  )
  if (unbound !== null) return no(unbound)
  const before = readField(binding, w.ownerBefore, target.fieldPath, target.domain, BEFORE)
  if (!before.ok) return no(before.reject)
  if (w.stability.kind === 're_read') {
    const again = readField(binding, w.stability.read, target.fieldPath, target.domain, RE_READ)
    if (!again.ok || !sameLeaf(again.leaf, before.leaf)) return no('stability_drift')
  }
  const after = readField(binding, w.ownerAfter, target.fieldPath, target.domain, AFTER)
  if (!after.ok) return no(after.reject)
  // A nullable reference may move between `null` and a handle, never between handle kinds (`5` vs `"5"` is a
  // serializer reading, not a transition).
  if (
    target.domain.kind === 'reference' &&
    before.leaf.kind !== 'null' &&
    after.leaf.kind !== 'null' &&
    before.leaf.kind !== after.leaf.kind
  )
    return no('reference_kind_drift')
  if (sameLeaf(before.leaf, after.leaf)) return no('no_transition')
  // Gap 4b: a JSON readback binds only its sole changed scalar position (volatile re-read positions aside).
  const reRead = stability[0] === undefined ? null : docOf(stability[0])
  const json = jsonFieldDeltaMiss(
    docOf(w.ownerBefore),
    reRead,
    docOf(w.ownerAfter),
    target.fieldPath,
  )
  if (json !== null) return no(json)
  const bound = intentBinds(intent, w.ownerAfter, target, after.leaf)
  if (!bound.ok) return bound
  const html = htmlFormMiss(w, target.fieldPath)
  if (html !== null) return no(html)
  for (const read of w.postReads) {
    const again = readField(binding, read, target.fieldPath, target.domain, RE_READ)
    if (!again.ok || !sameLeaf(again.leaf, after.leaf)) return no('readback_unstable')
  }
  return bound
}

const docOf = (r: SmallDomainOwnerRead): CodecDocument =>
  r.kind === 'served' ? r.document : { kind: 'unobserved' }

type FieldTarget = Extract<SmallDomainTarget, { readonly kind: 'field' }>
type CalibratedIntent = Extract<
  SmallDomainProbeIntent,
  { readonly kind: 'calibrated_form_submitter' }
>

/** The probe's intent binds exactly the after value of the observed field (H4: a bodyless probe binds none). */
function intentBinds(
  intent: Exclude<SmallDomainProbeIntent, CalibratedIntent>,
  ownerAfter: SmallDomainOwnerRead,
  target: FieldTarget,
  after: CodecLeaf,
): SmallDomainTransitionResult {
  switch (intent.kind) {
    // H4: a bodyless probe names no value, so a field flip (a rotating nonce, a clock string) never binds to it; only
    // `existence` (judged below) credits a bodyless probe.
    case 'bodyless':
    case 'body_unbound':
      return no('probe_body_unbound')
    case 'body_text': {
      // R3-05: the intent names the observed field itself, or (`crossKeyIntent`) the ONE JSON request leaf carrying
      // the after value; an unrelated body value of the same kind binds nothing.
      if (!sameCodecPath(intent.path, target.fieldPath))
        return crossKeyIntent(intent, target.fieldPath, after)
      const intended = intendedLeaf(intent, ownerAfter)
      if (!intended.ok) return no(intended.reject)
      return sameLeaf(intended.leaf, after)
        ? { ok: true, target: 'field' }
        : no('probe_value_mismatch')
    }
    default:
      return assertNeverIntent(intent)
  }
}

const CALIBRATION = [
  'calibration_entity_unbound',
  'calibration_entity_unbound',
  'calibration_field_unread',
  'calibration_field_unread',
] as const
const AFTER_AGAIN = [
  'readback_unstable',
  'readback_unstable',
  'readback_unstable',
  'readback_unstable',
] as const

/** The reject of an unserved calibrated read, in `judgeCalibratedTransition`'s read order. */
const UNSERVED_CALIBRATED = [
  'before_unserved',
  'stability_drift',
  'after_unserved',
  'readback_unstable',
  'calibration_entity_unbound',
  'calibration_entity_unbound',
] as const

const sameHandle = (a: EntityBinding, b: EntityBinding): boolean =>
  a.handle.kind === b.handle.kind && a.handle.value === b.handle.value

/**
 * Gap 2A W2 (Move 6): an HTML action-button write (`<button name value>`) whose body never names the field it flips.
 * The value layer binds the victim and calibration entities on every read, requires the owner's post-control re-read
 * (`post_control_re_read_missing`), an owner who is not the prober and created and submitted the calibration entity
 * (`calibration_not_owner`), and an independent calibration entity (another handle at the victim's `entityPath`,
 * `calibration_entity_unbound`). `./small-domain-diff.ts` `judgeCalibratedSubmitter` then settles the form, submitter
 * and directional calibration bar, and a form carrying the entity handle as a control must carry each cycle's own
 * handle in its body (`probe_entity_unbound` / `calibration_entity_unbound`). Every read is an HTML page (a JSON read
 * never carries a form submitter).
 */
function judgeCalibratedTransition(
  w: SmallDomainTransitionWitness,
  binding: EntityBinding,
  target: FieldTarget,
  intent: CalibratedIntent,
): SmallDomainTransitionResult {
  const cal = intent.calibration
  if (w.stability.kind !== 're_read') return no('post_control_re_read_missing')
  const reads = [
    w.ownerBefore,
    w.stability.read,
    w.ownerAfter,
    intent.afterAgain,
    cal.before,
    cal.after,
  ]
  // HTML-only scope: a JSON (or any non-form) body, or a served non-HTML read, never carries a form submitter.
  const nonHtml = reads.some(r => r.kind === 'served' && r.document.kind !== 'html_form')
  if (nonHtml || ![intent.body, cal.body].every(formBody)) return no('probe_form_unbound')
  const { targetOwner, calibrationCreator, calibrationSubmitter } = cal.principals
  if (
    targetOwner.length === 0 ||
    calibrationCreator !== targetOwner ||
    calibrationSubmitter !== targetOwner ||
    w.submission.actorIds.includes(targetOwner)
  )
    return no('calibration_not_owner')
  const calBound = bindCreatedEntity(cal.createResponse, w.entityPath)
  if (!calBound.ok || sameHandle(calBound.binding, binding)) return no('calibration_entity_unbound')
  const pages = reads.map(htmlPage)
  const [tBefore, tReRead, tAfter, tAgain, cBefore, cAfter] = pages
  const unserved = pages.findIndex(p => p === null)
  if (unserved >= 0 || !tBefore || !tReRead || !tAfter || !tAgain || !cBefore || !cAfter)
    return no(UNSERVED_CALIBRATED[unserved] ?? 'probe_form_unbound')
  const { fieldPath, domain } = target
  const miss = judgeCalibratedSubmitter({
    formKey: intent.formKey,
    submitter: { name: intent.submitterName, value: intent.submitterValue },
    fieldPath,
    target: {
      before: tBefore,
      reRead: tReRead,
      after: tAfter,
      afterAgain: tAgain,
      submission: w.submission,
      body: intent.body,
      actorIds: w.submission.actorIds,
    },
    calibration: { before: cBefore, after: cAfter, submission: cal.submission, body: cal.body },
  })
  if (miss !== null) return no(miss)
  const before = readField(binding, w.ownerBefore, fieldPath, domain, BEFORE)
  if (!before.ok) return no(before.reject)
  const again = readField(binding, w.stability.read, fieldPath, domain, RE_READ)
  if (!again.ok || !sameLeaf(again.leaf, before.leaf)) return no('stability_drift')
  const after = readField(binding, w.ownerAfter, fieldPath, domain, AFTER)
  if (!after.ok) return no(after.reject)
  if (sameLeaf(before.leaf, after.leaf)) return no('no_transition')
  const afterAgain = readField(binding, intent.afterAgain, fieldPath, domain, AFTER_AGAIN)
  if (!afterAgain.ok || !sameLeaf(afterAgain.leaf, after.leaf)) return no('readback_unstable')
  for (const r of [cal.before, cal.after]) {
    const read = readField(calBound.binding, r, fieldPath, domain, CALIBRATION)
    if (!read.ok) return no(read.reject)
  }
  if (!bodyNamesOwnHandle(binding, intent.formKey, intent.body)) return no('probe_entity_unbound')
  if (!bodyNamesOwnHandle(calBound.binding, intent.formKey, cal.body))
    return no('calibration_entity_unbound')
  for (const read of w.postReads) {
    const later = readField(binding, read, fieldPath, domain, RE_READ)
    if (!later.ok || !sameLeaf(later.leaf, after.leaf)) return no('readback_unstable')
  }
  return { ok: true, target: 'field' }
}

const formBody = (b: { readonly codec: FormBodyCodec }): boolean =>
  b.codec.kind === 'form_urlencoded' || b.codec.kind === 'multipart_form'

const htmlPage = (r: SmallDomainOwnerRead): HtmlOwnerRead | null =>
  r.kind === 'served' && r.document.kind === 'html_form'
    ? { url: r.url, document: r.document }
    : null

/**
 * A submitted form that holds the entity handle as a control (`entityPath` under `formKey`) selects the entity by its
 * body: that body must name the control exactly once with this cycle's own handle (a form without it: vacuous).
 */
function bodyNamesOwnHandle(
  binding: EntityBinding,
  formKey: string,
  body: { readonly codec: FormBodyCodec; readonly text: string },
): boolean {
  const [form, name] = binding.path
  if (binding.path.length !== 2 || form?.kind !== 'key' || form.key !== formKey) return true
  if (name?.kind !== 'key') return false
  const read = readFormBodyField(body.codec, body.text, name.key)
  return read.ok && read.value === String(binding.handle.value)
}

/**
 * Gap 2A W1: the HTML owner reads of a field transition bind the probe only through their one form targeting its
 * request line (`./small-domain-diff.ts` `formBindingMiss`); a served JSON read beside an HTML one binds nothing.
 * `null`: no read is an HTML page, or every one binds.
 */
export function htmlFormBindingMiss(
  reads: readonly SmallDomainOwnerRead[],
  fieldPath: CodecPath,
  submission: ProbeSubmission,
): HtmlFormTransitionReject | null {
  const served = reads.flatMap(r => (r.kind === 'served' ? [r] : []))
  const pages = served.flatMap(r =>
    r.document.kind === 'html_form' ? [{ url: r.url, document: r.document }] : [],
  )
  if (pages.length === 0) return null
  if (pages.length !== served.length) return 'ambiguous_form_control'
  return formBindingMiss(pages, fieldPath, submission)
}

/**
 * Gap 2A W1: an HTML owner read is judged by `./small-domain-diff.ts` (form binding, per-read closed domain, the
 * multi-leaf delta); a form-encoded probe is its only intent. JSON reads keep the JSON bar alone.
 */
function htmlFormMiss(
  w: SmallDomainTransitionWitness,
  fieldPath: CodecPath,
): HtmlFormTransitionReject | null {
  const html = (r: SmallDomainOwnerRead): HtmlOwnerRead | null =>
    r.kind === 'served' && r.document.kind === 'html_form'
      ? { url: r.url, document: r.document }
      : null
  const stability = w.stability.kind === 're_read' ? w.stability.read : null
  const reads = [w.ownerBefore, w.ownerAfter, ...(stability === null ? [] : [stability])]
  const pages = reads.map(html)
  if (pages.every(r => r === null)) return null
  const [before, after, reRead] = pages
  if (before == null || after == null || (stability !== null && reRead == null))
    return 'ambiguous_form_control'
  const { intent } = w
  if (intent.kind !== 'body_text' || intent.codec.kind === 'json') return 'probe_form_unbound'
  return judgeHtmlFormTransition({
    before,
    reRead: reRead ?? null,
    after,
    fieldPath,
    submission: w.submission,
    body: { codec: intent.codec, text: intent.text },
  })
}

/**
 * The value the probe's body writes at the intent path. JSON reads the decoded tree at the path; a form body writes
 * one flat name, so it binds only an `html_form` readback's control path (`[form key, name]`) or a JSON readback's
 * top-level key (`[name]`), read as a string (never coerced: `archived=true` is not JSON `true`) when the
 * body carries that exact name exactly once (a repeated or case-variant key fails closed). A checkbox control reads
 * `true` only for its exact `on` value (an unchecking body names nothing and never binds).
 */
function intendedLeaf(
  intent: Extract<SmallDomainProbeIntent, { readonly kind: 'body_text' }>,
  after: SmallDomainOwnerRead,
): FieldRead {
  const { codec, text, path } = intent
  const miss = (reject: SmallDomainTransitionReject): FieldRead => ({ ok: false, reject })
  if (codec.kind === 'json') {
    const read = readCodecPath(jsonDocument(text), path)
    return read.ok ? read : miss('probe_value_unread')
  }
  const name = path.at(-1)
  const doc = after.kind === 'served' ? after.document : null
  const flat =
    doc?.kind === 'html_form' ? path.length === 2 && path[0]?.kind === 'key' : path.length === 1
  if ((doc?.kind !== 'html_form' && doc?.kind !== 'json') || !flat || name?.kind !== 'key')
    return miss('probe_value_unread')
  const read = readFormBodyField(codec, text, name.key)
  if (!read.ok)
    return miss(read.reason === 'field_repeated' ? 'probe_key_repeated' : 'probe_value_unread')
  const reading = doc.kind === 'html_form' ? formControlAt(doc, path)?.control.reading : undefined
  if (reading?.kind === 'value' && reading.domain.kind === 'checkbox_boolean')
    return read.value === reading.domain.on
      ? { ok: true, leaf: { kind: 'boolean', value: true } }
      : miss('probe_value_mismatch')
  return { ok: true, leaf: { kind: 'string', value: read.value } }
}

/**
 * A probe body key other than the observed field: a JSON body that never holds the field's own path, carrying the
 * after value (a string or number: a boolean / null names no field) at exactly ONE leaf, that leaf at the intent path
 * (`uniqueProbeValueLeaf`). No copy: `probe_value_absent`; two or more readings: `probe_value_ambiguous`.
 */
function crossKeyIntent(
  intent: Extract<SmallDomainProbeIntent, { readonly kind: 'body_text' }>,
  fieldPath: CodecPath,
  after: CodecLeaf,
): SmallDomainTransitionResult {
  if (intent.codec.kind !== 'json' || (after.kind !== 'string' && after.kind !== 'number'))
    return no('probe_path_unbound')
  const doc = jsonDocument(intent.text)
  if (doc.kind !== 'json') return no('probe_value_unread')
  // The body names the observed field itself (with another value): the intent is that field, never a sibling copy.
  if (readCodecPath(doc, fieldPath).ok) return no('probe_path_unbound')
  const leaf = uniqueProbeValueLeaf(intent.text, after)
  switch (leaf.kind) {
    case 'unique':
      return sameCodecPath(leaf.path, intent.path)
        ? { ok: true, target: 'field' }
        : no('probe_path_unbound')
    case 'absent':
      return no('probe_value_absent')
    case 'ambiguous':
      return no('probe_value_ambiguous')
    case 'unread':
      return no('probe_value_unread')
    default: {
      const unreachable: never = leaf
      throw new TypeError(`unknown probe value leaf ${JSON.stringify(unreachable)}`)
    }
  }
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
      if (read.ok && sameLeaf(read.leaf, value)) typed = path
    }
  }
  if (hits > 1) return { kind: 'ambiguous' }
  return typed === null ? { kind: 'absent' } : { kind: 'unique', path: typed }
}

/** A request body as a positional document (a non-JSON or repeated-key body has no codec paths). */
function jsonDocument(text: string): CodecDocument {
  if (repeatsJsonKey(text)) return { kind: 'unobserved' }
  const root = asJson(text)
  return root === undefined ? { kind: 'unobserved' } : { kind: 'json', root }
}

function assertNeverIntent(i: never): never {
  throw new TypeError(`unknown probe intent ${JSON.stringify(i)}`)
}

/** Existence: the owner read the bound entity (twice, if re-read), and after the bodyless probe read a `404`. */
function judgeExistenceTransition(
  w: SmallDomainTransitionWitness,
  binding: EntityBinding,
): SmallDomainTransitionResult {
  const served = (r: SmallDomainOwnerRead): boolean =>
    r.kind === 'served' && entityBoundAt(binding, r.document).ok
  if (w.ownerBefore.kind !== 'served') return no('before_unserved')
  if (!served(w.ownerBefore)) return no('before_entity_unbound')
  if (w.stability.kind === 're_read' && !served(w.stability.read)) return no('stability_drift')
  if (w.ownerAfter.kind !== 'absent') return no('after_not_absent')
  return w.intent.kind === 'bodyless' ? { ok: true, target: 'existence' } : no('probe_body_unbound')
}

/**
 * Settles the value layer of one small-domain transition (module doc, PGT-D). Custody (host order, quiet window,
 * whole reads, both negative controls) is the evaluator's; this judges only the decoded documents it is handed.
 */
export function evaluateSmallDomainTransition(
  w: SmallDomainTransitionWitness,
): SmallDomainTransitionResult {
  const bound = bindCreatedEntity(w.createResponse, w.entityPath)
  if (!bound.ok) return no('entity_unbound')
  switch (w.target.kind) {
    case 'field':
      return judgeFieldTransition(w, bound.binding, w.target)
    case 'existence':
      // Track 3: a dependent child is judged on its sealed arms (`./linked-existence.ts`), never on this value layer.
      return w.target.link === undefined
        ? judgeExistenceTransition(w, bound.binding)
        : no('linked_existence_unsealed')
    case 'rehome':
      // CC-W1C: a rehome is judged on its sealed arms (`./rehome-collection-value.ts`), never on this value layer.
      return no('rehome_unsealed')
    default:
      return assertNeverTarget(w.target)
  }
}
