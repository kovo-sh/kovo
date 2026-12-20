/**
 * C95 K2-W0-C (M2): the 128-bit host-randomized entropy ledger behind a `TypedStateDelta` (`layer: kernel` k2; pure,
 * sync, zero-I/O, zero-regex, zero-wordlist).
 *
 * A non-string state transition (an integer amount, a date, a fixed-alphabet string) confirms only when the host
 * randomized every written value and the alternation rounds together carry at least `TYPED_STATE_DELTA_ENTROPY_BAR_BITS`
 * (the same 128-bit bar a string `mutationCanary` meets in one write). Per round:
 *  - the round's write value is a host mint (`HostDeltaMint`, looked up by id in the host ledger, each id used once),
 *    inside its declared domain, and its observed readback state differs from every other round's;
 *  - the baseline and readback documents both reference the principal_b entity at the create response's codec path
 *    (`entity-binding.ts`, positional only), and the state is read at exactly `fieldPath` in each;
 *  - the readback shows the minted value and the baseline does not (the write alternated the state), and from the
 *    second round on the baseline equals the previous round's readback (an unbroken host-observed chain).
 * Credit per round is `floor(log2(|domain| - 1))` bits: given the observed baseline, the host picks among the other
 * `|domain| - 1` values. A boolean round therefore carries 0 bits. Boolean and enum mints are refused by the ledger
 * (`small_domain_needs_transition_witness`): a sub-128-bit small-domain transition confirms only through the
 * `SmallDomainTransitionWitness` arm of `./transition-value.ts`, never by stacking low-entropy rounds.
 * Exchange custody stays with the obligation core: baseline before write before readback, a readback that is a read
 * of persisted state (never the write's own echo), and the writing principal.
 */
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
  sameCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type EntityBinding,
} from './entity-binding.ts'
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
  /** The host-observed create response of the principal_b entity. */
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

/** Typed leaf equality (`null` equals only `null`; shared with `./transition-value.ts`). */
export function sameLeaf(a: CodecLeaf, b: CodecLeaf): boolean {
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
