/**
 * Pure R3-05 confirmation-kernel structural comparison primitives (W4-A3; C51 W0 Unicode + drift rewrite).
 *
 * Bodies are compared as order-preserving Unicode token sequences (`core/text/unicode-tokens.ts`). Dynamic values
 * (nonces, ids, clocks in any script or locale) are never recognised by key name, length or shape: they are the
 * slots where two reads of the SAME arm drifted. A differential therefore needs >= 2 reads per arm, interleaved in
 * time, so any clock or counter that moves during the run drifts inside at least one arm. Consumed by the kernel
 * claim evaluator (`verify-claims.ts::evaluateStructuralDiffClaim`).
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import {
  deriveRepeatDrift,
  hunkTokens,
  unexplainedDrift,
  unicodeTokens,
  type DriftRead,
} from '../../core/text/unicode-tokens.ts'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { EvidenceView } from '../evidence-view/types.ts'

const STRUCTURAL_REDACTED_RE = /\[redacted(?::[^\]]{1,160})?\]/gi
/** Cap structural normalization input to 8 KiB (head + tail) so large adversarial bodies stay linear and fast. */
export const MAX_STRUCTURAL_NORMALIZE_BYTES = 8_192

const WORD_UNIT_RE = /[\p{L}\p{N}\p{M}]/u

/** Move a cut index back until it no longer splits a word (a cut token would differ with every length shift). */
function wordCut(s: string, at: number): number {
  let i = at
  while (i > 0 && WORD_UNIT_RE.test(s[i - 1]!) && WORD_UNIT_RE.test(s[i]!)) i -= 1
  return i
}

/** Bound the body (head + tail, cut on word boundaries) and fold host redaction markers; drift finds dynamic values. */
export function normalizeStructuralTokens(input: string): string {
  if (!input) return input
  const bounded =
    input.length > MAX_STRUCTURAL_NORMALIZE_BYTES
      ? `${input.slice(0, wordCut(input, 6_144))}\n${input.slice(wordCut(input, input.length - 2_048))}`
      : input
  return bounded.replace(STRUCTURAL_REDACTED_RE, '<redacted>')
}

const uniqueSorted = (tokens: readonly string[]): string[] => [...new Set(tokens)].sort()

/** One host-recorded read of a differential arm: a sealed exchange whose send order and body only the view reads. */
export interface StructuralRead {
  readonly arm: 'control' | 'variant'
  readonly ref: AttestedExchangeRef
}

export type StructuralDifferentialAssessment =
  /** Send order is unproven: a repeated ref, or a pair the view cannot order (straddle, unstamped, cross-epoch). */
  | { readonly kind: 'malformed_reads' }
  /** A read's response body is not whole on the wire (cut, kept only pre-parsed): never compared. */
  | { readonly kind: 'body_unobserved' }
  | { readonly kind: 'insufficient_reads'; readonly control: number; readonly variant: number }
  /** Arm spans do not overlap, or no arm has two back-to-back reads: per-arm-constant noise could fake the delta. */
  | { readonly kind: 'not_interleaved' }
  /** A drift or cross alignment exceeded `RESPONSE_DIFF_MAX_TOKENS` (fail closed). */
  | { readonly kind: 'over_ceiling' }
  | {
      readonly kind: 'compared'
      readonly rounds: number
      /** No round has a difference outside drift slots. */
      readonly normalizedEqual: boolean
      /** Round-0 share of tokens outside evidence hunks. */
      readonly similarity: number
      /** Distinct evidence tokens present in EVERY round (sorted). */
      readonly delta: readonly string[]
    }

/** Each read annotated with the slots where it drifted against every other read of the same arm. */
function annotateArm(bodies: readonly string[]): DriftRead[] | null {
  const tokens = bodies.map(b => unicodeTokens(normalizeStructuralTokens(b)))
  const out: DriftRead[] = []
  for (let i = 0; i < tokens.length; i += 1) {
    const drift = deriveRepeatDrift([tokens[i]!, ...tokens.filter((_, j) => j !== i)])
    if (drift.kind === 'over_ceiling') return null
    out.push(drift.reference)
  }
  return out
}

/**
 * C60: the reads in sealed host send order (`view.order`, never a raw `seq`): every pair must be strictly `before` /
 * `after`. A repeated ref, a straddling (`concurrent`), unstamped or cross-epoch (`unordered`) pair is `null`.
 */
function sendOrdered(
  view: EvidenceView,
  reads: readonly StructuralRead[],
): StructuralRead[] | null {
  for (const [i, a] of reads.entries())
    for (const b of reads.slice(i + 1)) {
      const rel = view.order(a.ref, b.ref)
      if (rel !== 'before' && rel !== 'after') return null
    }
  return [...reads].sort((a, b) => (view.order(a.ref, b.ref) === 'before' ? -1 : 1))
}

/** C60: each read's response body whole on the wire (`''` = no body); `null` if one is cut or kept only pre-parsed. */
function wholeBodies(view: EvidenceView, reads: readonly StructuralRead[]): string[] | null {
  const out: string[] = []
  for (const r of reads) {
    const t = view.rawBodyText(r.ref, 'response')
    if (!('kind' in t)) out.push(view.read(t))
    else if (t.suffix === 'envelope_absent') out.push('')
    else return null
  }
  return out
}

/**
 * Drift-masked control-vs-variant comparison. Requires >= 2 reads per arm in sealed host send order with overlapping arm
 * spans AND at least one pair of back-to-back same-arm reads (`c v v c`; never `c c v v` or `c v c v`). Overlap means
 * a monotone clock cannot stay constant within each arm while differing between them; the back-to-back pair defeats
 * alternating (period-2, round-robin) noise. Each round's control/variant reads (by send order) are compared with
 * their own drift slots, and the delta is the evidence (hunks not touching any slot) common to every round.
 */
export function assessStructuralDifferential(
  view: EvidenceView,
  reads: readonly StructuralRead[],
): StructuralDifferentialAssessment {
  const ordered = sendOrdered(view, reads)
  if (!ordered) return { kind: 'malformed_reads' }
  const controls = ordered.filter(r => r.arm === 'control')
  const variants = ordered.filter(r => r.arm === 'variant')
  if (controls.length < 2 || variants.length < 2) {
    return { kind: 'insufficient_reads', control: controls.length, variant: variants.length }
  }
  const span = (arm: StructuralRead['arm']): readonly [number, number] => [
    ordered.findIndex(r => r.arm === arm),
    ordered.findLastIndex(r => r.arm === arm),
  ]
  const [firstC, lastC] = span('control')
  const [firstV, lastV] = span('variant')
  const backToBack = ordered.some((r, i) => i > 0 && ordered[i - 1]!.arm === r.arm)
  if (!(firstC < lastV && firstV < lastC) || !backToBack) return { kind: 'not_interleaved' }
  const [cb, vb] = [wholeBodies(view, controls), wholeBodies(view, variants)]
  if (!cb || !vb) return { kind: 'body_unobserved' }
  const c = annotateArm(cb)
  const v = annotateArm(vb)
  if (!c || !v) return { kind: 'over_ceiling' }
  const rounds = Math.min(c.length, v.length)
  let delta: string[] | null = null
  let normalizedEqual = true
  let similarity = 1
  for (let i = 0; i < rounds; i += 1) {
    const cross = unexplainedDrift(c[i]!, v[i]!)
    if (cross.kind === 'over_ceiling') return { kind: 'over_ceiling' }
    if (cross.unexplained.length > 0) normalizedEqual = false
    const evidence = hunkTokens(c[i]!.tokens, v[i]!.tokens, cross.evidence)
    if (i === 0) {
      const total = c[0]!.tokens.length + v[0]!.tokens.length
      similarity = total === 0 ? 1 : Number(((total - evidence.length) / total).toFixed(4))
    }
    const round = uniqueSorted(evidence)
    delta = delta === null ? round : delta.filter(t => round.includes(t))
  }
  return { kind: 'compared', rounds, normalizedEqual, similarity, delta: delta ?? [] }
}
