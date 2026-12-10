/**
 * Pure R3-05 confirmation-kernel structural comparison primitives (W4-A3; C51 W0 Unicode + drift rewrite).
 *
 * Bodies are compared as order-preserving Unicode token sequences (`core/text/unicode-tokens.ts`). Dynamic values
 * (nonces, ids, clocks in any script or locale) are never recognised by key name, length or shape: they are the
 * slots where two reads of the SAME arm drifted. A differential therefore needs >= 2 reads per arm, interleaved in
 * time, so any clock or counter that moves during the run drifts inside at least one arm. Consumed by the kernel
 * claim evaluator (`verify-claims.ts`) and prove handlers (`verify-prove-handlers-differential.ts`); the demoted I/O
 * shell `src/server/verify/script/verify-support.ts` re-exports them for its callers.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { createHash, createHmac } from 'node:crypto'
import { responseSimilarity } from '../../core/text/response-similarity.ts'
import {
  deriveRepeatDrift,
  hunkTokens,
  unexplainedDrift,
  unicodeTokens,
} from '../../core/text/unicode-tokens.ts'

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

export interface StructuralDiff {
  similarity: number
  changedTokens: string[]
  normalizedEqual: boolean
}

const uniqueSorted = (tokens: readonly string[]): string[] => [...new Set(tokens)].sort()

/** Single-pair comparison over already-normalized strings (no drift: every token difference counts). */
export function structuralDiffNormalized(
  normalizedA: string,
  normalizedB: string,
  maxTokens = 32,
): StructuralDiff {
  if (normalizedA === normalizedB) {
    return { similarity: 1, changedTokens: [], normalizedEqual: true }
  }
  const a = unicodeTokens(normalizedA)
  const b = unicodeTokens(normalizedB)
  const left = { tokens: a, slots: [] }
  const right = { tokens: b, slots: [] }
  const delta = unexplainedDrift(left, right)
  // Over the alignment ceiling every token of both sides is reported (fail toward "changed", never "equal").
  const changed =
    delta.kind === 'compared' ? hunkTokens(left, right, delta.unexplained) : [...a, ...b]
  const limit = Number.isFinite(maxTokens) ? Math.max(0, Math.floor(maxTokens)) : 32
  return {
    similarity: responseSimilarity(normalizedA, normalizedB),
    changedTokens: uniqueSorted(changed).slice(0, limit),
    normalizedEqual: false,
  }
}

/** Structural comparison of two single reads (no drift slots) reporting the token-level delta. */
export function structuralDiff(a: string, b: string, maxTokens = 32): StructuralDiff {
  return structuralDiffNormalized(
    normalizeStructuralTokens(a),
    normalizeStructuralTokens(b),
    maxTokens,
  )
}

/** One host-recorded read of a differential arm; `seq` is the host transcript send order. */
export interface StructuralRead {
  readonly arm: 'control' | 'variant'
  readonly seq: number
  readonly body: string
}

export type StructuralDifferentialAssessment =
  /** Non-integer or duplicate `seq`: send order is unknown. */
  | { readonly kind: 'malformed_reads' }
  | { readonly kind: 'insufficient_reads'; readonly control: number; readonly variant: number }
  /** Every read of one arm precedes every read of the other, so a moving clock can fake the delta. */
  | { readonly kind: 'not_interleaved' }
  /** A drift or cross alignment exceeded `RESPONSE_DIFF_MAX_TOKENS` (fail closed). */
  | { readonly kind: 'over_ceiling' }
  | {
      readonly kind: 'compared'
      readonly rounds: number
      /** No difference survives the drift slots of either arm. */
      readonly normalizedEqual: boolean
      /** Share of first-read tokens that match or sit in drift-explained hunks. */
      readonly similarity: number
      /** Distinct tokens of the unexplained hunks (sorted). */
      readonly delta: readonly string[]
    }

/**
 * Drift-masked control-vs-variant comparison. Requires >= 2 reads per arm whose send-order spans overlap
 * (`c v v c`, `c v c v`, never `c c v v`): with overlapping spans a monotone clock cannot stay constant within each arm
 * while differing between them, so it drifts inside an arm and its slot explains the cross difference.
 */
export function assessStructuralDifferential(
  reads: readonly StructuralRead[],
): StructuralDifferentialAssessment {
  const ordered = [...reads].sort((x, y) => x.seq - y.seq)
  const seqs = ordered.map(r => r.seq)
  if (!seqs.every(Number.isSafeInteger) || new Set(seqs).size !== seqs.length) {
    return { kind: 'malformed_reads' }
  }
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
  if (!(firstC < lastV && firstV < lastC)) return { kind: 'not_interleaved' }
  const tokensOf = (rs: readonly StructuralRead[]): string[][] =>
    rs.map(r => unicodeTokens(normalizeStructuralTokens(r.body)))
  const controlDrift = deriveRepeatDrift(tokensOf(controls))
  const variantDrift = deriveRepeatDrift(tokensOf(variants))
  if (controlDrift.kind === 'over_ceiling' || variantDrift.kind === 'over_ceiling') {
    return { kind: 'over_ceiling' }
  }
  const c0 = controlDrift.reference.tokens
  const v0 = variantDrift.reference.tokens
  const cross = unexplainedDrift(controlDrift.reference, variantDrift.reference)
  if (cross.kind === 'over_ceiling') return { kind: 'over_ceiling' }
  // Delta tokens exclude drift-slot positions; equality stays hunk-level (a hunk wider than its slot is unequal).
  const changed = hunkTokens(controlDrift.reference, variantDrift.reference, cross.unexplained)
  const total = c0.length + v0.length
  return {
    kind: 'compared',
    rounds: Math.min(controls.length, variants.length),
    normalizedEqual: cross.unexplained.length === 0,
    similarity: total === 0 ? 1 : Number(((total - changed.length) / total).toFixed(4)),
    delta: uniqueSorted(changed),
  }
}

/**
 * Drift-masked equivalence of two arms (e.g. baseline vs boolean-true reads): every difference between their first
 * reads must sit in a slot where that arm's own repeats drifted. A side with one read has no slots.
 */
export function assessStructuralEquivalence(
  left: readonly string[],
  right: readonly string[],
): boolean {
  if (left.length === 0 || right.length === 0) return false
  const tokensOf = (bodies: readonly string[]): string[][] =>
    bodies.map(b => unicodeTokens(normalizeStructuralTokens(b)))
  const l = deriveRepeatDrift(tokensOf(left))
  const r = deriveRepeatDrift(tokensOf(right))
  if (l.kind === 'over_ceiling' || r.kind === 'over_ceiling') return false
  const cross = unexplainedDrift(l.reference, r.reference)
  return cross.kind === 'compared' && cross.unexplained.length === 0
}

export interface WorkerStructuralDiffResult {
  passed: boolean
  /** `assessStructuralDifferential` outcome kind (`compared` when the arms were actually compared). */
  outcome: StructuralDifferentialAssessment['kind']
  stableControl: boolean
  stableVariant: boolean
  similarity: number
  stableDeltaCount: number
  /** Keyed HMAC digests of changed tokens — NEVER plaintext lowercased fragments (R3-H-2). */
  stableDeltaDigests: string[]
  rounds: number
}

/**
 * R3-H-2: Evaluate the drift-masked structural differential strictly over worker-visible scrubbed bodies (in host
 * send order) and return counts + keyed HMAC digests instead of raw lowercased plaintext tokens.
 */
export function evaluateWorkerStructuralDiff(
  reads: readonly StructuralRead[],
  options: { minDeltaTokens?: number; maxSimilarity?: number; digestKey: string },
): WorkerStructuralDiffResult {
  const failed = (
    outcome: StructuralDifferentialAssessment['kind'],
    stableControl: boolean,
    stableVariant: boolean,
  ): WorkerStructuralDiffResult => ({
    passed: false,
    outcome,
    stableControl,
    stableVariant,
    similarity: 1,
    stableDeltaCount: 0,
    stableDeltaDigests: [],
    rounds: 0,
  })
  if (typeof options?.digestKey !== 'string' || options.digestKey.length === 0) {
    return failed('malformed_reads', false, false)
  }
  const assessed = assessStructuralDifferential(reads)
  if (assessed.kind === 'insufficient_reads') {
    return failed(assessed.kind, assessed.control >= 2, assessed.variant >= 2)
  }
  if (assessed.kind !== 'compared') return failed(assessed.kind, false, false)
  const rawMinDelta = options.minDeltaTokens ?? 1
  const rawMaxSim = options.maxSimilarity ?? 1
  const minDelta = Number.isFinite(rawMinDelta)
    ? Math.max(1, Math.min(Math.floor(rawMinDelta), 32))
    : Number.POSITIVE_INFINITY
  const maxSimilarity = Number.isFinite(rawMaxSim) ? Math.min(Math.max(rawMaxSim, 0), 1) : 0
  const passed =
    !assessed.normalizedEqual &&
    assessed.delta.length >= minDelta &&
    assessed.similarity < maxSimilarity
  const stableDeltaDigests = assessed.delta
    .slice(0, 16)
    .map(
      tok =>
        `hmac:${createHmac('sha256', options.digestKey).update(tok, 'utf8').digest('hex').slice(0, 16)}`,
    )
  return {
    passed,
    outcome: assessed.kind,
    stableControl: true,
    stableVariant: true,
    similarity: assessed.similarity,
    stableDeltaCount: assessed.delta.length,
    stableDeltaDigests,
    rounds: assessed.rounds,
  }
}

/**
 * R4-H-4: Compute worker-facing `bodyBytes` and `bodySha256` strictly over the
 * worker-visible vault-scrubbed body (NEVER over plaintext injected sealed values).
 */
export function computeWorkerVisibleBodyDigest(
  rawBody: string | null | undefined,
  scrubFn: (text: string) => string,
): { scrubbedBody: string; bodyBytes: number; bodySha256: string } {
  const scrubbedBody = rawBody ? scrubFn(rawBody) : ''
  return {
    scrubbedBody,
    bodyBytes: Buffer.byteLength(scrubbedBody, 'utf8'),
    bodySha256: createHash('sha256').update(scrubbedBody, 'utf8').digest('hex'),
  }
}
