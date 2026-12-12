/**
 * C60 S3a: the pure evidence-binding vocabulary (dimensions, unbound reasons, results, reject suffixes) and the one
 * shared fold from per-dimension reasons to a binding result. It imports nothing, so both `evidence-binding.ts`
 * (requirement matching over host transcripts) and `kernel/evidence-view/` (`view.bind()` over sealed exchanges)
 * depend on it without either importing the other: the evidence-view tree never reaches `evidence-binding.ts` or the
 * `composite-terminal.ts` cycle behind it.
 */
export type EvidenceBindingDimension =
  | 'object'
  | 'principal'
  | 'operation'
  | 'requestPlane'
  | 'delta'
  | 'origin'

/** Missing evidence: the host never observed a fact the binding needs, so nothing was judged. Never a refutation. */
export type EvidenceGapReason =
  | 'unobserved_fact'
  | 'object_not_exact'
  | 'anonymous_principal'
  | 'readback_unbound'
  | 'absent_baseline_delta'

/** Contradiction: both facts were observed and decoded, and they disagree. The only refuting unbound reasons. */
export type EvidenceContradictionReason =
  | 'principal_mismatch'
  | 'operation_mismatch'
  | 'request_plane_mismatch'
  | 'origin_mismatch'

export type EvidenceUnboundReason = EvidenceGapReason | EvidenceContradictionReason

/** Total reason -> kind table: a new reason cannot compile until it is classified as missing evidence or contradiction. */
const UNBOUND_REASON_KIND: Readonly<Record<EvidenceUnboundReason, 'missing' | 'contradicted'>> =
  Object.freeze({
    unobserved_fact: 'missing',
    object_not_exact: 'missing',
    anonymous_principal: 'missing',
    readback_unbound: 'missing',
    absent_baseline_delta: 'missing',
    principal_mismatch: 'contradicted',
    operation_mismatch: 'contradicted',
    request_plane_mismatch: 'contradicted',
    origin_mismatch: 'contradicted',
  })
const isContradiction = (r: EvidenceUnboundReason): r is EvidenceContradictionReason =>
  UNBOUND_REASON_KIND[r] === 'contradicted'

/** Missing-evidence arm of {@link UnboundEvidence}. */
export type MissingEvidence =
  | {
      readonly bound: false
      readonly kind: 'missing'
      readonly reason: 'no_requirement'
      readonly missingEvidence: 'evidence_binding_requirement'
    }
  | {
      readonly bound: false
      readonly kind: 'missing'
      readonly reason: EvidenceGapReason
      readonly dimension: EvidenceBindingDimension
      /** Index of the first unbound requirement. */
      readonly index: number
      readonly missingEvidence:
        | `observed_${EvidenceBindingDimension}_fact`
        | `bound_${EvidenceBindingDimension}`
    }

/** Contradiction arm of {@link UnboundEvidence}. */
export type ContradictedEvidence = {
  readonly bound: false
  readonly kind: 'contradicted'
  readonly reason: EvidenceContradictionReason
  readonly dimension: EvidenceBindingDimension
  /** Index of the first unbound requirement. */
  readonly index: number
  readonly missingEvidence: `bound_${EvidenceBindingDimension}`
}

/**
 * Unbound result, discriminated by `kind`: `missing` (missing evidence, `missingEvidence` names the unobserved fact
 * `observed_<dimension>_fact` or the unbound `bound_<dimension>`) versus `contradicted` (a decoded contradicting
 * observation). Callers map it to a reject code only through {@link evidenceBindingRejectSuffix}.
 */
export type UnboundEvidence = MissingEvidence | ContradictedEvidence

export type EvidenceBinding =
  | { readonly bound: true; readonly dimensions: readonly EvidenceBindingDimension[] }
  | UnboundEvidence

/** Lower snake_case code token per dimension (the reject lattice lowercases codes before lookup). */
const DIMENSION_CODE = Object.freeze({
  object: 'object',
  principal: 'principal',
  operation: 'operation',
  requestPlane: 'request_plane',
  delta: 'delta',
  origin: 'origin',
} as const satisfies Record<EvidenceBindingDimension, string>)
type DimensionCode = (typeof DIMENSION_CODE)[EvidenceBindingDimension]

/** Missing-evidence suffixes (classified flash_suppliable, never a refutation). */
export type EvidenceBindingUnobservedSuffix = `${DimensionCode | 'requirement'}_unobserved`
/** Contradiction suffixes (classified refuted). */
export type EvidenceBindingUnboundSuffix = `${DimensionCode}_unbound`
export type EvidenceBindingRejectSuffix =
  | EvidenceBindingUnboundSuffix
  | EvidenceBindingUnobservedSuffix

function assertNeverUnbound(b: never): never {
  throw new TypeError(`unknown unbound evidence kind ${JSON.stringify(b)}`)
}

/**
 * Reject-code suffix for an unbound result (the oracle adds its own prefix). The one shared mapping every migrated
 * oracle and `view.bind()` use: a contradiction is `<dimension>_unbound` (classified refuted), missing evidence is
 * `<dimension>_unobserved` / `requirement_unobserved` (classified flash_suppliable, never a refutation, so a retest
 * can never read missing evidence as `fixed`). Register both spellings in the reject lattice.
 */
export function evidenceBindingRejectSuffix(b: MissingEvidence): EvidenceBindingUnobservedSuffix
export function evidenceBindingRejectSuffix(b: ContradictedEvidence): EvidenceBindingUnboundSuffix
export function evidenceBindingRejectSuffix(b: UnboundEvidence): EvidenceBindingRejectSuffix
export function evidenceBindingRejectSuffix(b: UnboundEvidence): EvidenceBindingRejectSuffix {
  switch (b.kind) {
    case 'contradicted':
      return `${DIMENSION_CODE[b.dimension]}_unbound`
    case 'missing':
      return b.reason === 'no_requirement'
        ? 'requirement_unobserved'
        : `${DIMENSION_CODE[b.dimension]}_unobserved`
    default:
      return assertNeverUnbound(b)
  }
}

/** One requirement's verdict: its dimension and its first unbound reason (`null` when it binds). */
export interface DimensionVerdict {
  readonly dimension: EvidenceBindingDimension
  readonly reason: EvidenceUnboundReason | null
}

/**
 * Fold per-requirement verdicts into a binding. Bound only when at least one requirement is given and every one binds;
 * otherwise the first missing-evidence requirement if any (never order-dependent: an unobserved fact never refutes),
 * else the first contradicting one, with its dimension, index, and typed reason.
 */
export function foldEvidenceBinding(verdicts: readonly DimensionVerdict[]): EvidenceBinding {
  if (verdicts.length === 0)
    return Object.freeze({
      bound: false,
      kind: 'missing',
      reason: 'no_requirement',
      missingEvidence: 'evidence_binding_requirement',
    })
  let contradiction: ContradictedEvidence | null = null
  for (const [index, { dimension, reason }] of verdicts.entries()) {
    if (reason === null) continue
    if (!isContradiction(reason)) {
      const missingEvidence =
        reason === 'unobserved_fact'
          ? (`observed_${dimension}_fact` as const)
          : (`bound_${dimension}` as const)
      return Object.freeze({
        bound: false,
        kind: 'missing',
        reason,
        dimension,
        index,
        missingEvidence,
      })
    }
    contradiction ??= Object.freeze({
      bound: false,
      kind: 'contradicted',
      reason,
      dimension,
      index,
      missingEvidence: `bound_${dimension}` as const,
    })
  }
  if (contradiction) return contradiction
  return Object.freeze({
    bound: true,
    dimensions: Object.freeze([...new Set(verdicts.map(v => v.dimension))]),
  })
}
