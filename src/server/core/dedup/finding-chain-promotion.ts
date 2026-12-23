/**
 * Coherent chain-merge assessment promotion (c82 W0-S).
 *
 * When two chain findings merge onto one canonical row, exactly one side's assessment wins. The winner's
 * `FindingAssessmentSnapshot` (severity, CVSS v3.1 triple, rationale, evidence refs) is taken atomically from that
 * side, so a promoted Critical composite never persists with the losing side's High severity or a mismatched CVSS
 * score/vector/components mix. The decision is a pure function of the two findings (no I/O): it is the single source
 * the composite merge (`composite-chain-dedup.ts`) and the store chokepoint (`findings-chain-upsert.ts`) both read.
 */
import type { Finding } from '../../../domain.ts'
import { findingSeverityOrder, findingStatusOrder } from '../../../report-summary.ts'
import type { CvssV31Components } from '../../../shared/cvss-v31.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { chainFindingSubject } from './composite-chain-dedup-root-violation.ts'
import {
  compositeChainRichnessScore,
  extractCompositeChainDedupSignature,
} from './composite-chain-dedup-signature.ts'
import { DEFAULT_ORIGIN_POLICY, type OriginPolicy } from './origin-policy.ts'
import { compareImpactDepth } from './root-violation-edge.ts'
import { rootViolationQuotient } from './spi.ts'

type Brand<T extends string> = string & { readonly __brand: T }
/** Canonical persisted `findings.id` a chain merge writes onto (minted only by `findingIdOf`). */
export type FindingId = Brand<'FindingId'>
/** One revision of a finding's assessment, keyed by the replay spec that produced it (minted only by `revisionIdOf`). */
export type RevisionId = Brand<'RevisionId'>

const findingIdOf = (finding: Pick<Finding, 'id'>): FindingId => finding.id as FindingId
const revisionIdOf = (finding: Pick<Finding, 'replaySpecId'>): RevisionId | null =>
  finding.replaySpecId ? (finding.replaySpecId as RevisionId) : null

/** CVSS v3.1 base assessment: score, vector and metrics are present together or not at all. */
export type CvssAssessment =
  | {
      readonly kind: 'scored'
      readonly score: number
      readonly vector: string
      readonly components: CvssV31Components
    }
  | { readonly kind: 'unscored' }

/** The assessment of one finding revision, always taken whole from a single side of a merge. */
export interface FindingAssessmentSnapshot {
  readonly severity: Finding['severity']
  readonly cvss: CvssAssessment
  readonly rationale: string | null
  readonly evidenceRefs: readonly string[]
}

/**
 * Why the winning side won: `status_rank` (the sides differ in confirmation status, or are not both confirmed),
 * `composite_richness` (both confirmed, distinct roots, higher severity else strictly richer composite), or `root_violation_impact`
 * (both confirmed and flowing from one equivalent `RootViolationEdge`; the deeper-impact terminal wins).
 */
export type PromotionBasis = 'status_rank' | 'composite_richness' | 'root_violation_impact'

/**
 * Outcome of one chain merge onto the canonical row `findingId`:
 *  - `unchanged`: the existing row's assessment is retained verbatim.
 *  - `revised`: the incoming revision replaces the assessment of the same terminal (status or richer composite).
 *  - `superseded`: the incoming revision's deeper terminal supersedes the existing terminal on a shared root
 *    violation; the existing terminal is rolled into the blast radius.
 */
export type FindingChainPromotion =
  | {
      readonly kind: 'unchanged'
      readonly findingId: FindingId
      readonly basis: PromotionBasis
      readonly snapshot: FindingAssessmentSnapshot
    }
  | {
      readonly kind: 'revised'
      readonly findingId: FindingId
      readonly revisionId: RevisionId | null
      readonly basis: 'status_rank' | 'composite_richness'
      readonly snapshot: FindingAssessmentSnapshot
    }
  | {
      readonly kind: 'superseded'
      readonly findingId: FindingId
      readonly revisionId: RevisionId | null
      readonly supersededRevisionId: RevisionId | null
      readonly basis: 'root_violation_impact'
      readonly snapshot: FindingAssessmentSnapshot
    }

function cvssAssessmentOf(finding: Finding): CvssAssessment {
  const { cvssScore, cvssVector, cvssComponents } = finding
  return typeof cvssScore === 'number' && Number.isFinite(cvssScore) && cvssVector && cvssComponents
    ? { kind: 'scored', score: cvssScore, vector: cvssVector, components: cvssComponents }
    : { kind: 'unscored' }
}

/**
 * Whether a losing revision's evidence refs corroborate the winning assessment. A negative verification outcome
 * (`inconclusive`, `dismissed`) is evidence against the claim and never attaches to it; positive or still-open
 * revisions keep accumulating refs onto the canonical row.
 */
function corroborates(status: Finding['status']): boolean {
  switch (status) {
    case 'confirmed':
    case 'static_verified':
    case 'needs_review':
    case 'pending':
      return true
    case 'inconclusive':
    case 'dismissed':
      return false
    default:
      return assertNever(status, 'Unhandled FindingStatus')
  }
}

/** The winner's snapshot, plus the evidence refs of a corroborating losing revision. */
function snapshotOf(winner: Finding, loser: Finding): FindingAssessmentSnapshot {
  const loserRefs = corroborates(loser.status) ? loser.evidenceIds : []
  return {
    severity: winner.severity,
    cvss: cvssAssessmentOf(winner),
    rationale: winner.confidenceRationale ?? null,
    evidenceRefs: [...new Set([...winner.evidenceIds, ...loserRefs])],
  }
}

type EvidenceCarrier = Finding & { evidence?: Record<string, unknown> }

function richnessOf(finding: EvidenceCarrier): number {
  const evidence = finding.evidence
  return compositeChainRichnessScore(
    extractCompositeChainDedupSignature({
      origin: finding.origin,
      ...(evidence !== undefined ? { evidence } : {}),
    }),
  )
}

/**
 * Between two confirmed findings on distinct roots the higher severity wins the whole assessment (a merge never keeps
 * the lower first severity); only an equal-severity tie falls to the strictly richer incoming composite.
 */
function incomingOutranksOnDistinctRoots(existing: Finding, incoming: Finding): boolean {
  const bySeverity =
    findingSeverityOrder[existing.severity] - findingSeverityOrder[incoming.severity]
  return bySeverity !== 0 ? bySeverity > 0 : richnessOf(incoming) > richnessOf(existing)
}

/**
 * Decide which side of a chain merge wins its assessment. Mirrors `mergeChainFindings`' status ranking when the
 * sides are not both confirmed; between two confirmed composites, a shared `RootViolationEdge` promotes the deeper
 * terminal (`compareImpactDepth`) and otherwise the higher severity, then a strictly richer incoming composite, wins.
 */
export function resolveFindingChainPromotion(
  existing: Finding,
  incoming: Finding,
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): FindingChainPromotion {
  const findingId = findingIdOf(existing)
  if (existing.status !== 'confirmed' || incoming.status !== 'confirmed') {
    const existingRank = findingStatusOrder[existing.status]
    const incomingRank = findingStatusOrder[incoming.status]
    const incomingWins =
      incomingRank < existingRank ||
      (incomingRank === existingRank && existing.status !== 'static_verified')
    return incomingWins
      ? {
          kind: 'revised',
          findingId,
          revisionId: revisionIdOf(incoming),
          basis: 'status_rank',
          snapshot: snapshotOf(incoming, existing),
        }
      : {
          kind: 'unchanged',
          findingId,
          basis: 'status_rank',
          snapshot: snapshotOf(existing, incoming),
        }
  }
  const inSubject = chainFindingSubject(incoming)
  const exSubject = chainFindingSubject(existing)
  if (rootViolationQuotient.matches(inSubject, exSubject, { origin: policy })) {
    return compareImpactDepth(inSubject, exSubject) > 0
      ? {
          kind: 'superseded',
          findingId,
          revisionId: revisionIdOf(incoming),
          supersededRevisionId: revisionIdOf(existing),
          basis: 'root_violation_impact',
          snapshot: snapshotOf(incoming, existing),
        }
      : {
          kind: 'unchanged',
          findingId,
          basis: 'root_violation_impact',
          snapshot: snapshotOf(existing, incoming),
        }
  }
  return incomingOutranksOnDistinctRoots(existing, incoming)
    ? {
        kind: 'revised',
        findingId,
        revisionId: revisionIdOf(incoming),
        basis: 'composite_richness',
        snapshot: snapshotOf(incoming, existing),
      }
    : {
        kind: 'unchanged',
        findingId,
        basis: 'composite_richness',
        snapshot: snapshotOf(existing, incoming),
      }
}

/** Overwrite the whole assessment of `finding` with `snapshot` (never a partial CVSS triple or a mixed severity). */
export function withAssessmentSnapshot<T extends Omit<Finding, 'cwe' | 'category'>>(
  finding: T,
  snapshot: FindingAssessmentSnapshot,
): T {
  const {
    cvssScore: _score,
    cvssVector: _vector,
    cvssComponents: _components,
    confidenceRationale: _rationale,
    ...rest
  } = finding
  const cvss = snapshot.cvss
  return {
    ...rest,
    severity: snapshot.severity,
    evidenceIds: [...snapshot.evidenceRefs],
    ...(cvss.kind === 'scored'
      ? { cvssScore: cvss.score, cvssVector: cvss.vector, cvssComponents: cvss.components }
      : {}),
    ...(snapshot.rationale !== null ? { confidenceRationale: snapshot.rationale } : {}),
  } as T
}
