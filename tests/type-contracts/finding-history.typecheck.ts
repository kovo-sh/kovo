/**
 * c82 W0-S compile-time negative suite for `FindingChainPromotion` (type-only; never executed, never a `node --test`
 * file). Every `@ts-expect-error` pins an illegal promotion state the ADT makes unrepresentable; each sits beside a
 * positive control so the suite cannot pass vacuously. Checked by `tsconfig.json` and `tsconfig.strict.json`.
 */
import type {
  CvssAssessment,
  FindingAssessmentSnapshot,
  FindingChainPromotion,
  RevisionId,
  resolveFindingChainPromotion,
} from '../../src/server/core/dedup/finding-chain-promotion.ts'
import type { StoredFindingId } from '../../src/server/core/ids/finding-id.ts'

type Promotion<K extends FindingChainPromotion['kind']> = Extract<
  FindingChainPromotion,
  { kind: K }
>

declare const rawString: string
declare const promotion: ReturnType<typeof resolveFindingChainPromotion>
declare const findingId: StoredFindingId
declare const revisionId: RevisionId
declare const snapshot: FindingAssessmentSnapshot

// --- Brands: a raw string is neither a StoredFindingId nor a RevisionId, and the two never interchange ---
export const okFindingId: StoredFindingId = promotion.findingId
// @ts-expect-error a raw string is not a minted StoredFindingId
export const rawFindingId: StoredFindingId = rawString
// @ts-expect-error a raw string is not a minted RevisionId
export const rawRevisionId: RevisionId = rawString
// @ts-expect-error a RevisionId never stands in for the canonical StoredFindingId
export const crossedId: StoredFindingId = revisionId

// --- CVSS: score, vector and components are all present or all absent ---
export const okScored: CvssAssessment = {
  kind: 'scored',
  score: 9.9,
  vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
  components: { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'C', C: 'H', I: 'H', A: 'H' },
}
// @ts-expect-error a scored assessment without its metric components is a partial CVSS triple
export const partialCvss: CvssAssessment = { kind: 'scored', score: 9.9, vector: 'CVSS:3.1/AV:N' }
// @ts-expect-error an unscored assessment cannot smuggle a score
export const unscoredWithScore: CvssAssessment = { kind: 'unscored', score: 9.9 }

// --- Snapshot: severity is taken together with the rest of the assessment ---
export const okSnapshot: FindingAssessmentSnapshot = {
  severity: 'critical',
  cvss: { kind: 'unscored' },
  rationale: null,
  evidenceRefs: [],
}
// @ts-expect-error a snapshot without evidence refs is not a whole assessment
export const noRefs: FindingAssessmentSnapshot = {
  severity: 'critical',
  cvss: { kind: 'unscored' },
  rationale: null,
}

// --- Promotion arms ---
export const okUnchanged: Promotion<'unchanged'> = {
  kind: 'unchanged',
  findingId,
  basis: 'status_rank',
  snapshot,
}
export const okRevised: Promotion<'revised'> = {
  kind: 'revised',
  findingId,
  revisionId,
  basis: 'composite_richness',
  snapshot,
}
export const okSuperseded: Promotion<'superseded'> = {
  kind: 'superseded',
  findingId,
  revisionId,
  supersededRevisionId: null,
  basis: 'root_violation_impact',
  snapshot,
}
export const unchangedWithRevision: FindingChainPromotion = {
  kind: 'unchanged',
  findingId,
  // @ts-expect-error an unchanged promotion names no winning revision
  revisionId,
  basis: 'status_rank',
  snapshot,
}
// @ts-expect-error a revision never wins on a shared root violation (that is a supersession)
export const revisedOnRoot: FindingChainPromotion = {
  kind: 'revised',
  findingId,
  revisionId,
  basis: 'root_violation_impact',
  snapshot,
}
// @ts-expect-error a supersession must name the revision it superseded
export const supersededAnon: FindingChainPromotion = {
  kind: 'superseded',
  findingId,
  revisionId,
  basis: 'root_violation_impact',
  snapshot,
}
// @ts-expect-error a supersession only arises from a shared root violation
export const supersededByRichness: FindingChainPromotion = {
  kind: 'superseded',
  findingId,
  revisionId,
  supersededRevisionId: null,
  basis: 'composite_richness',
  snapshot,
}
// @ts-expect-error every promotion carries the winning side's whole snapshot
export const noSnapshot: FindingChainPromotion = {
  kind: 'unchanged',
  findingId,
  basis: 'status_rank',
}

// --- Exhaustiveness: a new arm without a handler is a compile error ---
export function winningRevision(p: FindingChainPromotion): RevisionId | null {
  switch (p.kind) {
    case 'unchanged':
      return null
    case 'revised':
    case 'superseded':
      return p.revisionId
    default: {
      const never: never = p
      return never
    }
  }
}
