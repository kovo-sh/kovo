/**
 * The leads of a run that a reviewer reported and that still stand: the one selection behind every user-facing export of
 * them, and the counts the run timeline records for a saved report.
 */
import { and, eq, isNull, sql } from 'drizzle-orm'
import { policyCorroboratedAssessments, reports, verificationLeads } from '../schema.ts'
import type { StoreDb } from '../store-session.ts'
import {
  isStandingAssessment,
  type StandingPolicyCorroboratedAssessment,
  type StoredPolicyCorroboratedAssessment,
} from './policy-corroborated-assessments.ts'
import {
  isStandingSourceEvidence,
  type StoredSourceEvidencedFinding,
} from './source-evidenced-findings.ts'

/** The two stores a review writes to (the `Store` facade). */
export interface ReviewedLeadStores {
  listPolicyCorroboratedAssessmentsForRun(runId: string): StoredPolicyCorroboratedAssessment[]
  listSourceEvidencedFindingsForRun(runId: string): StoredSourceEvidencedFinding[]
}

/** `sourceEvidenced` still holds the rows the operator dismissed; `openSourceEvidence` leaves them out. */
export function standingReviewedLeads(
  stores: ReviewedLeadStores,
  runId: string,
  inScope: (origin: string) => boolean,
): {
  readonly judged: StandingPolicyCorroboratedAssessment[]
  readonly sourceEvidenced: StoredSourceEvidencedFinding[]
} {
  return {
    judged: stores
      .listPolicyCorroboratedAssessmentsForRun(runId)
      .filter(isStandingAssessment)
      .filter(a => inScope(a.origin)),
    sourceEvidenced: stores
      .listSourceEvidencedFindingsForRun(runId)
      .filter(f => isStandingSourceEvidence(f) && inScope(f.origin)),
  }
}

export const openSourceEvidence = (
  rows: readonly StoredSourceEvidencedFinding[],
): StoredSourceEvidencedFinding[] => rows.filter(f => f.operatorDisposition === 'open')

/** What a saved report holds, and the reviewed leads its exports list apart from the findings. */
export function savedReportCounts(
  stores: ReviewedLeadStores & { readonly db: StoreDb },
  runId: string,
  reportId: string,
  inScope: (origin: string) => boolean,
): { readonly findingCount: number; readonly reviewedLeadCount: number } {
  const row = stores.db
    .select({ findings: sql<number | null>`json_array_length(${reports.body}, '$.findings')` })
    .from(reports)
    .where(eq(reports.id, reportId))
    .get()
  if (row === undefined || row.findings === null)
    throw new Error('The saved report has no findings list.')
  const { judged, sourceEvidenced } = standingReviewedLeads(stores, runId, inScope)
  return {
    findingCount: Number(row.findings),
    reviewedLeadCount: judged.length + openSourceEvidence(sourceEvidenced).length,
  }
}

/** How many Tier 2 rows of each run still stand (`isStandingAssessment` in SQL); a run without one is not in the map. */
export function liveVerifiedCountsByRun(db: StoreDb): ReadonlyMap<string, number> {
  const a = policyCorroboratedAssessments
  const l = verificationLeads
  const rows = db
    .select({ runId: a.runId, count: sql<number>`count(*)` })
    .from(a)
    .innerJoin(l, and(eq(l.id, a.leadId), eq(l.runId, a.runId)))
    .where(isNull(l.supersededByFindingId))
    .groupBy(a.runId)
    .all()
  return new Map(rows.map(r => [r.runId, Number(r.count)]))
}
