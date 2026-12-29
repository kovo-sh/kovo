/**
 * The leads of a run that a reviewer reported and that still stand: the one selection behind every user-facing export of
 * them, and the counts the run timeline records for a saved report.
 */
import { eq, sql } from 'drizzle-orm'
import { reports } from '../schema.ts'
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
