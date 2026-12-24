/**
 * c111 Tier 2 **Judged** store: one advisory row per `(runId, leadId)` for an open Tier 3 lead the single blind
 * Defense-Attorney corroborated over host-attested source spans. Rows are written ONLY from a `judged` assessment the
 * Tier 2 host gate minted (the input is the branded `PolicyCorroboratedVerdict`, so a structural `{ tier: 'judged' }`
 * literal or a Tier 3 `SourceEvidencedVerdict` is a `tsc` error), never touch `findings` or `verification_leads`, never
 * count as confirmed, and never change a CI exit code. Exposed on the `Store` facade.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, eq, sql } from 'drizzle-orm'
import { LIVE_VERIFIED_EXPORTED_TIER, normalizeLegacyExportedTier } from '../../../lead.ts'
import type { PolicyCorroboratedVerdict } from '../../../shared/brands.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { policyCorroboratedAssessments } from '../schema.ts'
import { InvariantError } from '../store-session.ts'
import type { StoreDb } from '../store-session-types.ts'

/** One cited span as persisted: its attested coordinates and digests (the span text itself is not stored). */
export interface StoredCitedSpan {
  readonly spanId: string
  readonly path: string
  readonly startLine: number
  readonly endLine: number
  readonly commitSha: string
  readonly fileSha256: string
  readonly spanSha256: string
}

/** The persisted facts of a judged assessment (a structural subset of `verify/policy-corroboration/verdict.ts`). */
interface JudgedAssessmentRecordFacts {
  readonly label: 'EXPLICIT_RESTRICTION_VIOLATED'
  readonly steelmanDefense: string
  readonly citedSpans: readonly StoredCitedSpan[]
  readonly packetSha256: string
}

/** The judged assessment the Tier 2 host gate minted: only its brand (`tier: 'judged'`, CI exit `0`) is accepted. */
export type JudgedAssessmentRecord = PolicyCorroboratedVerdict<JudgedAssessmentRecordFacts>

/** The open Tier 3 lead a judged assessment corroborates. */
export interface CorroboratedLeadRef {
  readonly id: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
}

export interface StoredPolicyCorroboratedAssessment {
  readonly id: string
  readonly runId: string
  readonly leadId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
  readonly tier: 'judged'
  /** The exported tier token (`src/lead.ts#ExportedTier`): Judged rows export as Tier 2, never confirmed. */
  readonly exportedTier: typeof LIVE_VERIFIED_EXPORTED_TIER
  readonly ciExitPolicy: 0
  readonly label: 'EXPLICIT_RESTRICTION_VIOLATED'
  readonly steelmanDefense: string
  readonly citedSpans: readonly StoredCitedSpan[]
  readonly packetSha256: string
  readonly createdAt: number
}

interface PolicyCorroboratedSource {
  readonly db: StoreDb
  transaction<T>(fn: () => T, options: { behavior: 'immediate' }): T
}

type AssessmentRow = typeof policyCorroboratedAssessments.$inferSelect

const citedSpanOf = (s: StoredCitedSpan): StoredCitedSpan => ({
  spanId: s.spanId,
  path: s.path,
  startLine: s.startLine,
  endLine: s.endLine,
  commitSha: s.commitSha,
  fileSha256: s.fileSha256,
  spanSha256: s.spanSha256,
})

/** The token every row was exported under before `exported_tier` was recorded beside it. */
const PRE_COLUMN_TIER_TOKEN = 'tier_1_5_judged'

/** The row's exported tier from its recorded token (`null`: none recorded); any other tier fails closed. */
function exportedTierOf(
  id: string,
  recordedToken: string | null,
): typeof LIVE_VERIFIED_EXPORTED_TIER {
  const token = recordedToken ?? PRE_COLUMN_TIER_TOKEN
  const normalized = normalizeLegacyExportedTier(token)
  if (normalized.kind === 'exported_tier' && normalized.tier === LIVE_VERIFIED_EXPORTED_TIER)
    return normalized.tier
  throw new InvariantError(
    'invariant.policy_corroborated_exported_tier',
    `policy_corroborated_assessments row ${id} records exported tier ${JSON.stringify(token)}, not Tier 2.`,
  )
}

/** Fail closed on any row that is not a Tier 2 Judged assessment (the CHECK constraints make this unreachable). */
function fromRow(
  row: AssessmentRow,
  recordedToken: string | null,
): StoredPolicyCorroboratedAssessment {
  if (row.ciExitPolicy !== 0 || row.label !== 'EXPLICIT_RESTRICTION_VIOLATED')
    throw new InvariantError(
      'invariant.policy_corroborated_tier',
      `policy_corroborated_assessments row ${row.id} is not a Tier 2 Judged assessment.`,
    )
  let citedSpans: StoredCitedSpan[]
  try {
    citedSpans = JSON.parse(row.citedSpansJson) as StoredCitedSpan[]
  } catch (error) {
    throw new InvariantError(
      'invariant.policy_corroborated_json',
      `policy_corroborated_assessments.cited_spans_json of ${row.id} is not valid JSON: ${(error as Error).message}`,
    )
  }
  return {
    id: row.id,
    runId: row.runId,
    leadId: row.leadId,
    origin: row.origin,
    method: row.method,
    pathTemplate: row.pathTemplate,
    operationKey: row.operationKey,
    tier: 'judged',
    exportedTier: exportedTierOf(row.id, recordedToken),
    ciExitPolicy: 0,
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    steelmanDefense: row.steelmanDefense,
    citedSpans,
    packetSha256: row.packetSha256,
    createdAt: row.createdAt,
  }
}

export class PolicyCorroboratedAssessmentsRepository {
  private readonly source: PolicyCorroboratedSource

  constructor(source: PolicyCorroboratedSource) {
    this.source = source
  }

  /** Idempotent per `(runId, leadId)`: a replayed close keeps the first judged row and returns it unchanged. */
  recordPolicyCorroboratedAssessment(
    runId: string,
    lead: CorroboratedLeadRef,
    assessment: JudgedAssessmentRecord,
  ): StoredPolicyCorroboratedAssessment {
    if (assessment.citedSpans.length === 0)
      throw new InvariantError(
        'invariant.policy_corroborated_spans',
        `Judged assessment for lead ${lead.id} cites no span.`,
      )
    const t = policyCorroboratedAssessments
    const id = randomUUID()
    return this.source.transaction(
      () => {
        this.source.db
          .insert(t)
          .values({
            id,
            runId,
            leadId: lead.id,
            origin: normalizeOrigin(lead.origin),
            method: lead.method.toUpperCase(),
            pathTemplate: lead.pathTemplate,
            operationKey: lead.operationKey,
            label: assessment.label,
            steelmanDefense: assessment.steelmanDefense,
            citedSpansJson: JSON.stringify(assessment.citedSpans.map(citedSpanOf)),
            packetSha256: assessment.packetSha256,
            ciExitPolicy: assessment.ciExitPolicy,
            createdAt: Date.now(),
          })
          .onConflictDoNothing({ target: [t.runId, t.leadId] })
          .run()
        // A conflicting (replayed) insert wrote no row under this id, so the first row keeps its own token.
        this.source.db.run(
          sql`UPDATE policy_corroborated_assessments SET exported_tier = ${LIVE_VERIFIED_EXPORTED_TIER} WHERE id = ${id}`,
        )
        const row = this.source.db
          .select()
          .from(t)
          .where(and(eq(t.runId, runId), eq(t.leadId, lead.id)))
          .get()
        if (!row)
          throw new InvariantError(
            'invariant.policy_corroborated_write',
            `Judged assessment for lead ${lead.id} was not persisted.`,
          )
        return fromRow(row, this.recordedTierTokens(runId).get(row.id) ?? null)
      },
      { behavior: 'immediate' },
    )
  }

  listPolicyCorroboratedAssessmentsForRun(runId: string): StoredPolicyCorroboratedAssessment[] {
    const t = policyCorroboratedAssessments
    const tokens = this.recordedTierTokens(runId)
    return this.source.db
      .select()
      .from(t)
      .where(eq(t.runId, runId))
      .orderBy(asc(t.createdAt), asc(t.id))
      .all()
      .map(row => fromRow(row, tokens.get(row.id) ?? null))
  }

  /** Recorded tier tokens by row id; a pre-upgrade `read_only_snapshot` lacks the column and records none. */
  private recordedTierTokens(runId: string): ReadonlyMap<string, string | null> {
    const column = this.source.db.all<{ present: number }>(
      sql`SELECT 1 AS present FROM pragma_table_info('policy_corroborated_assessments') WHERE name = 'exported_tier'`,
    )
    if (column.length === 0) return new Map()
    const rows = this.source.db.all<{ id: string; token: string | null }>(
      sql`SELECT id, exported_tier AS token FROM policy_corroborated_assessments WHERE run_id = ${runId}`,
    )
    return new Map(rows.map(r => [r.id, r.token]))
  }
}
