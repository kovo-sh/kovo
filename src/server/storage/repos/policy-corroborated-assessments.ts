/**
 * c111 Tier 2 **Judged** store: one advisory row per `(runId, leadId)` for an open Tier 3 lead the single blind
 * Defense-Attorney corroborated over host-attested source spans. Rows are written ONLY from a `judged` assessment the
 * Tier 2 host gate minted (the input is the branded `PolicyCorroboratedVerdict`, so a structural `{ tier: 'judged' }`
 * literal or a stored Tier 3 row is a `tsc` error), never touch `findings` or `verification_leads`, never
 * count as confirmed, and never change a CI exit code. Exposed on the `Store` facade.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, eq, sql, type SQL } from 'drizzle-orm'
import { z } from 'zod'
import { LIVE_VERIFIED_EXPORTED_TIER, normalizeLegacyExportedTier } from '../../../lead.ts'
import type { PolicyCorroboratedVerdict } from '../../../shared/brands.ts'
import {
  cvssV31Severity,
  type CvssV31Severity,
  type EffectDataClass,
} from '../../../shared/cvss-v31.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { policyCorroboratedAssessments, verificationLeads } from '../schema.ts'
import { POLICY_CORROBORATED_TIER_COLUMNS } from '../store-facade-migrations-core.ts'
import { InvariantError } from '../store-session.ts'
import type { StoreDb } from '../store-session-types.ts'

/** One cited span as persisted: its attested coordinates and digests (the span text itself is not stored). */
const storedCitedSpanSchema = z.object({
  spanId: z.string().min(1),
  path: z.string().min(1),
  startLine: z.number().int().positive(),
  endLine: z.number().int().positive(),
  commitSha: z.string().min(1),
  fileSha256: z.string().min(1),
  spanSha256: z.string().min(1),
})
export type StoredCitedSpan = Readonly<z.infer<typeof storedCitedSpanSchema>>

/** A judged assessment always cites source: an empty list is a `tsc` error, and a stored one fails its read. */
export type NonEmptyCitedSpans = readonly [StoredCitedSpan, ...StoredCitedSpan[]]
const storedCitedSpansSchema = z.tuple([storedCitedSpanSchema], storedCitedSpanSchema)

/** The persisted facts of a judged assessment (a structural subset of `verify/policy-corroboration/verdict.ts`). */
interface JudgedAssessmentRecordFacts {
  readonly label: 'EXPLICIT_RESTRICTION_VIOLATED'
  readonly reasoning: string
  readonly citedSpans: NonEmptyCitedSpans
  readonly packetSha256: string
  /** The defect class verified against the cited source (absent: none was). */
  readonly verifiedCitedDefectClass?: string
}

/** The judged assessment the Tier 2 host gate minted: only its brand (`tier: 'judged'`, CI exit `0`) is accepted. */
export type JudgedAssessmentRecord = PolicyCorroboratedVerdict<JudgedAssessmentRecordFacts>

/** The host's CVSS v3.1 grade of a judged row (`verify/cvss-v31.ts#deriveTier2VerifiedCvss31`), never the reviewer's.
 * Its data class is the one the host attested against the cited spans. */
export interface AssessmentGrade {
  readonly score: number
  readonly vector: string
  readonly severity: CvssV31Severity
  readonly effectDataClass: EffectDataClass
}

const storedGradeSchema = z
  .object({
    effectDataClass: z.enum(['sensitive', 'metadata']),
    cvssScore: z.number().min(0).max(10),
    cvssVector: z.string().startsWith('CVSS:3.1/'),
    calibratedSeverity: z.enum(['critical', 'high', 'medium', 'low', 'informational']),
  })
  .refine(g => g.calibratedSeverity === cvssV31Severity(g.cvssScore), 'the band is not the score')
/** Advisory impact of a judged row as persisted: it blocks no CI and confirms nothing. */
export type StoredAssessmentGrade = Readonly<z.infer<typeof storedGradeSchema>>

/** The open Tier 3 lead a judged assessment corroborates. */
export interface CorroboratedLeadRef {
  readonly id: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
}

/**
 * What became of the lead an assessment corroborates (`lead_id` has no foreign key): still stored, settled by a Tier 1
 * finding, or deleted by a later close whose newer wire evidence refuted it. Only a `standing` assessment is exported.
 */
export type AssessmentStanding =
  | { readonly kind: 'standing'; readonly vulnClass: string }
  | { readonly kind: 'superseded'; readonly vulnClass: string; readonly findingId: string }
  | { readonly kind: 'lead_retracted' }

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
  /** What the reviewer argued; a row from before confidence levels holds the defense it weighed. */
  readonly reasoning: string
  readonly citedSpans: NonEmptyCitedSpans
  readonly packetSha256: string
  /** `null`: its class has no calibrated profile, or the row was recorded before grades were. */
  readonly grade: StoredAssessmentGrade | null
  /** The defect class its cited source was verified to show; `null`: none was, or the row predates it, so the lead's class stands. */
  readonly verifiedCitedDefectClass: string | null
  readonly createdAt: number
  readonly standing: AssessmentStanding
}

/** An assessment whose backing lead still stands, so it always carries that lead's `vulnClass`: the only exported kind. */
export interface StandingPolicyCorroboratedAssessment extends StoredPolicyCorroboratedAssessment {
  readonly standing: Extract<AssessmentStanding, { kind: 'standing' }>
}

export const isStandingAssessment = (
  a: StoredPolicyCorroboratedAssessment,
): a is StandingPolicyCorroboratedAssessment => a.standing.kind === 'standing'

interface PolicyCorroboratedSource {
  readonly db: StoreDb
  transaction<T>(fn: () => T, options: { behavior: 'immediate' }): T
}

type AssessmentRow = typeof policyCorroboratedAssessments.$inferSelect

/** The backing lead's joined columns (`null`: no such lead row). */
type BackingLead = Pick<
  typeof verificationLeads.$inferSelect,
  'vulnClass' | 'supersededByFindingId'
> | null

function standingOf(lead: BackingLead): AssessmentStanding {
  if (lead === null) return { kind: 'lead_retracted' }
  const { vulnClass, supersededByFindingId: findingId } = lead
  return findingId === null
    ? { kind: 'standing', vulnClass }
    : { kind: 'superseded', vulnClass, findingId }
}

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
  recordedToken: LazyColumns['exported_tier'],
): typeof LIVE_VERIFIED_EXPORTED_TIER {
  const token = recordedToken ?? PRE_COLUMN_TIER_TOKEN
  const normalized = normalizeLegacyExportedTier(String(token))
  if (normalized.kind === 'exported_tier' && normalized.tier === LIVE_VERIFIED_EXPORTED_TIER)
    return normalized.tier
  throw new InvariantError(
    'invariant.policy_corroborated_exported_tier',
    `policy_corroborated_assessments row ${id} records exported tier ${JSON.stringify(token)}, not Tier 2.`,
  )
}

/** What a row's lazy columns hold (`POLICY_CORROBORATED_TIER_COLUMNS`); a column the store lacks reads `null`. */
type LazyColumns = Readonly<
  Record<(typeof POLICY_CORROBORATED_TIER_COLUMNS)[number][0], string | number | null>
>

/** The row's grade; a partial one, or a band its score does not have, fails closed. */
function gradeOf(id: string, lazy: LazyColumns): StoredAssessmentGrade | null {
  const recorded = {
    effectDataClass: lazy.effect_data_class,
    cvssScore: lazy.cvss_score,
    cvssVector: lazy.cvss_vector,
    calibratedSeverity: lazy.calibrated_severity,
  }
  if (Object.values(recorded).every(v => v === null)) return null
  const grade = storedGradeSchema.safeParse(recorded)
  if (grade.success) return grade.data
  throw new InvariantError(
    'invariant.policy_corroborated_grade',
    `policy_corroborated_assessments row ${id} records no whole CVSS grade: ${z.prettifyError(grade.error)}`,
  )
}

/** The row's verified defect class (`null`: none recorded); anything but a name fails closed. */
function citedDefectClassOf(id: string, lazy: LazyColumns): string | null {
  const recorded = lazy.verified_cited_defect_class
  if (recorded === null || (typeof recorded === 'string' && recorded !== '')) return recorded
  throw new InvariantError(
    'invariant.policy_corroborated_defect_class',
    `policy_corroborated_assessments row ${id} records no defect class name: ${JSON.stringify(recorded)}`,
  )
}

/** The row's cited spans; unparsable JSON, an empty list or an incomplete span fails closed. */
function citedSpansOf(row: AssessmentRow): NonEmptyCitedSpans {
  let parsed: unknown
  try {
    parsed = JSON.parse(row.citedSpansJson)
  } catch (error) {
    throw new InvariantError(
      'invariant.policy_corroborated_json',
      `policy_corroborated_assessments.cited_spans_json of ${row.id} is not valid JSON: ${(error as Error).message}`,
    )
  }
  const spans = storedCitedSpansSchema.safeParse(parsed)
  if (spans.success) return spans.data
  throw new InvariantError(
    'invariant.policy_corroborated_spans',
    `policy_corroborated_assessments.cited_spans_json of ${row.id} is not a non-empty list of cited spans: ` +
      z.prettifyError(spans.error),
  )
}

/** Fail closed on any row that is not a Tier 2 Judged assessment (the CHECK constraints make this unreachable). */
function fromRow(
  row: AssessmentRow,
  lead: BackingLead,
  lazy: LazyColumns,
): StoredPolicyCorroboratedAssessment {
  if (row.ciExitPolicy !== 0 || row.label !== 'EXPLICIT_RESTRICTION_VIOLATED')
    throw new InvariantError(
      'invariant.policy_corroborated_tier',
      `policy_corroborated_assessments row ${row.id} is not a Tier 2 Judged assessment.`,
    )
  return {
    id: row.id,
    runId: row.runId,
    leadId: row.leadId,
    origin: row.origin,
    method: row.method,
    pathTemplate: row.pathTemplate,
    operationKey: row.operationKey,
    tier: 'judged',
    exportedTier: exportedTierOf(row.id, lazy.exported_tier),
    ciExitPolicy: 0,
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    reasoning: row.reasoning,
    citedSpans: citedSpansOf(row),
    packetSha256: row.packetSha256,
    grade: gradeOf(row.id, lazy),
    verifiedCitedDefectClass: citedDefectClassOf(row.id, lazy),
    createdAt: row.createdAt,
    standing: standingOf(lead),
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
    /** `null`: no calibrated profile speaks for the lead's class. */
    grade: AssessmentGrade | null,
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
            reasoning: assessment.reasoning,
            citedSpansJson: JSON.stringify(assessment.citedSpans.map(citedSpanOf)),
            packetSha256: assessment.packetSha256,
            ciExitPolicy: assessment.ciExitPolicy,
            createdAt: Date.now(),
          })
          .onConflictDoNothing({ target: [t.runId, t.leadId] })
          .run()
        // A conflicting (replayed) insert wrote no row under this id, so the first row keeps its own token and grade.
        this.source.db.run(
          sql`UPDATE policy_corroborated_assessments SET exported_tier = ${LIVE_VERIFIED_EXPORTED_TIER},
            effect_data_class = ${grade?.effectDataClass ?? null}, cvss_score = ${grade?.score ?? null},
            cvss_vector = ${grade?.vector ?? null}, calibrated_severity = ${grade?.severity ?? null},
            verified_cited_defect_class = ${assessment.verifiedCitedDefectClass ?? null}
            WHERE id = ${id}`,
        )
        const [stored] = this.assessmentsWhere(runId, eq(t.leadId, lead.id))
        if (!stored)
          throw new InvariantError(
            'invariant.policy_corroborated_write',
            `Judged assessment for lead ${lead.id} was not persisted.`,
          )
        return stored
      },
      { behavior: 'immediate' },
    )
  }

  /** Drop the row of a verdict that no longer counts, so a later one on the lead is stored whole. */
  withdrawPolicyCorroboratedAssessment(runId: string, leadId: string): void {
    const t = policyCorroboratedAssessments
    this.source.transaction(
      () =>
        void this.source.db
          .delete(t)
          .where(and(eq(t.runId, runId), eq(t.leadId, leadId)))
          .run(),
      { behavior: 'immediate' },
    )
  }

  listPolicyCorroboratedAssessmentsForRun(runId: string): StoredPolicyCorroboratedAssessment[] {
    return this.assessmentsWhere(runId)
  }

  /** The run's rows matching `filter`, oldest first, each joined to its backing lead. */
  private assessmentsWhere(runId: string, filter?: SQL): StoredPolicyCorroboratedAssessment[] {
    const t = policyCorroboratedAssessments
    const l = verificationLeads
    const lazy = this.lazyColumnsOf(runId)
    return this.source.db
      .select({
        row: t,
        lead: { vulnClass: l.vulnClass, supersededByFindingId: l.supersededByFindingId },
      })
      .from(t)
      .leftJoin(l, and(eq(l.id, t.leadId), eq(l.runId, t.runId)))
      .where(and(eq(t.runId, runId), filter))
      .orderBy(asc(t.createdAt), asc(t.id))
      .all()
      .map(({ row, lead }) => fromRow(row, lead, lazy.get(row.id)!))
  }

  /** Lazy columns by row id; a pre-upgrade `read_only_snapshot` may lack any of them. */
  private lazyColumnsOf(runId: string): ReadonlyMap<string, LazyColumns> {
    const { db } = this.source
    const present = new Set(
      db
        .all<{ name: string }>(
          sql`SELECT name FROM pragma_table_info('policy_corroborated_assessments')`,
        )
        .map(c => c.name),
    )
    const columns = POLICY_CORROBORATED_TIER_COLUMNS.map(([name]) =>
      sql.raw(present.has(name) ? name : `NULL AS ${name}`),
    )
    const rows = db.all<LazyColumns & { readonly id: string }>(
      sql`SELECT id, ${sql.join(columns, sql`, `)} FROM policy_corroborated_assessments WHERE run_id = ${runId}`,
    )
    return new Map(rows.map(r => [r.id, r]))
  }
}
