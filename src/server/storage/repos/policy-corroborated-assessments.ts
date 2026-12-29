/**
 * c111 Tier 2 **Judged** store: one advisory row per `(runId, leadId)` for an open Tier 3 lead the single blind
 * Defense-Attorney corroborated over host-attested source spans. Rows are written ONLY from a `judged` assessment the
 * Tier 2 host gate minted (the input is the branded `PolicyCorroboratedVerdict`, so a structural `{ tier: 'judged' }`
 * literal or a Tier 3 `SourceEvidencedVerdict` is a `tsc` error), never touch `findings` or `verification_leads`, never
 * count as confirmed, and never change a CI exit code. Exposed on the `Store` facade.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, eq, sql, type SQL } from 'drizzle-orm'
import { z } from 'zod'
import { LIVE_VERIFIED_EXPORTED_TIER, normalizeLegacyExportedTier } from '../../../lead.ts'
import type { PolicyCorroboratedVerdict } from '../../../shared/brands.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { policyCorroboratedAssessments, verificationLeads } from '../schema.ts'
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
  readonly steelmanDefense: string
  readonly citedSpans: NonEmptyCitedSpans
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
  readonly steelmanDefense: string
  readonly citedSpans: NonEmptyCitedSpans
  readonly packetSha256: string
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
  recordedToken: string | null,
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
    exportedTier: exportedTierOf(row.id, recordedToken),
    ciExitPolicy: 0,
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    steelmanDefense: row.steelmanDefense,
    citedSpans: citedSpansOf(row),
    packetSha256: row.packetSha256,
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

  listPolicyCorroboratedAssessmentsForRun(runId: string): StoredPolicyCorroboratedAssessment[] {
    return this.assessmentsWhere(runId)
  }

  /** The run's rows matching `filter`, oldest first, each joined to its backing lead. */
  private assessmentsWhere(runId: string, filter?: SQL): StoredPolicyCorroboratedAssessment[] {
    const t = policyCorroboratedAssessments
    const l = verificationLeads
    const tokens = this.recordedTierTokens(runId)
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
      .map(({ row, lead }) => fromRow(row, lead, tokens.get(row.id) ?? null))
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
