/**
 * Tier 3 **Source-Evidenced** store (`source_evidenced_findings`): one advisory row per reviewed question of
 * `(runId, origin, operationKey)` (the caller says which classes ask the same one) for a defect the blind Defense-Attorney argued over source spans the host
 * re-read at the run's pinned intake commit. The review that minted these verdicts is retired: the store stays so an older
 * run's rows remain readable, exportable and dismissible. A row is written ONLY from a branded `SourceEvidencedVerdict`
 * (a structural literal, a Tier 2 `PolicyCorroboratedVerdict` or a Tier 1 `KernelConfirmedVerdict` is a `tsc` error),
 * and nothing in production mints one now. Rows never touch `findings`,
 * `verification_leads` or `policy_corroborated_assessments`, are never wire-proven, never count as confirmed, and never
 * change a CI exit code. Exposed on the `Store` facade.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, eq, sql, type SQL } from 'drizzle-orm'
import { SOURCE_EVIDENCED_EXPORTED_TIER } from '../../../lead.ts'
import type { SourceEvidencedVerdict } from '../../../shared/brands.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { storedOperatorNote } from '../operator-note.ts'
import { sourceEvidencedFindings, verificationLeads } from '../schema.ts'
import {
  SOURCE_EVIDENCED_FINDINGS_TABLE,
  type SourceEvidenceDisposition,
} from '../schema-source-evidence.ts'
import { InvariantError } from '../store-session.ts'
import type { StoreDb } from '../store-session-types.ts'

/** One cited span as persisted: its attested coordinates and digests at the intake commit (no span text). */
export interface StoredSourceSpan {
  readonly spanId: string
  readonly path: string
  readonly startLine: number
  readonly endLine: number
  readonly commitSha: string
  readonly fileSha256: string
  readonly spanSha256: string
}

/** The host-witnessed wire context of a kernel-rejected lead Tier 2 never LLM-reviewed. */
export interface StoredSourceEvidenceWireWitness {
  readonly leadId: string
  readonly kisSnapshotId: string
  readonly admitClass: string
  readonly rejectCode: string
}

/** The persisted facts of a settled verdict. */
interface SourceEvidencedFindingFacts {
  readonly label: 'SOURCE_EVIDENCED_DEFECT'
  readonly vulnClass: string
  readonly vulnerabilityCase: string
  readonly steelmanDefense: string
  readonly guardCheckTrace: string
  readonly missingRuntimeProofReason: string
  readonly intakeCommitSha: string
  readonly packetSha256: string
  readonly citedSpans: readonly StoredSourceSpan[]
}

/** The verdict the retired Tier 3 host gate minted: only its brand (`tier: 'source_evidenced'`, CI exit `0`) is accepted. */
export type SourceEvidencedFindingRecord = SourceEvidencedVerdict<
  SourceEvidencedFindingFacts,
  StoredSourceEvidenceWireWitness
>

/** The reviewed operation and the intake row (`board_messages.id` / `verification_leads.id`) it started from. */
export interface SourceEvidenceSubject {
  readonly sourceLeadRef: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
}

interface StoredSourceEvidencedFindingCore {
  readonly id: string
  readonly runId: string
  readonly sourceLeadRef: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
  readonly vulnClass: string
  readonly tier: 'source_evidenced'
  /** The exported tier token (`src/lead.ts#ExportedTier`): Tier 3 Source-Evidenced, never confirmed. */
  readonly exportedTier: typeof SOURCE_EVIDENCED_EXPORTED_TIER
  readonly wireProven: false
  readonly ciExitPolicy: 0
  readonly label: 'SOURCE_EVIDENCED_DEFECT'
  readonly vulnerabilityCase: string
  readonly steelmanDefense: string
  readonly guardCheckTrace: string
  readonly missingRuntimeProofReason: string
  readonly citedSpans: readonly StoredSourceSpan[]
  readonly intakeCommitSha: string
  readonly packetSha256: string
  readonly reviewerModel: string
  readonly operatorDisposition: SourceEvidenceDisposition
  readonly operatorNote: string | null
  readonly createdAt: number
  readonly updatedAt: number
}

/**
 * What became of the stored lead a row was reviewed from (`source_lead_ref` has no foreign key): still stored,
 * settled by a Tier 1 finding, or deleted by a later close whose newer wire evidence refuted it.
 */
export type WireWitnessLeadStanding =
  | { readonly kind: 'standing' }
  | { readonly kind: 'superseded'; readonly findingId: string }
  | { readonly kind: 'lead_retracted' }

export type StoredSourceEvidencedFinding = StoredSourceEvidencedFindingCore &
  (
    | { readonly intakeSource: 'board_lead'; readonly wireWitness: null }
    | {
        readonly intakeSource: 'explore_wire'
        readonly wireWitness: null
        readonly leadStanding: WireWitnessLeadStanding
      }
    | {
        readonly intakeSource: 'kernel_reject_unreviewed'
        readonly wireWitness: StoredSourceEvidenceWireWitness
        readonly leadStanding: WireWitnessLeadStanding
      }
  )

/** Whether a row still stands: a board lead has no backing `verification_leads` row to lose. */
export const isStandingSourceEvidence = (f: StoredSourceEvidencedFinding): boolean =>
  f.intakeSource === 'board_lead' || f.leadStanding.kind === 'standing'

/** Whether a row still answers its reviewed question: it stands, or the operator settled it by dismissing it. */
export const answersReview = (f: StoredSourceEvidencedFinding): boolean =>
  isStandingSourceEvidence(f) || f.operatorDisposition === 'dismissed'

interface SourceEvidencedFindingsSource {
  readonly db: StoreDb
  transaction<T>(fn: () => T, options: { behavior: 'immediate' }): T
}

type FindingRow = typeof sourceEvidencedFindings.$inferSelect

/** The backing lead's joined columns (`null`: no such lead row, always so for a board lead). */
type BackingLead = Pick<
  typeof verificationLeads.$inferSelect,
  'id' | 'supersededByFindingId'
> | null

function leadStandingOf(lead: BackingLead): WireWitnessLeadStanding {
  if (lead === null) return { kind: 'lead_retracted' }
  const { supersededByFindingId: findingId } = lead
  return findingId === null ? { kind: 'standing' } : { kind: 'superseded', findingId }
}

const spanOf = (s: StoredSourceSpan): StoredSourceSpan => ({
  spanId: s.spanId,
  path: s.path,
  startLine: s.startLine,
  endLine: s.endLine,
  commitSha: s.commitSha,
  fileSha256: s.fileSha256,
  spanSha256: s.spanSha256,
})

const invariant = (code: string, message: string): InvariantError =>
  new InvariantError(`invariant.source_evidenced_${code}`, message)

function parseSpans(row: FindingRow): StoredSourceSpan[] {
  let spans: unknown
  try {
    spans = JSON.parse(row.citedSpansJson)
  } catch (error) {
    throw invariant(
      'json',
      `source_evidenced_findings.cited_spans_json of ${row.id} is not valid JSON: ${(error as Error).message}`,
    )
  }
  if (!Array.isArray(spans) || spans.length === 0)
    throw invariant('spans', `source_evidenced_findings row ${row.id} cites no span.`)
  return spans as StoredSourceSpan[]
}

function malformedIntake(row: FindingRow): never {
  throw invariant('intake', `source_evidenced_findings row ${row.id} has a malformed intake.`)
}

/** Fail closed on any row that is not a Tier 3 Source-Evidenced finding (the CHECK constraints make this unreachable). */
function fromRow(row: FindingRow, lead: BackingLead): StoredSourceEvidencedFinding {
  if (
    row.tier !== 'source_evidenced' ||
    row.ciExitPolicy !== 0 ||
    row.label !== 'SOURCE_EVIDENCED_DEFECT' ||
    (row.operatorDisposition !== 'open' && row.operatorDisposition !== 'dismissed')
  )
    throw invariant('tier', `source_evidenced_findings row ${row.id} is not a Tier 3 finding.`)
  const core: StoredSourceEvidencedFindingCore = {
    id: row.id,
    runId: row.runId,
    sourceLeadRef: row.sourceLeadRef,
    origin: row.origin,
    method: row.method,
    pathTemplate: row.pathTemplate,
    operationKey: row.operationKey,
    vulnClass: row.vulnClass,
    tier: 'source_evidenced',
    exportedTier: SOURCE_EVIDENCED_EXPORTED_TIER,
    wireProven: false,
    ciExitPolicy: 0,
    label: 'SOURCE_EVIDENCED_DEFECT',
    vulnerabilityCase: row.vulnerabilityCase,
    steelmanDefense: row.steelmanDefense,
    guardCheckTrace: row.guardCheckTrace,
    missingRuntimeProofReason: row.missingRuntimeProofReason,
    citedSpans: parseSpans(row),
    intakeCommitSha: row.intakeCommitSha,
    packetSha256: row.packetSha256,
    reviewerModel: row.reviewerModel,
    operatorDisposition: row.operatorDisposition,
    operatorNote: row.operatorNote,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  }
  switch (row.intakeSource) {
    case 'board_lead':
    case 'explore_wire':
      if (row.kisSnapshotId !== null || row.admitClass !== null || row.rejectCode !== null)
        return malformedIntake(row)
      return row.intakeSource === 'board_lead'
        ? { ...core, intakeSource: 'board_lead', wireWitness: null }
        : {
            ...core,
            intakeSource: 'explore_wire',
            wireWitness: null,
            leadStanding: leadStandingOf(lead),
          }
    case 'kernel_reject_unreviewed':
      if (row.kisSnapshotId === null || row.admitClass === null || row.rejectCode === null)
        return malformedIntake(row)
      return {
        ...core,
        intakeSource: 'kernel_reject_unreviewed',
        wireWitness: {
          leadId: row.sourceLeadRef,
          kisSnapshotId: row.kisSnapshotId,
          admitClass: row.admitClass,
          rejectCode: row.rejectCode,
        },
        leadStanding: leadStandingOf(lead),
      }
    default:
      return assertNever(row.intakeSource, 'SourceEvidenceIntakeSource')
  }
}

/** The run's rows matching `filter`, oldest first, each joined to the lead it was reviewed from. */
function findingsWhere(db: StoreDb, runId: string, filter?: SQL): StoredSourceEvidencedFinding[] {
  const t = sourceEvidencedFindings
  const l = verificationLeads
  return db
    .select({ row: t, lead: { id: l.id, supersededByFindingId: l.supersededByFindingId } })
    .from(t)
    .leftJoin(l, and(eq(l.id, t.sourceLeadRef), eq(l.runId, t.runId)))
    .where(and(eq(t.runId, runId), filter))
    .orderBy(asc(t.createdAt), asc(t.id))
    .all()
    .map(({ row, lead }) => fromRow(row, lead))
}

const blank = (value: string): boolean => value.trim().length === 0

/**
 * Idempotent per `(runId, origin, operationKey)` and reviewed question: a replayed close, or a second intake row whose
 * class asks what a stored row already answered, keeps the first reviewed row and returns it unchanged. `conflictsWith`
 * is the caller's pure relation between a stored row's class and this verdict's (the review vocabulary lives in
 * `verify/`, which storage never imports). It is read inside the `IMMEDIATE` transaction, so two concurrent writers
 * cannot both miss each other's row. The same class always conflicts, whatever the caller answers. An open row whose
 * backing lead no longer stands answers nothing: the new verdict replaces it, or it would be dropped behind a row no
 * surface exports. An operator's dismissal is never erased.
 */
export function recordSourceEvidencedFinding(
  source: SourceEvidencedFindingsSource,
  runId: string,
  subject: SourceEvidenceSubject,
  verdict: SourceEvidencedFindingRecord,
  reviewerModel: string,
  conflictsWith: (existingVulnClass: string) => boolean,
): StoredSourceEvidencedFinding {
  if (verdict.citedSpans.length === 0)
    throw invariant('spans', `Source-evidenced verdict on ${subject.operationKey} cites no span.`)
  for (const [field, value] of [
    ['sourceLeadRef', subject.sourceLeadRef],
    ['operationKey', subject.operationKey],
    ['vulnClass', verdict.vulnClass],
    ['reviewerModel', reviewerModel],
  ] as const)
    if (blank(value)) throw invariant('identity', `Source-evidenced ${field} is required.`)
  const witness = verdict.wireWitness
  if (witness !== null && witness.leadId !== subject.sourceLeadRef)
    throw invariant(
      'intake',
      `Wire witness lead ${witness.leadId} is not the reviewed intake row ${subject.sourceLeadRef}.`,
    )
  const t = sourceEvidencedFindings
  const origin = normalizeOrigin(subject.origin)
  return source.transaction(
    () => {
      const stored = findingsWhere(
        source.db,
        runId,
        and(eq(t.origin, origin), eq(t.operationKey, subject.operationKey)),
      )
      const sameClass = stored.filter(r => r.vulnClass === verdict.vulnClass)
      const conflicting = [
        ...sameClass,
        ...stored.filter(r => !sameClass.includes(r) && conflictsWith(r.vulnClass)),
      ]
      const existing = conflicting.find(answersReview)
      if (existing !== undefined) return existing
      for (const { id } of conflicting) source.db.delete(t).where(eq(t.id, id)).run()
      const now = Date.now()
      const id = randomUUID()
      source.db
        .insert(t)
        .values({
          id,
          runId,
          intakeSource: verdict.intakeSource,
          sourceLeadRef: subject.sourceLeadRef,
          kisSnapshotId: witness?.kisSnapshotId ?? null,
          admitClass: witness?.admitClass ?? null,
          rejectCode: witness?.rejectCode ?? null,
          origin,
          method: subject.method.toUpperCase(),
          pathTemplate: subject.pathTemplate,
          operationKey: subject.operationKey,
          vulnClass: verdict.vulnClass,
          tier: verdict.tier,
          ciExitPolicy: verdict.ciExitPolicy,
          label: verdict.label,
          vulnerabilityCase: verdict.vulnerabilityCase,
          steelmanDefense: verdict.steelmanDefense,
          guardCheckTrace: verdict.guardCheckTrace,
          missingRuntimeProofReason: verdict.missingRuntimeProofReason,
          citedSpansJson: JSON.stringify(verdict.citedSpans.map(spanOf)),
          intakeCommitSha: verdict.intakeCommitSha,
          packetSha256: verdict.packetSha256,
          reviewerModel,
          operatorDisposition: 'open',
          createdAt: now,
          updatedAt: now,
        })
        .run()
      const [row] = findingsWhere(source.db, runId, eq(t.id, id))
      if (!row)
        throw invariant(
          'write',
          `Source-evidenced verdict on ${subject.operationKey} was not persisted.`,
        )
      return row
    },
    { behavior: 'immediate' },
  )
}

export class SourceEvidencedFindingsRepository {
  private readonly source: SourceEvidencedFindingsSource

  constructor(source: SourceEvidencedFindingsSource) {
    this.source = source
  }

  /**
   * Every reviewed Tier 3 row of a run, oldest first. A read-only snapshot last opened by a kovo that predates the
   * table (`verifyStoreSchema` `read_only_snapshot`) never recorded one: it lists as empty, never as a SQL fault.
   */
  listSourceEvidencedFindingsForRun(runId: string): StoredSourceEvidencedFinding[] {
    if (!this.tablePresent()) return []
    return findingsWhere(this.source.db, runId)
  }

  /** Operator triage: dismiss one reviewed row (Tier 3 has no wire proof to re-verify, so dismissal is the only move). */
  dismissSourceEvidencedFinding(
    runId: string,
    findingId: string,
    note: string | null,
  ): StoredSourceEvidencedFinding {
    const t = sourceEvidencedFindings
    this.source.db
      .update(t)
      .set({
        operatorDisposition: 'dismissed',
        operatorNote: storedOperatorNote(note, `Source-evidenced finding ${findingId}`),
        updatedAt: Date.now(),
      })
      .where(and(eq(t.runId, runId), eq(t.id, findingId)))
      .run()
    const [row] = findingsWhere(this.source.db, runId, eq(t.id, findingId))
    if (!row) throw invariant('missing', `Source-evidenced finding ${findingId} not found.`)
    return row
  }

  private tablePresent(): boolean {
    const rows = this.source.db.all<{ present: number }>(
      sql`SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = ${SOURCE_EVIDENCED_FINDINGS_TABLE}`,
    )
    return rows.length > 0
  }
}
