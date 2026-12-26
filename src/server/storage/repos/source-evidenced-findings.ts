/**
 * Tier 3 **Source-Evidenced** store (`source_evidenced_findings`): one advisory row per reviewed question of
 * `(runId, origin, operationKey)` (the caller says which classes ask the same one) for a defect the blind Defense-Attorney argued over source spans the host
 * re-read at the run's pinned intake commit. Rows are written ONLY from a branded `SourceEvidencedVerdict` (minted by
 * `verify/policy-corroboration/tier3-verdict-mint.ts#settleSourceEvidencedVerdict`, so a structural literal, a Tier 2
 * `PolicyCorroboratedVerdict` or a Tier 1 `KernelConfirmedVerdict` is a `tsc` error), never touch `findings`,
 * `verification_leads` or `policy_corroborated_assessments`, are never wire-proven, never count as confirmed, and never
 * change a CI exit code. Exposed on the `Store` facade.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, eq, sql } from 'drizzle-orm'
import { SOURCE_EVIDENCED_EXPORTED_TIER } from '../../../lead.ts'
import type { SourceEvidencedVerdict } from '../../../shared/brands.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { storedOperatorNote } from '../operator-note.ts'
import { sourceEvidencedFindings } from '../schema.ts'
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

/** The persisted facts of a settled verdict (a structural subset of `verify/policy-corroboration/tier3-verdict-mint.ts`). */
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

/** The verdict the Tier 3 host gate minted: only its brand (`tier: 'source_evidenced'`, CI exit `0`) is accepted. */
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

export type StoredSourceEvidencedFinding = StoredSourceEvidencedFindingCore &
  (
    | { readonly intakeSource: 'board_lead' | 'explore_wire'; readonly wireWitness: null }
    | {
        readonly intakeSource: 'kernel_reject_unreviewed'
        readonly wireWitness: StoredSourceEvidenceWireWitness
      }
  )

interface SourceEvidencedFindingsSource {
  readonly db: StoreDb
  transaction<T>(fn: () => T, options: { behavior: 'immediate' }): T
}

type FindingRow = typeof sourceEvidencedFindings.$inferSelect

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
function fromRow(row: FindingRow): StoredSourceEvidencedFinding {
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
      return { ...core, intakeSource: row.intakeSource, wireWitness: null }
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
      }
    default:
      return assertNever(row.intakeSource, 'SourceEvidenceIntakeSource')
  }
}

const blank = (value: string): boolean => value.trim().length === 0

/**
 * Idempotent per `(runId, origin, operationKey)` and reviewed question: a replayed close, or a second intake row whose
 * class asks what a stored row already answered, keeps the first reviewed row and returns it unchanged. `conflictsWith`
 * is the caller's pure relation between a stored row's class and this verdict's (the review vocabulary lives in
 * `verify/`, which storage never imports). It is read inside the `IMMEDIATE` transaction, so two concurrent writers
 * cannot both miss each other's row. The same class always conflicts, whatever the caller answers.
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
      const stored = source.db
        .select()
        .from(t)
        .where(
          and(eq(t.runId, runId), eq(t.origin, origin), eq(t.operationKey, subject.operationKey)),
        )
        .orderBy(asc(t.createdAt), asc(t.id))
        .all()
      const existing =
        stored.find(r => r.vulnClass === verdict.vulnClass) ??
        stored.find(r => conflictsWith(r.vulnClass))
      if (existing !== undefined) return fromRow(existing)
      const now = Date.now()
      const row = source.db
        .insert(t)
        .values({
          id: randomUUID(),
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
        .returning()
        .get()
      if (!row)
        throw invariant(
          'write',
          `Source-evidenced verdict on ${subject.operationKey} was not persisted.`,
        )
      return fromRow(row)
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
    const t = sourceEvidencedFindings
    return this.source.db
      .select()
      .from(t)
      .where(eq(t.runId, runId))
      .orderBy(asc(t.createdAt), asc(t.id))
      .all()
      .map(fromRow)
  }

  /** Operator triage: dismiss one reviewed row (Tier 3 has no wire proof to re-verify, so dismissal is the only move). */
  dismissSourceEvidencedFinding(
    runId: string,
    findingId: string,
    note: string | null,
  ): StoredSourceEvidencedFinding {
    const t = sourceEvidencedFindings
    const row = this.source.db
      .update(t)
      .set({
        operatorDisposition: 'dismissed',
        operatorNote: storedOperatorNote(note, `Source-evidenced finding ${findingId}`),
        updatedAt: Date.now(),
      })
      .where(and(eq(t.runId, runId), eq(t.id, findingId)))
      .returning()
      .get()
    if (!row) throw invariant('missing', `Source-evidenced finding ${findingId} not found.`)
    return fromRow(row)
  }

  private tablePresent(): boolean {
    const rows = this.source.db.all<{ present: number }>(
      sql`SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = ${SOURCE_EVIDENCED_FINDINGS_TABLE}`,
    )
    return rows.length > 0
  }
}
