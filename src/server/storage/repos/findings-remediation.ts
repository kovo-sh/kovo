/**
 * Findings repository, layer 5 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * remediation and follow-up records — retest runs, SAST runs, surface probes, patch proposals +
 * review, and operator triage.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq, sql } from 'drizzle-orm'
import type {
  CallerCompatibility,
  CodeLocation,
  DynamicRetestVerdict,
  PatchProposalStatus,
} from '../../../domain.ts'
import { verificationTiers } from '../../../domain.ts'
import { findingProvenances, findingVerificationClasses } from '../../../report-summary.ts'
import {
  FindingCodec,
  operatorSeverityOverrides,
  operatorTriageStatuses,
  type OperatorSeverityOverride,
  type OperatorTriage,
  type OperatorTriageStatus,
  type RawFindingRow,
  type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import { normalizeFindingSeverityOverride } from '../../../findings-view.ts'
import { redact, redactExactValues, type NamedSecret } from '../../redact.ts'
import { storedOperatorNote } from '../operator-note.ts'
import * as tables from '../schema.ts'
import type { PatchProposal, RetestRun, Run } from '../store-session.ts'
import {
  decodeOptionalRow,
  decodeRow,
  sqlNullable,
  sqlNumber,
  sqlOneOf,
  sqlText,
  type RowCodec,
} from './decode-row.ts'
import { FindingsUpsertRepository } from './findings-upsert.ts'

export interface TriageFindingInput {
  status?: OperatorTriageStatus
  severityOverride?: OperatorSeverityOverride | null
  notes?: string
}

export const patchProposalReviewStatuses = ['approved', 'rejected', 'pending'] as const

export type PatchProposalReviewStatus = (typeof patchProposalReviewStatuses)[number]

export interface PatchProposalReviewInput {
  status: PatchProposalReviewStatus
  reviewNotes?: string
}

const operatorTriageStatusSet = new Set<string>(operatorTriageStatuses)

const operatorSeverityOverrideSet = new Set<string>(operatorSeverityOverrides)

const patchProposalReviewStatusSet = new Set<string>(patchProposalReviewStatuses)

const rawFindingCodec: RowCodec<RawFindingRow> = {
  source: 'findings',
  columns: {
    id: sqlText,
    run_id: sqlText,
    asset_id: sqlText,
    goal_revision: sqlNumber,
    check_id: sqlText,
    case_id: sqlText,
    finding_kind: sqlOneOf(['baseline_check', 'multi_step_chain']),
    replay_spec_id: sqlNullable(sqlText),
    provenance: sqlOneOf(findingProvenances),
    parent_finding_ids: sqlNullable(sqlText),
    verification_class: sqlOneOf(findingVerificationClasses),
    source_origins: sqlText,
    verification_tier: sqlNullable(sqlOneOf(verificationTiers)),
    fingerprint_hash: sqlNullable(sqlText),
    superseded_by_finding_id: sqlNullable(sqlText),
    counterevidence: sqlNullable(sqlText),
    confidence_rationale: sqlNullable(sqlText),
    severity_change_conditions: sqlNullable(sqlText),
    code_locations: sqlNullable(sqlText),
    status: sqlText,
    severity: sqlText,
    cwe: sqlNullable(sqlText),
    origin: sqlText,
    triage_status: sqlText,
    finding: sqlText,
  },
}

function parseStoredFindingObject(findingId: string, raw: string): Record<string, unknown> {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    throw new Error(
      `Finding ${findingId} has unparseable stored JSON; refusing to triage: ${reason}`,
    )
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Finding ${findingId} stored JSON is not an object; refusing to triage.`)
  }
  return parsed as Record<string, unknown>
}

export abstract class FindingsRemediationRepository extends FindingsUpsertRepository {
  recordRetestRun(
    run: Run,
    findingId: string,
    replaySpecId: string,
    verdict: 'reproduced' | 'fixed' | 'inconclusive',
    summary: string,
    evidenceIds: string[],
    exchangeIds: string[],
  ): RetestRun {
    const row = this.session.db
      .insert(tables.retestRuns)
      .values({
        id: randomUUID(),
        projectId: run.projectId,
        runId: run.id,
        findingId,
        replaySpecId,
        scopeRevision: run.scopeRevision,
        verdict,
        summary: redact(summary),
        evidenceIds: [...new Set(evidenceIds)],
        exchangeIds: [...new Set(exchangeIds)],
        createdAt: Date.now(),
      })
      .returning()
      .get()
    this.session.event(run.id, 'retest.complete', `Verify Fix retest verdict: ${verdict}.`, {
      retestId: row.id,
      findingId,
      replaySpecId,
      verdict,
    })
    return row
  }

  // --- v3 Patch Proposals, Open Proof Gaps ---

  savePatchProposal(input: {
    id?: string
    runId: string
    findingId: string
    repo: string
    status: PatchProposalStatus
    callerCompatibility: CallerCompatibility
    diff: string
    codeLocations: CodeLocation[]
    reviewNotes: string
    dynamicRetestVerdict?: DynamicRetestVerdict
    labRevision?: string | null
    compositeVerdict?: string | null
    patchBrokeHopId?: string | null
    secrets?: readonly NamedSecret[]
  }): PatchProposal {
    this.assertTenantRun(input.runId)
    const secrets = input.secrets ?? []
    // Code (diff, snippets) gets exact-value redaction only, so the stored diff stays the verified diff byte-for-byte.
    const cleanDiff = redactExactValues(input.diff, secrets)
    const cleanNotes = redact(input.reviewNotes, secrets)
    const cleanLocations = input.codeLocations.map(loc => ({
      ...loc,
      ...(loc.snippet ? { snippet: redactExactValues(loc.snippet, secrets) } : {}),
      ...(loc.label ? { label: redact(loc.label, secrets) } : {}),
    }))

    return this.session.transaction(
      () => {
        const now = Date.now()
        const existing = input.id
          ? this.session.db
              .select()
              .from(tables.patchProposals)
              .where(
                and(
                  eq(tables.patchProposals.runId, input.runId),
                  eq(tables.patchProposals.id, input.id),
                ),
              )
              .get()
          : undefined

        const saved = existing
          ? this.session.db
              .update(tables.patchProposals)
              .set({
                status: input.status,
                callerCompatibility: input.callerCompatibility,
                diff: cleanDiff,
                codeLocations: cleanLocations,
                reviewNotes: cleanNotes,
                dynamicRetestVerdict: input.dynamicRetestVerdict ?? existing.dynamicRetestVerdict,
                updatedAt: now,
              })
              .where(eq(tables.patchProposals.id, existing.id))
              .returning()
              .get()!
          : this.session.db
              .insert(tables.patchProposals)
              .values({
                id: input.id ?? randomUUID(),
                runId: input.runId,
                findingId: input.findingId,
                repo: redact(input.repo.slice(0, 200)),
                status: input.status,
                callerCompatibility: input.callerCompatibility,
                diff: cleanDiff,
                codeLocations: cleanLocations,
                reviewNotes: cleanNotes,
                dynamicRetestVerdict: input.dynamicRetestVerdict ?? 'skipped',
                createdAt: now,
                updatedAt: now,
              })
              .returning()
              .get()

        this.session.event(
          input.runId,
          'patch.saved',
          `Patch proposal [${saved.status}] for finding ${saved.findingId} (${saved.callerCompatibility}).`,
          {
            patchId: saved.id,
            findingId: saved.findingId,
            repo: saved.repo,
            status: saved.status,
            callerCompatibility: saved.callerCompatibility,
            dynamicRetestVerdict: saved.dynamicRetestVerdict,
            ...(input.labRevision ? { labRevision: redact(input.labRevision, secrets) } : {}),
            ...(input.compositeVerdict ? { compositeVerdict: input.compositeVerdict } : {}),
            ...(input.patchBrokeHopId !== undefined
              ? {
                  patchBrokeHopId: input.patchBrokeHopId
                    ? redact(input.patchBrokeHopId, secrets)
                    : null,
                }
              : {}),
          },
        )
        return saved
      },
      { behavior: 'immediate' },
    )
  }

  listPatchProposals(runId: string, findingId?: string): PatchProposal[] {
    this.assertTenantRun(runId)
    const where = findingId
      ? and(eq(tables.patchProposals.runId, runId), eq(tables.patchProposals.findingId, findingId))
      : eq(tables.patchProposals.runId, runId)
    return this.session.db
      .select()
      .from(tables.patchProposals)
      .where(where)
      .orderBy(desc(tables.patchProposals.updatedAt))
      .all()
  }

  getPatchProposal(runId: string, patchId: string): PatchProposal {
    this.assertTenantRun(runId)
    const row = this.session.db
      .select()
      .from(tables.patchProposals)
      .where(and(eq(tables.patchProposals.runId, runId), eq(tables.patchProposals.id, patchId)))
      .get()
    if (!row) throw new Error('Patch proposal not found.')
    return row
  }

  /**
   * The status the patch checks decided, read from the latest `patch.saved` event: `savePatchProposal` writes it in
   * the same transaction as the row, and operator reviews never write one. The row status is a review-mutable copy.
   */
  private checkedPatchStatus(patch: PatchProposal): unknown {
    const saved = this.session.db
      .select({ status: sql<unknown>`json_extract(${tables.events.detail}, '$.status')` })
      .from(tables.events)
      .where(
        and(
          eq(tables.events.runId, patch.runId),
          eq(tables.events.kind, 'patch.saved'),
          sql`json_extract(${tables.events.detail}, '$.patchId') = ${patch.id}`,
        ),
      )
      .orderBy(desc(tables.events.id))
      .get()
    return saved?.status ?? patch.status
  }

  /**
   * Persist operator approval/rejection and review notes on a patch proposal.
   * Maps `'pending'` to the domain `'draft'` status (a Gate-6 `'withheld'` patch returns to `'withheld'`).
   * An export-blocked patch stays `'export_blocked'` through every review: only a new `savePatchProposal` clears it.
   */
  updatePatchProposalReview(
    proposalId: string,
    input: PatchProposalReviewInput,
    options: { runId?: string } = {},
  ): PatchProposal {
    if (!patchProposalReviewStatusSet.has(input.status)) {
      throw new Error(`Invalid patch proposal review status "${String(input.status)}".`)
    }
    return this.session.transaction(
      () => {
        if (options.runId) this.session.requireRun(options.runId)
        const where = options.runId
          ? and(
              eq(tables.patchProposals.runId, options.runId),
              eq(tables.patchProposals.id, proposalId),
            )
          : eq(tables.patchProposals.id, proposalId)
        const existing = this.session.db.select().from(tables.patchProposals).where(where).get()
        if (!existing) throw new Error('Patch proposal not found.')
        this.session.requireRun(existing.runId)

        // An export-blocked diff holds credential placeholders, not the verified bytes: it can never be approved.
        const checkedStatus = this.checkedPatchStatus(existing)
        const exportBlocked = checkedStatus === 'export_blocked'
        if (exportBlocked && input.status === 'approved') {
          throw new Error(
            'Patch proposal is export-blocked: its verified diff contains credential material.',
          )
        }
        // BH1-11: a notes-only save (`pending`) never promotes a Gate-6 `withheld` patch to `draft`.
        const nextStatus: PatchProposalStatus = exportBlocked
          ? 'export_blocked'
          : input.status !== 'pending'
            ? input.status
            : checkedStatus === 'withheld'
              ? 'withheld'
              : 'draft'
        const nextNotes =
          input.reviewNotes !== undefined
            ? (storedOperatorNote(input.reviewNotes, `Patch proposal ${existing.id}`) ?? '')
            : existing.reviewNotes
        const now = Date.now()

        const updated = this.session.db
          .update(tables.patchProposals)
          .set({
            status: nextStatus,
            reviewNotes: nextNotes,
            updatedAt: now,
          })
          .where(eq(tables.patchProposals.id, existing.id))
          .returning()
          .get()!

        this.session.event(
          existing.runId,
          'patch.reviewed',
          `Patch proposal [${updated.status}] reviewed by operator for finding ${updated.findingId}.`,
          {
            patchId: updated.id,
            findingId: updated.findingId,
            status: updated.status,
            reviewDecision: input.status,
            hasReviewNotes: updated.reviewNotes.length > 0,
          },
        )
        return updated
      },
      { behavior: 'immediate' },
    )
  }

  /**
   * Persist operator triage metadata alongside machine-verified finding state without mutating
   * H-4 / H-18 machine verdict, severity, category, or confirmation receipts.
   */
  triageFinding(
    findingId: string,
    input: TriageFindingInput,
    options: { runId?: string } = {},
  ): TriagedFinding {
    if (input.status !== undefined && !operatorTriageStatusSet.has(input.status)) {
      throw new Error(`Invalid operator triage status "${String(input.status)}".`)
    }
    if (
      input.severityOverride !== undefined &&
      input.severityOverride !== null &&
      !operatorSeverityOverrideSet.has(input.severityOverride)
    ) {
      throw new Error(`Invalid severity override "${String(input.severityOverride)}".`)
    }

    return this.session.transaction(
      () => {
        if (options.runId) this.session.requireRun(options.runId)

        const existingRaw = decodeOptionalRow(
          rawFindingCodec,
          options.runId
            ? this.session.client
                .prepare('SELECT * FROM findings WHERE run_id = ? AND id = ?')
                .get(options.runId, findingId)
            : this.session.client.prepare('SELECT * FROM findings WHERE id = ?').get(findingId),
        )
        if (!existingRaw) throw new Error('Finding not found.')
        this.session.requireRun(existingRaw.run_id)

        const existingFinding = FindingCodec.fromRow(existingRaw)
        const prevTriage = existingFinding.operatorTriage ?? null
        const nextTriage: OperatorTriage = {
          status: input.status ?? prevTriage?.status ?? 'open',
          severityOverride: normalizeFindingSeverityOverride(
            input.severityOverride !== undefined
              ? input.severityOverride
              : prevTriage?.severityOverride,
          ),
          notes:
            input.notes !== undefined
              ? (storedOperatorNote(input.notes, `Finding ${existingRaw.id}`) ?? '')
              : (prevTriage?.notes ?? ''),
          updatedAt: Date.now(),
        }

        // BH1-01: merge ONLY `operatorTriage` into the raw stored JSON. Re-encoding the decoded
        // finding would re-derive (and could rewrite) the machine verdict `status`/severity/class.
        // Fail closed on an unparseable / non-object body: writing back `{operatorTriage}` alone
        // would erase the finding body and its evidenceIds, letting evidence GC purge pinned rows.
        const rawJson =
          typeof existingRaw.finding === 'string'
            ? parseStoredFindingObject(existingRaw.id, existingRaw.finding)
            : { ...existingRaw.finding }
        const mergedJson = JSON.stringify({ ...rawJson, operatorTriage: nextTriage })
        this.session.client
          .prepare('UPDATE findings SET triage_status = ?, finding = ? WHERE id = ?')
          .run(nextTriage.status, mergedJson, existingRaw.id)
        const updatedRaw = decodeRow(
          rawFindingCodec,
          this.session.client.prepare('SELECT * FROM findings WHERE id = ?').get(existingRaw.id),
        )
        const triaged = FindingCodec.fromRow(updatedRaw)

        this.session.event(
          existingRaw.run_id,
          'finding.triaged',
          `Operator triaged "${existingFinding.title}" (${nextTriage.status}).`,
          {
            findingId: existingRaw.id,
            triageStatus: nextTriage.status,
            severityOverride: nextTriage.severityOverride,
            hasNotes: nextTriage.notes.length > 0,
          },
        )

        return triaged
      },
      { behavior: 'immediate' },
    )
  }
}
