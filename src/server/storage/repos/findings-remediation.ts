/**
 * Findings repository, layer 5 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * remediation and follow-up records — retest runs, SAST runs, surface probes, patch proposals +
 * review, and operator triage.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq } from 'drizzle-orm'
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
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { own } from '../../interlock/owner.ts'
import { normalizeFindingSeverityOverride } from '../../../findings-view.ts'
import { hiddenText, hideSecrets } from '../../core/redact/hidden-text.ts'
import { redact, redactExactValues, type NamedSecret } from '../../redact.ts'
import { storedOperatorNote } from '../operator-note.ts'
import { loadPatch, OnPatch, Patch, patch, savePatch } from '../patch-machine.ts'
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

const REVIEWED: Readonly<Record<PatchProposalReviewStatus, OnPatch>> = {
  approved: OnPatch.Approve(),
  rejected: OnPatch.Reject(),
  pending: OnPatch.Reopen(),
}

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
    dynamicRetestVerdict: DynamicRetestVerdict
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

        const { id } = existing
          ? this.session.db
              .update(tables.patchProposals)
              .set({
                callerCompatibility: input.callerCompatibility,
                diff: cleanDiff,
                codeLocations: cleanLocations,
                reviewNotes: cleanNotes,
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
                callerCompatibility: input.callerCompatibility,
                diff: cleanDiff,
                codeLocations: cleanLocations,
                reviewNotes: cleanNotes,
                createdAt: now,
                updatedAt: now,
              })
              .returning()
              .get()
        const saved = this.sendPatch(
          id,
          OnPatch.Check({ found: input.status, verdict: input.dynamicRetestVerdict }),
        )

        this.session.event(
          input.runId,
          'patch.saved',
          hiddenText`Patch proposal [${saved.status}] for finding ${hideSecrets(saved.findingId, [])} (${saved.callerCompatibility}).`,
          {
            patchId: saved.id,
            findingId: saved.findingId,
            repo: saved.repo,
            status: saved.status,
            callerCompatibility: saved.callerCompatibility,
            dynamicRetestVerdict: saved.dynamicRetestVerdict,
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

  /** The one writer of a patch proposal's status and of the verdict of its retest. */
  private readonly patches = own(patch, {
    store: this.session,
    table: 'patch_proposals',
    columns: ['status', 'undecided_status', 'dynamic_retest_verdict'],
    save: savePatch,
    load: loadPatch,
    born: [Patch.Open({ undecided: 'draft', verdict: 'skipped' })],
    deletable: ['Open', 'Approved', 'Rejected', 'Blocked'],
    together: () => {},
  })

  private sendPatch(id: string, event: OnPatch): PatchProposal {
    unwrapOrThrow(this.patches.send(id, event), no => new Error(no))
    return this.session.db
      .select()
      .from(tables.patchProposals)
      .where(eq(tables.patchProposals.id, id))
      .all()[0]!
  }

  /**
   * Persist operator approval/rejection and review notes on a patch proposal.
   * What follows from each decision is in `patch-machine.ts`.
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

        this.sendPatch(existing.id, REVIEWED[input.status])
        const nextNotes =
          input.reviewNotes !== undefined
            ? (storedOperatorNote(input.reviewNotes, `Patch proposal ${existing.id}`) ?? '')
            : existing.reviewNotes
        const now = Date.now()

        const updated = this.session.db
          .update(tables.patchProposals)
          .set({
            reviewNotes: nextNotes,
            updatedAt: now,
          })
          .where(eq(tables.patchProposals.id, existing.id))
          .returning()
          .get()!

        this.session.event(
          existing.runId,
          'patch.reviewed',
          hiddenText`Patch proposal [${updated.status}] reviewed by operator for finding ${hideSecrets(updated.findingId, [])}.`,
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

        const title = hideSecrets(existingFinding.title, []) // hidden when the finding was stored
        this.session.event(
          existingRaw.run_id,
          'finding.triaged',
          hiddenText`Operator triaged "${title}" (${nextTriage.status}).`,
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
