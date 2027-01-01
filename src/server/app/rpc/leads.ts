/**
 * RPC handlers for a run's reviewed tiers and its internal investigation leads (`src/actions-triage.ts`). None of these
 * handlers touch machine verdicts, severities, or confirmation receipts.
 *
 * - `listVerificationLeads` returns the two reviewed advisory tiers, redacted under the fail-closed export policy:
 *   Tier 2 Live Verified (`policy_corroborated_assessments`, each with its advisory CVSS v3.1 grade) and Tier 3
 *   Source-Evidenced (`source_evidenced_findings`, unrated, operator-dismissed rows included with their disposition).
 *   Unpromoted `verification_leads` rows are internal
 *   investigation leads: only their count ships by default, the rows only with `includeInternal: true`. A lead a
 *   reviewed tier promoted never reappears among them. A reviewed row whose backing lead was retracted or superseded
 *   by a Tier 1 finding is neither listed nor counted.
 * - `dismissSourceEvidencedFinding` records the only operator move a Tier 3 row has (no wire proof to re-verify).
 * - With a `leadId`, dismiss / re-verify move the stored lead's operator disposition
 *   (`dismissed` / `reverify_requested`); without one they act on the legacy finding-backed lead.
 *
 * - `dismissLead` records an operator `false_positive` triage on the backing finding, and only when
 *   that finding is still unverified (`needs_review` / `pending` / `inconclusive`): confirmed or
 *   static-advisory findings are triaged from the finding inspector, never through the leads path.
 * - `reverifyLead` enqueues a host-composed `inject_hint` run command (the command the Queue's
 *   follow-ups send) and wakes execution. For a stored lead the hint is composed
 *   from the server-side row (client lead strings are ignored) and the `reverify_requested`
 *   disposition commits in the same transaction as the command, so a rejected command leaves it open.
 *   The target asset is always looked up here from the lead's own origin: a lead, stored or finding-backed, whose host
 *   left the approved scope is refused before either write. A finding-backed lead without an origin targets no host.
 */
import { randomUUID } from 'node:crypto'
import type { FindingStatus } from '../../../domain.ts'
import type { ExportedTierCounts, InternalLeadCustody } from '../../../lead.ts'
import type { LiveVerifiedWriteUp } from '../../../shared/finding-reproduction.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type { SourceEvidenceDisposition } from '../../storage/schema-source-evidence.ts'
import { isStandingAssessment } from '../../storage/repos/policy-corroborated-assessments.ts'
import { isStandingSourceEvidence } from '../../storage/repos/source-evidenced-findings.ts'
import { NoReview } from '../../storage/lead-review-machine.ts'
import { modelReady } from '../../runtime/llm/model-settings.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { Run, Store, StorePart } from '../../store.ts'
import { redactExportJson } from '../../core/redact/redact-export.ts'
import { loadExportRedactionPolicy } from '../export/export-redaction-policy.ts'
import {
  buildJudgedLeadExportRecord,
  buildSourceEvidencedExportRecord,
  buildStoredLeadRecord,
  selectInternalLeads,
  type JudgedLeadExportRecord,
  type SourceEvidencedExportRecord,
  type UnverifiedLeadRecord,
} from '../export/leads-export.ts'
import { attributedAssessmentsOf } from '../export/judged-actor-persona.ts'
import { liveVerifiedWriteUpsOf } from '../export/reproduction/live-verified-write-up.ts'
import type { ActionContext } from '../action-context.ts'

/** Finding statuses that make a row an unverified lead (mirrors the browser lead projection). */
const LEAD_FINDING_STATUSES = [
  'needs_review',
  'pending',
  'inconclusive',
] as const satisfies readonly FindingStatus[]

/** The `inject_hint` command's goal-text length limit (`goalText` in `src/domain.ts`). */
const HINT_TEXT_LIMIT = 2000 // kovo-cap: render:inject_hint goalText schema limit

/** Internal leads with a sealed runtime witness list before the unwitnessed rest (stable within a class). */
const LEAD_CUSTODY_RANK: Readonly<Record<InternalLeadCustody, number>> = {
  kis_sealed: 0,
  unsealed_explore: 1,
}

interface DismissLeadInput {
  runId: string
  /** Legacy finding-backed lead. */
  findingId?: string
  /** C19 stored verification lead (`verification_leads.id`). */
  leadId?: string
  notes?: string
}

interface ReverifyLeadInput {
  requestId?: string
  runId: string
  leadId?: string
  title: string
  origin?: string
  missingFact?: string
  rejectCode?: string
  note?: string
}

function originHost(origin: string | null | undefined): string | null {
  if (!origin) return null
  try {
    return new URL(origin).host || null
  } catch {
    return null
  }
}

interface LeadHintFacts {
  title: string
  origin?: string | null | undefined
  missingFact?: string | null | undefined
  rejectCode?: string | null | undefined
}

/** Coordinator hint for a re-verification request: lead identity, recorded gap facts, operator note. */
function leadReverifyHint(lead: LeadHintFacts, note: string | undefined): string {
  const where = originHost(lead.origin)
  const parts = [
    `Re-verify unverified lead "${lead.title.trim()}"${where ? ` on ${where}` : ''} through the confirmation kernel.`,
    lead.missingFact?.trim() ? `Missing fact: ${lead.missingFact.trim()}.` : null,
    lead.rejectCode?.trim() ? `Previous reject code: ${lead.rejectCode.trim()}.` : null,
    note?.trim() ? `Operator note: ${note.trim()}` : null,
  ]
  return parts.filter(Boolean).join(' ').slice(0, HINT_TEXT_LIMIT)
}

/** A stored lead that can still be re-verified; unknown or already-confirmed (superseded) leads fail closed. */
function reverifiableStoredLead(db: Store, runId: string, leadId: string): StoredVerificationLead {
  const lead = db
    .listVerificationLeadsForRun(runId, { includeSuperseded: true })
    .find(l => l.id === leadId)
  if (!lead) throw new Error('Verification lead not found.')
  if (lead.supersededByFindingId) {
    throw new Error(NoReview.Replaced)
  }
  return lead
}

/** The approved asset on the lead's own host. Throws without one: no other host stands in for it. */
function approvedAssetIdOf(run: Run, leadOrigin: string): string {
  const origin = normalizeOrigin(leadOrigin)
  const asset = run.candidates.find(
    c => run.approved.includes(c.id) && normalizeOrigin(c.origin) === origin,
  )
  if (!asset) {
    throw new Error(
      `This lead's host (${originHost(origin) ?? origin}) is no longer in the approved scope; ` +
        'approve it again before re-verifying the lead.',
    )
  }
  return asset.id
}

interface ListVerificationLeadsInput {
  runId: string
  /** Opt in to the unreviewed internal investigation leads (debug drawer). */
  includeInternal?: boolean
  /** With `includeInternal`: every stored row, including superseded, dismissed and promoted ones. */
  includeSuperseded?: boolean
  /** Opt in to what a report prints of each Tier 2 row: its plain title, the reviewer's case, the steps and the fix. */
  includeWriteUps?: boolean
}

/** One reviewed Tier 3 row as every export projects it, plus the operator's disposition. */
export type SourceEvidencedRpcRecord = SourceEvidencedExportRecord & {
  readonly disposition: SourceEvidenceDisposition
}

export interface VerificationLeadsRpcResponse {
  readonly runId: string
  readonly judgedAssessments: JudgedLeadExportRecord[]
  readonly sourceEvidencedFindings: SourceEvidencedRpcRecord[]
  /** Open rows per reviewed tier, and the unreviewed leads as an internal count. */
  readonly tierCounts: Omit<ExportedTierCounts, 'tier1Proved'>
  /** Present only when the caller asked with `includeInternal: true`. */
  readonly internalLeads?: UnverifiedLeadRecord[]
  /** One per `judgedAssessments` row; present only when the caller asked with `includeWriteUps: true`. */
  readonly judgedWriteUps?: readonly LiveVerifiedWriteUp[]
}

/** Open, still-standing reviewed rows per advisory tier: the one count the run detail (rail, Overview, headline) and the RPC share. */
export function countReviewedLeads(
  db: StorePart<'listPolicyCorroboratedAssessmentsForRun' | 'listSourceEvidencedFindingsForRun'>,
  runId: string,
): { judged: number; sourceEvidenced: number } {
  return {
    judged: db.listPolicyCorroboratedAssessmentsForRun(runId).filter(isStandingAssessment).length,
    sourceEvidenced: db
      .listSourceEvidencedFindingsForRun(runId)
      .filter(f => isStandingSourceEvidence(f) && f.operatorDisposition === 'open').length,
  }
}

function listVerificationLeads(
  { store }: ActionContext,
  data: ListVerificationLeadsInput,
): VerificationLeadsRpcResponse {
  const db = store()
  const run = db.run(data.runId) // fails fast on an unknown run
  const includeSuperseded = data.includeSuperseded === true
  const judged = db.listPolicyCorroboratedAssessmentsForRun(data.runId).filter(isStandingAssessment)
  const sourceEvidenced = db
    .listSourceEvidencedFindingsForRun(data.runId)
    .filter(isStandingSourceEvidence)
  const rows = db.listVerificationLeadsForRun(data.runId, { includeSuperseded })
  const judgedAssessments = attributedAssessmentsOf(db, data.runId, judged, rows).map(
    buildJudgedLeadExportRecord,
  )
  const internal = selectInternalLeads(rows, judgedAssessments, sourceEvidenced)
  const reviewed = countReviewedLeads(db, data.runId)
  const policy = loadExportRedactionPolicy(db, run, {
    zdr: undefined,
    extraSecrets: [],
    context: 'leads RPC',
  })
  const response: VerificationLeadsRpcResponse = {
    runId: data.runId,
    judgedAssessments,
    sourceEvidencedFindings: sourceEvidenced.map(f => ({
      ...buildSourceEvidencedExportRecord(f),
      disposition: f.operatorDisposition,
    })),
    tierCounts: {
      tier2LiveVerified: reviewed.judged,
      tier3SourceEvidenced: reviewed.sourceEvidenced,
      internalInvestigationLeads: internal.length,
    },
    ...(data.includeInternal === true
      ? {
          // The same secret-free record every stored-lead surface projects.
          internalLeads: (includeSuperseded ? rows : internal)
            .map(buildStoredLeadRecord)
            .sort((a, b) => LEAD_CUSTODY_RANK[a.custody] - LEAD_CUSTODY_RANK[b.custody]),
        }
      : {}),
  }
  // Argued cases, titles, path templates and missing facts carry target / model text: redact before the wire.
  const redacted = redactExportJson(response, policy, null)
  if (data.includeWriteUps !== true) return redacted
  // Each write-up is redacted where it is made: a second pass over a command would cut its quotes.
  return { ...redacted, judgedWriteUps: liveVerifiedWriteUpsOf(db, data.runId, judged, policy) }
}

/** Secret-free disposition receipt for a stored lead. */
function leadDisposition(lead: { id: string; operatorDisposition: string }) {
  return { leadId: lead.id, disposition: lead.operatorDisposition }
}

function dismissLead({ store, findings }: ActionContext, data: DismissLeadInput) {
  if (data.leadId) {
    return leadDisposition(
      store().setVerificationLeadDisposition(data.runId, data.leadId, 'dismissed', data.notes),
    )
  }
  if (!data.findingId) throw new Error('A lead id or finding id is required.')
  // Point lookup by id (never a status-filtered page scan, which would miss leads past the page size).
  const isOpenLead =
    store().queryFindings(data.runId, {
      id: data.findingId,
      status: LEAD_FINDING_STATUSES,
      includeSuperseded: true,
      limit: 1,
    }).length > 0
  if (!isOpenLead) {
    throw new Error(
      'Only unverified leads can be dismissed here; triage confirmed findings from the finding inspector.',
    )
  }
  return findings().triageFinding(
    data.findingId,
    { status: 'false_positive', ...(data.notes !== undefined ? { notes: data.notes } : {}) },
    { runId: data.runId },
  )
}

/** Dismiss one reviewed Tier 3 row (unknown ids and rows of another run fail closed in the store). */
function dismissSourceEvidencedFinding(
  { store }: ActionContext,
  data: { runId: string; sourceFindingId: string; notes?: string },
) {
  const row = store().dismissSourceEvidencedFinding(
    data.runId,
    data.sourceFindingId,
    data.notes?.trim() || null,
  )
  return { sourceFindingId: row.id, disposition: row.operatorDisposition }
}

function reverifyLead({ runs, execution, store }: ActionContext, data: ReverifyLeadInput) {
  const db = store()
  const result = db.transaction(
    () => {
      const lead = data.leadId ? reverifiableStoredLead(db, data.runId, data.leadId) : null
      // Stored leads: hint and origin come from the server row, never from client-echoed lead strings.
      const origin = lead ? lead.origin : data.origin
      const targetAssetId =
        origin === undefined ? null : approvedAssetIdOf(db.run(data.runId), origin)
      const queued = runs().command(
        {
          requestId: data.requestId ?? randomUUID(),
          runId: data.runId,
          action: 'inject_hint',
          hint: leadReverifyHint(lead ? buildStoredLeadRecord(lead) : data, data.note),
          ...(targetAssetId ? { targetAssetId } : {}),
        },
        modelReady(db),
      )
      if (lead)
        db.setVerificationLeadDisposition(data.runId, lead.id, 'reverify_requested', data.note)
      return queued
    },
    { behavior: 'immediate' },
  )
  execution().wake()
  return result
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)`. */
export const leadsRpc = Object.freeze({
  listVerificationLeads,
  dismissLead,
  dismissSourceEvidencedFinding,
  reverifyLead,
})
