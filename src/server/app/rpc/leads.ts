/**
 * RPC handlers for unverified leads (`src/actions-triage.ts`): list a run's kernel-rejected
 * verification leads, dismiss a lead, or ask the coordinator to re-verify one. A lead is an
 * observation the confirmation kernel did NOT confirm; these handlers never touch machine verdicts,
 * severities, or confirmation receipts.
 *
 * - `listVerificationLeads` reads the finding-free C19 `verification_leads` store (live leads only:
 *   superseded rows stay hidden unless asked for) plus the run's Tier 1.5 Judged assessments, redacted
 *   under the fail-closed export policy. A judged lead is placed once, as Tier 1.5, never again under
 *   `leads`; the remaining leads sort Tier 2 Runtime-Evidenced before Tier 3 Unverified.
 * - With a `leadId`, dismiss / re-verify move the stored lead's operator disposition
 *   (`dismissed` / `reverify_requested`); without one they act on the legacy finding-backed lead.
 *
 * - `dismissLead` records an operator `false_positive` triage on the backing finding, and only when
 *   that finding is still unverified (`needs_review` / `pending` / `inconclusive`): confirmed or
 *   static-advisory findings are triaged from the finding inspector, never through the leads path.
 * - `reverifyLead` enqueues a host-composed `inject_hint` run command (the command the Queue's
 *   follow-ups send) and wakes execution. For a stored lead the hint and target asset are composed
 *   from the server-side row (client lead strings are ignored) and the `reverify_requested`
 *   disposition commits in the same transaction as the command, so a rejected command leaves it open.
 */
import { randomUUID } from 'node:crypto'
import type { FindingStatus } from '../../../domain.ts'
import type { LeadExportTier } from '../../../lead.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { Store } from '../../store.ts'
import { redactExportJson } from '../../core/redact/redact-export.ts'
import { loadExportRedactionPolicy } from '../export/export-redaction-policy.ts'
import {
  buildJudgedLeadExportRecord,
  buildStoredLeadRecord,
  selectStoredLeads,
  type JudgedLeadExportRecord,
  type UnverifiedLeadRecord,
} from '../export/leads-export.ts'
import type { ActionContext } from '../action-context.ts'

/** Finding statuses that make a row an unverified lead (mirrors the browser lead projection). */
const LEAD_FINDING_STATUSES = [
  'needs_review',
  'pending',
  'inconclusive',
] as const satisfies readonly FindingStatus[]

/** The `inject_hint` command's goal-text length limit (`goalText` in `src/domain.ts`). */
const HINT_TEXT_LIMIT = 2000 // kovo-cap: render:inject_hint goalText schema limit

/** Tier 2 Runtime-Evidenced leads list before Tier 3 Unverified (stable within a tier). */
const LEAD_TIER_RANK: Readonly<Record<LeadExportTier, number>> = {
  tier_2_runtime_evidenced: 0,
  tier_3_unverified: 1,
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
  targetAssetId?: string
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
    throw new Error('This lead was already confirmed as a finding; there is nothing to re-verify.')
  }
  return lead
}

interface ListVerificationLeadsInput {
  runId: string
  includeSuperseded?: boolean
}

export interface VerificationLeadsRpcResponse {
  readonly runId: string
  readonly judgedAssessments: JudgedLeadExportRecord[]
  readonly leads: UnverifiedLeadRecord[]
  readonly tierCounts: {
    readonly tier15Judged: number
    readonly tier2RuntimeEvidenced: number
    readonly tier3Unverified: number
  }
}

function listVerificationLeads(
  { store }: ActionContext,
  data: ListVerificationLeadsInput,
): VerificationLeadsRpcResponse {
  const db = store()
  const run = db.run(data.runId) // fails fast on an unknown run
  const includeSuperseded = data.includeSuperseded === true
  const rows = db.listVerificationLeadsForRun(data.runId, { includeSuperseded })
  const judgedAssessments = db
    .listPolicyCorroboratedAssessmentsForRun(data.runId)
    .map(buildJudgedLeadExportRecord)
  const judgedLeadIds = new Set(judgedAssessments.map(j => j.leadId))
  // The same secret-free record `leads.json` exports (one projection for every lead surface).
  const live = includeSuperseded
    ? rows
    : selectStoredLeads(rows).filter(l => !judgedLeadIds.has(l.id))
  const leads = live
    .map(buildStoredLeadRecord)
    .sort((a, b) => LEAD_TIER_RANK[a.tier] - LEAD_TIER_RANK[b.tier])
  const policy = loadExportRedactionPolicy(db, run, {
    zdr: undefined,
    extraSecrets: [],
    context: 'leads RPC',
  })
  // Titles, path templates, missing facts and steelman text carry target / model text: redact before the wire.
  return redactExportJson(
    {
      runId: data.runId,
      judgedAssessments,
      leads,
      tierCounts: {
        tier15Judged: judgedAssessments.length,
        tier2RuntimeEvidenced: leads.filter(l => l.tier === 'tier_2_runtime_evidenced').length,
        tier3Unverified: leads.filter(l => l.tier === 'tier_3_unverified').length,
      },
    },
    policy,
    null,
  )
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

function reverifyLead({ runs, execution, store }: ActionContext, data: ReverifyLeadInput) {
  const db = store()
  const result = db.transaction(
    () => {
      const lead = data.leadId ? reverifiableStoredLead(db, data.runId, data.leadId) : null
      // Stored leads: hint and target come from the server row, never from client-echoed lead strings.
      const run = db.run(data.runId)
      const targetAssetId = lead
        ? run.candidates.find(
            c => run.approved.includes(c.id) && normalizeOrigin(c.origin) === lead.origin,
          )?.id
        : data.targetAssetId
      const queued = runs().command({
        requestId: data.requestId ?? randomUUID(),
        runId: data.runId,
        action: 'inject_hint',
        hint: leadReverifyHint(lead ? buildStoredLeadRecord(lead) : data, data.note),
        ...(targetAssetId ? { targetAssetId } : {}),
      })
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
  reverifyLead,
})
