/**
 * Unverified-lead export: the single formatter for `leads.json`, the Markdown
 * "Unverified Leads (Not Confirmed Findings)" appendix, and opt-in SARIF review rows. A lead is any
 * active `projectRunFindings` item whose disposition is `unverified` (needs_review, pending,
 * inconclusive, dismissed, or a `confirmed` status whose verification class is not runtime-confirmed),
 * plus every live (non-superseded, non-dismissed) C19 kernel-rejected `verification_leads` row
 * (`StoredVerificationLead`, the storage form of `src/lead.ts:VerificationLead`: no severity).
 * Leads are never confirmed findings and never feed confirmed counts, exit codes, or receipts. Every record carries its
 * exported tier (`src/lead.ts#ExportedTier`): Tier 1.5 Judged (a corroborated lead, exported once, never duplicated
 * among `leads`), Tier 2 Runtime-Evidenced (a sealed kernel-rejected attempt), or Tier 3 Unverified (fail-closed rest).
 */
import type { FindingsViewInputRow, ProjectedFindingItem } from '../../../findings-view.ts'
import {
  classifyLeadExportTier,
  exportedTierSpec,
  JUDGED_EXPORTED_TIER,
  type ExportedTier,
  type ExportedTierCounts,
  type LeadExportTier,
} from '../../../lead.ts'
import { redactExportJson } from '../../core/redact/redact-export.ts'
import type { RedactionPolicy } from '../../redact.ts'
import type {
  StoredCitedSpan,
  StoredPolicyCorroboratedAssessment,
} from '../../storage/repos/policy-corroborated-assessments.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { codeSpan, inline } from './report-export-markdown.ts'

/** Loose input row: any finding-shaped row, optionally carrying verifier diagnostics. */
export interface LeadSourceRow {
  id: string
  origin: string
  status: string
  severity: string
  title?: string
  category?: string | null
  cwe?: string | null
  endpoint?: string | null
  method?: string | null
  pathTemplate?: string | null
  oracle?: string | null
  oracleId?: string | null
  rejectCode?: string | null
  reasonCode?: string | null
  missingFact?: string | null
  witnessKind?: string | null
  verificationStatus?: string | null
  exchangeIds?: readonly string[] | null
}

export interface UnverifiedLeadRecord {
  /** Exported tier (`classifyLeadExportTier`): Tier 2 only for a sealed, admitted, witnessed kernel-rejected attempt. */
  tier: LeadExportTier
  runtimeConfirmed: false
  countsTowardConfirmed: false
  ciExitPolicy: 0
  /** Backing finding (legacy finding-backed lead); `null` for a stored verification lead. */
  findingId: string | null
  /** Stored C19 verification lead id (`verification_leads.id`); absent for finding-backed leads. */
  leadId?: string
  /** Stored verification leads only: the lead's origin (finding-backed rows keep it on the finding). */
  origin?: string
  title: string
  /** Finding-backed leads only; a stored verification lead carries no severity (`null`). */
  severity: string | null
  status: string
  method: string | null
  pathTemplate: string | null
  oracle: string | null
  rejectCode: string | null
  missingFact: string | null
  witnessKind: string | null
  /** Persisted `kernel_input_snapshots` id the lead was selected from (`null`: no sealed attempt). */
  kisSnapshotId: string | null
  /** Stored lead admit class (`null` for finding-backed leads). */
  admitClass: string | null
  exchangeIds: string[]
}

/** A Tier 1.5 Judged lead: advisory corroboration over host-attested source spans, CI exit `0`, never confirmed. */
export interface JudgedLeadExportRecord {
  readonly tier: typeof JUDGED_EXPORTED_TIER
  readonly runtimeConfirmed: false
  readonly countsTowardConfirmed: false
  readonly ciExitPolicy: 0
  readonly assessmentId: string
  readonly leadId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
  readonly label: 'EXPLICIT_RESTRICTION_VIOLATED'
  readonly steelmanDefense: string
  readonly packetSha256: string
  readonly citedSpans: readonly StoredCitedSpan[]
}

export interface UnverifiedLeadsDocument {
  schema: 'kovo.unverified-leads/v1'
  runId: string
  confirmed: false
  notice: string
  tierCounts: Omit<ExportedTierCounts, 'tier1Proved'>
  /** Tier 1.5 Judged leads; their backing stored leads never reappear in `leads`. */
  judgedAssessments: JudgedLeadExportRecord[]
  unverifiedLeadsCount: number
  leads: UnverifiedLeadRecord[]
}

export const UNVERIFIED_LEADS_HEADING = '## Unverified Leads (Not Confirmed Findings)'
const LEADS_NOTICE =
  'Unverified leads are observations Kovo did not confirm. They are not findings and are excluded from confirmed counts.'
const HTTP_METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+(\S+)/i
const ID_SEGMENT_RE =
  /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,})$/i

const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)

function templatePath(raw: string): string | null {
  let path = raw
  try {
    path = new URL(raw, 'http://lead.invalid').pathname
  } catch {
    path = raw.split(/[?#]/)[0] ?? raw
  }
  if (!path.startsWith('/')) return null
  return path
    .split('/')
    .map(seg => (ID_SEGMENT_RE.test(seg) ? '{id}' : seg))
    .join('/')
}

function splitEndpoint(endpoint: string | null): { method: string | null; path: string | null } {
  if (!endpoint) return { method: null, path: null }
  const m = HTTP_METHOD_RE.exec(endpoint)
  return m ? { method: m[1]!.toUpperCase(), path: m[2]! } : { method: null, path: endpoint }
}

/** Project one unverified item into its secret-free diagnostic tuple. */
export function buildUnverifiedLeadRecord(
  item: ProjectedFindingItem<LeadSourceRow>,
): UnverifiedLeadRecord {
  const f = item.finding
  const ep = splitEndpoint(str(f.endpoint))
  const rawPath = str(f.pathTemplate) ?? ep.path
  return {
    tier: 'tier_3_unverified',
    runtimeConfirmed: false,
    countsTowardConfirmed: false,
    ciExitPolicy: 0,
    findingId: f.id,
    title: str(f.title) ?? '(untitled lead)',
    severity: item.effectiveSeverity,
    status: f.status,
    method: str(f.method)?.toUpperCase() ?? ep.method,
    pathTemplate: rawPath ? templatePath(rawPath) : null,
    oracle: str(f.oracle) ?? str(f.oracleId) ?? str(f.category) ?? str(f.cwe),
    rejectCode: str(f.rejectCode) ?? str(f.reasonCode) ?? str(f.verificationStatus) ?? f.status,
    missingFact: str(f.missingFact),
    witnessKind: str(f.witnessKind) ?? item.backingKind,
    kisSnapshotId: null,
    admitClass: null,
    exchangeIds: [...(f.exchangeIds ?? [])],
  }
}

/** Project one stored kernel-rejected verification lead (no severity, no replay spec). */
export function buildStoredLeadRecord(lead: StoredVerificationLead): UnverifiedLeadRecord {
  return {
    tier: classifyLeadExportTier(lead),
    runtimeConfirmed: false,
    countsTowardConfirmed: false,
    ciExitPolicy: 0,
    findingId: null,
    leadId: lead.id,
    origin: lead.origin,
    title: `Unverified ${lead.vulnClass} lead on ${lead.method} ${lead.pathTemplate}`,
    severity: null,
    status: lead.operatorDisposition,
    method: lead.method,
    pathTemplate: templatePath(lead.pathTemplate) ?? lead.pathTemplate,
    oracle: lead.oracle,
    rejectCode: lead.rejectCode ?? lead.admitClass,
    missingFact: lead.missingFact,
    witnessKind: lead.witnessKind,
    kisSnapshotId: lead.kisSnapshotId,
    admitClass: lead.admitClass,
    exchangeIds: [...lead.exchangeIds],
  }
}

/** Project one persisted Judged assessment into its exported Tier 1.5 record (span text is never stored). */
export function buildJudgedLeadExportRecord(
  assessment: StoredPolicyCorroboratedAssessment,
): JudgedLeadExportRecord {
  return {
    tier: assessment.exportedTier,
    runtimeConfirmed: false,
    countsTowardConfirmed: false,
    ciExitPolicy: assessment.ciExitPolicy,
    assessmentId: assessment.id,
    leadId: assessment.leadId,
    origin: assessment.origin,
    method: assessment.method,
    pathTemplate: assessment.pathTemplate,
    operationKey: assessment.operationKey,
    label: assessment.label,
    steelmanDefense: assessment.steelmanDefense,
    packetSha256: assessment.packetSha256,
    citedSpans: assessment.citedSpans.map(s => ({ ...s })),
  }
}

/** Live stored leads: never superseded by a confirmed finding, never operator-dismissed. */
export function selectStoredLeads(
  leads: readonly StoredVerificationLead[],
): StoredVerificationLead[] {
  return leads.filter(l => !l.supersededByFindingId && l.operatorDisposition !== 'dismissed')
}

const LEAD_TIER_ORDER: Readonly<Record<LeadExportTier, number>> = {
  tier_2_runtime_evidenced: 0,
  tier_3_unverified: 1,
}

/** Tier 2 before Tier 3 (stable within a tier); a stored lead a Judged assessment corroborates exports only as Judged. */
const allLeadRecords = (
  items: readonly ProjectedFindingItem<LeadSourceRow>[],
  stored: readonly StoredVerificationLead[],
  judgedLeadIds: ReadonlySet<string>,
): UnverifiedLeadRecord[] =>
  [
    ...selectUnverifiedLeads(items).map(buildUnverifiedLeadRecord),
    ...selectStoredLeads(stored)
      .filter(l => !judgedLeadIds.has(l.id))
      .map(buildStoredLeadRecord),
  ].sort((a, b) => LEAD_TIER_ORDER[a.tier] - LEAD_TIER_ORDER[b.tier])

const countTier = (leads: readonly UnverifiedLeadRecord[], tier: LeadExportTier): number =>
  leads.filter(l => l.tier === tier).length

/**
 * Only active, non-dismissed `unverified` items become leads; confirmed, advisory, suppressed,
 * excluded and operator-dismissed rows never do.
 */
export function selectUnverifiedLeads<T extends FindingsViewInputRow>(
  items: readonly ProjectedFindingItem<T>[],
): ProjectedFindingItem<T>[] {
  return items.filter(
    item =>
      item.disposition === 'unverified' &&
      item.excludedReason === undefined &&
      item.finding.status !== 'dismissed',
  )
}

/** `leads.json` document — deliberately disjoint from confirmed exports (`confirmed: false`). */
export function buildUnverifiedLeadsDocument(
  runId: string,
  items: readonly ProjectedFindingItem<LeadSourceRow>[],
  stored: readonly StoredVerificationLead[],
  judged: readonly StoredPolicyCorroboratedAssessment[],
): UnverifiedLeadsDocument {
  const judgedAssessments = judged.map(buildJudgedLeadExportRecord)
  const leads = allLeadRecords(items, stored, new Set(judged.map(j => j.leadId)))
  return {
    schema: 'kovo.unverified-leads/v1',
    runId,
    confirmed: false,
    notice: LEADS_NOTICE,
    tierCounts: {
      tier15Judged: judgedAssessments.length,
      tier2RuntimeEvidenced: countTier(leads, 'tier_2_runtime_evidenced'),
      // No reviewed Tier 3 row reaches this projection yet, and every stored lead is still user-facing.
      tier3SourceEvidenced: 0,
      tier3Unverified: countTier(leads, 'tier_3_unverified'),
      internalInvestigationLeads: 0,
    },
    judgedAssessments,
    unverifiedLeadsCount: leads.length,
    leads,
  }
}

/** The run's lead stores: C19 kernel-rejected verification leads and their Tier 1.5 Judged assessments. */
export interface RunLeadStores {
  listVerificationLeadsForRun(runId: string): StoredVerificationLead[]
  listPolicyCorroboratedAssessmentsForRun(runId: string): StoredPolicyCorroboratedAssessment[]
}

/**
 * The run's `leads.json` document read from BOTH lead stores, the same inputs the Markdown appendix reads, so a
 * Judged-corroborated stored lead exports once as Tier 1.5 and `leads.json` never disagrees with the report.
 */
export function buildRunUnverifiedLeadsDocument(
  stores: RunLeadStores,
  runId: string,
  items: readonly ProjectedFindingItem<LeadSourceRow>[],
): UnverifiedLeadsDocument {
  return buildUnverifiedLeadsDocument(
    runId,
    items,
    selectStoredLeads(stores.listVerificationLeadsForRun(runId)),
    stores.listPolicyCorroboratedAssessmentsForRun(runId),
  )
}

/**
 * `leads.json` CI export: the document is redacted structurally under the same fail-closed export policy as the
 * Markdown appendix and SARIF (secrets + ZDR PII on every leaf) BEFORE serialization. Titles, path templates and
 * missing facts carry worker / target text, so this file never ships raw.
 */
export function formatUnverifiedLeadsJson(
  doc: UnverifiedLeadsDocument,
  policy: RedactionPolicy,
): string {
  const redacted = redactExportJson(doc, policy, null)
  return JSON.stringify(redacted, null, 2) + '\n'
}

const sectionHeading = (tier: ExportedTier, count: number): string => {
  const spec = exportedTierSpec(tier)
  return `### ${spec.displayTier}: ${spec.label} (${count})`
}

/**
 * Markdown appendix lines (redacted under the report's export policy); empty when there are no leads. Tier 1.5 Judged,
 * Tier 2 Runtime-Evidenced and Tier 3 Unverified render as separate sections, each labelled from `exportedTierSpec`.
 */
export function buildUnverifiedLeadsAppendix(
  items: readonly ProjectedFindingItem<LeadSourceRow>[],
  stored: readonly StoredVerificationLead[],
  policy: RedactionPolicy,
  judged: readonly JudgedLeadExportRecord[] = [],
): string[] {
  const leads = allLeadRecords(items, stored, new Set(judged.map(j => j.leadId)))
  if (!leads.length && !judged.length) return []
  const cell = (v: string | null) => (v ? inline(v, policy) : '—')
  const exchangesOf = (ids: readonly string[]) =>
    ids.length ? ids.map(id => codeSpan(id, policy)).join(', ') : '—'
  const lines = [
    UNVERIFIED_LEADS_HEADING,
    '',
    `${LEADS_NOTICE} Each row is **unverified** and listed for follow-up only.`,
    '',
  ]
  if (judged.length) {
    lines.push(
      sectionHeading(JUDGED_EXPORTED_TIER, judged.length),
      '',
      'Advisory corroboration over host-attested source spans (CI exit 0); not runtime-confirmed.',
      '',
      '| Lead | Method | Path template | Label | Steelman defense | Cited spans | Packet |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
    )
    for (const j of judged) {
      const spans = j.citedSpans.length
        ? j.citedSpans
            .map(sp => codeSpan(`${sp.path}:${sp.startLine}-${sp.endLine}`, policy))
            .join(', ')
        : '—'
      lines.push(
        `| ${cell(j.operationKey)} (judged) | ${cell(j.method)} | ${cell(j.pathTemplate)} | ${cell(j.label)} | ` +
          `${cell(j.steelmanDefense)} | ${spans} | ${codeSpan(j.packetSha256, policy)} |`,
      )
    }
    lines.push('')
  }
  const tier2 = leads.filter(l => l.tier === 'tier_2_runtime_evidenced')
  if (tier2.length) {
    lines.push(
      sectionHeading('tier_2_runtime_evidenced', tier2.length),
      '',
      '| Lead | Method | Path template | Oracle | Reject code | Missing fact | KIS snapshot | Witness kind | Exchanges |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
    )
    for (const lead of tier2) {
      const snapshot = lead.kisSnapshotId ? codeSpan(lead.kisSnapshotId, policy) : '—'
      lines.push(
        `| ${cell(lead.title)} (unverified) | ${cell(lead.method)} | ${cell(lead.pathTemplate)} | ${cell(lead.oracle)} | ` +
          `${cell(lead.rejectCode)} | ${cell(lead.missingFact)} | ${snapshot} | ${cell(lead.witnessKind)} | ` +
          `${exchangesOf(lead.exchangeIds)} |`,
      )
    }
    lines.push('')
  }
  const tier3 = leads.filter(l => l.tier === 'tier_3_unverified')
  if (tier3.length) {
    lines.push(
      sectionHeading('tier_3_unverified', tier3.length),
      '',
      '| Lead | Method | Path template | Oracle | Reject code | Missing fact | Witness kind | Exchanges |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
    )
    for (const lead of tier3) {
      lines.push(
        `| ${cell(lead.title)} (unverified) | ${cell(lead.method)} | ${cell(lead.pathTemplate)} | ${cell(lead.oracle)} | ` +
          `${cell(lead.rejectCode)} | ${cell(lead.missingFact)} | ${cell(lead.witnessKind)} | ${exchangesOf(lead.exchangeIds)} |`,
      )
    }
    lines.push('')
  }
  return lines
}
