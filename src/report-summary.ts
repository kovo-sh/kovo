import { assessmentCheckTitles } from './domain.ts'
import type {
  CallerCompatibility,
  CapabilityTier,
  CheckCoverage,
  DynamicRetestVerdict,
  Finding,
  OwaspCategory,
  PatchProposalStatus,
  ReportBody,
  SelectedChecks,
  VerificationTier,
} from './domain.ts'
import { ORIGIN_WIDE_CWE_KEYS } from './finding-keys.ts'
import { internalLeadCustodyOf, type InternalLeadCustody } from './lead.ts'
import { assertNever } from './shared/run-status.ts'
import {
  HEADER_HYGIENE_CHECK_IDS,
  HEADER_POSTURE_CATEGORY,
  chainFindingDedupKey,
  collapseBaselineHeaderFindings,
  deduplicateChainFindings,
  findingSeverityOrder,
  findingStatusOrder,
  isBaselineHeaderHygieneFinding,
  isConsolidatedHeaderPostureFinding,
  mergeChainFindings,
  projectRunFindings,
} from './findings-view.ts'
import type { FindingsScopeContext, FindingsViewInputRow, HeaderPostureSummary } from './findings-view.ts'
import { OWASP_CATEGORY_LABELS } from './vuln-taxonomy.ts'
import { redactCredentialText } from './secret-redaction.ts'

export {
  HEADER_HYGIENE_CHECK_IDS,
  HEADER_POSTURE_CATEGORY,
  ORIGIN_WIDE_CWE_KEYS,
  chainFindingDedupKey,
  collapseBaselineHeaderFindings,
  deduplicateChainFindings,
  findingSeverityOrder,
  findingStatusOrder,
  isBaselineHeaderHygieneFinding,
  isConsolidatedHeaderPostureFinding,
  mergeChainFindings,
}
export type { HeaderPostureSummary }

export const checkLabels: Record<CheckCoverage['status'], string> = {
  met: 'Meets baseline',
  gap: 'Gap found',
  inconclusive: 'Inconclusive',
  'not-applicable': 'Not applicable',
  untested: 'Untested',
}

export const owaspStatusLabels: Record<
  NonNullable<ReportBody['owaspCoverage']>[number]['status'],
  string
> = {
  reported: 'Finding reported',
  no_issue_found: 'No issue found',
  ruled_out: 'Ruled out',
  not_applicable: 'Not applicable',
  needs_follow_up: 'Needs follow-up',
}

export const retestVerdictLabels: Record<'reproduced' | 'fixed' | 'inconclusive', string> = {
  reproduced: 'Still reproducible',
  fixed: 'Verified fixed',
  inconclusive: 'Inconclusive',
}

export const verificationTierLabels: Record<VerificationTier, string> = {
  runtime_confirmed: 'Runtime Confirmed',
  static_verified: 'Static Verified',
  baseline_confirmed: 'Baseline Confirmed',
}

export const patchStatusLabels: Record<PatchProposalStatus, string> = {
  draft: 'Draft',
  approved: 'Approved',
  rejected: 'Rejected',
  withheld: 'Withheld',
  export_blocked: 'Export blocked',
}

export const callerCompatibilityLabels: Record<CallerCompatibility, string> = {
  attacker_only: 'Refuses attacker only',
  needs_operator_step: 'Needs operator step',
  breaks_callers: 'Breaks legitimate callers',
}

export const dynamicRetestLabels: Record<DynamicRetestVerdict, string> = {
  fixed: 'Dynamic retest: Fixed',
  reproduced: 'Dynamic retest: Reproduced',
  inconclusive: 'Dynamic retest: Inconclusive',
  skipped: 'Dynamic retest: Skipped',
}

export function findingVerificationTier(
  finding: Pick<Finding, 'status' | 'verificationTier' | 'findingKind'>,
): VerificationTier | undefined {
  if (finding.verificationTier) return finding.verificationTier
  if (finding.status === 'static_verified') return 'static_verified'
  if (finding.status === 'confirmed') {
    return finding.findingKind === 'baseline_check' ? 'baseline_confirmed' : 'runtime_confirmed'
  }
  return undefined
}

// ---------------------------------------------------------------------------
// v6 provenance / confirmed-vs-advisory report contract
// ---------------------------------------------------------------------------

export const findingProvenances = ['floor', 'agent_only', 'chain_from_floor'] as const
export type FindingProvenance = typeof findingProvenances[number]

export const findingVerificationClasses = [
  'runtime_confirmed', 'pending_oob', 'static_advisory', 'open_proof_gap', 'dismissed',
] as const
export type FindingVerificationClass = typeof findingVerificationClasses[number]

/** Provenance/verification fields persisted beside a finding row (and embedded in its JSON). */
export interface FindingProvenanceFields {
  provenance?: FindingProvenance
  parentFindingIds?: string[] | null
  verificationStatus?: FindingVerificationClass
}

export type ProvenanceFinding = Finding & FindingProvenanceFields

export interface ProvenanceCounts {
  floor: number
  agent_only: number
  chain_from_floor: number
  /** `agent_only + chain_from_floor`: the additive agentic increment over the floor. */
  incremental: number
  /** camelCase aliases consumed by scripts/certify-phase1.ts. */
  agentOnly: number
  chainFromFloor: number
}

export interface ReportProvenanceSurface {
  provenanceCounts: ProvenanceCounts
  /** Static-only, pending-OOB, open-proof-gap and dismissed items; never recall/precision TP. */
  advisories: Finding[]
  /** Only runtime-confirmed findings (the grader's TP pool). */
  confirmedFindings: Finding[]
}

/**
 * Canonical non-superseded predicate shared across runtime confirmation, report saves,
 * Markdown exports, and SARIF exports so superseded upstream findings can never be double-counted.
 */
export function isActiveFinding(
  finding: Pick<Finding, 'supersededByFindingId'>,
): boolean {
  return finding.supersededByFindingId == null || finding.supersededByFindingId === ''
}

/** Project only non-superseded findings. */
export function filterActiveFindings<T extends Pick<Finding, 'supersededByFindingId'>>(
  findings: readonly T[],
): T[] {
  return findings.filter(isActiveFinding)
}

/** A finding is runtime-confirmed only when active (non-superseded) and status *and* verification class agree. */
export function isRuntimeConfirmedFinding(
  finding: Pick<Finding, 'status' | 'verificationTier' | 'supersededByFindingId'> & FindingProvenanceFields,
): boolean {
  if (!isActiveFinding(finding)) return false
  if (finding.status !== 'confirmed') return false
  const verification = finding.verificationStatus
  if (verification !== undefined && verification !== 'runtime_confirmed') return false
  return finding.verificationTier !== 'static_verified'
}

export function findingProvenanceOf(finding: FindingProvenanceFields): FindingProvenance {
  return finding.provenance ?? 'agent_only'
}

export function emptyProvenanceCounts(): ProvenanceCounts {
  return { floor: 0, agent_only: 0, chain_from_floor: 0, incremental: 0, agentOnly: 0, chainFromFloor: 0 }
}

/** Count provenance over the active confirmed set and split the remaining active items into a separate advisory bucket. */
export function buildProvenanceReport(findings: readonly (Finding & FindingProvenanceFields)[]): ReportProvenanceSurface {
  const counts = emptyProvenanceCounts()
  const advisories: Finding[] = []
  const confirmedFindings: Finding[] = []
  for (const finding of filterActiveFindings(findings)) {
    if (!isRuntimeConfirmedFinding(finding)) {
      advisories.push(finding)
      continue
    }
    confirmedFindings.push(finding)
    const provenance = findingProvenanceOf(finding)
    counts[provenance] += 1
  }
  counts.incremental = counts.agent_only + counts.chain_from_floor
  counts.agentOnly = counts.agent_only
  counts.chainFromFloor = counts.chain_from_floor
  return { provenanceCounts: counts, advisories, confirmedFindings }
}

export const suppliedResponseLabel = 'Supplied response metadata'

export function capabilityTierLabel(tier: CapabilityTier): string {
  switch (tier) {
    case 0: return 'Offline Review'
    case 1: return 'Read-Only Scan'
    case 2: return 'Authenticated Testing'
    case 3: return 'Active Testing (Approval-Gated)'
  }
}

/** Canonical OWASP coverage-cell titles (single source: `OWASP_CATEGORY_LABELS` in `src/vuln-taxonomy.ts`). */
export const owaspCategoryTitles: Readonly<Record<OwaspCategory, string>> = OWASP_CATEGORY_LABELS

function checkCount(count: number) {
  return count + (count === 1 ? ' check' : ' checks')
}

export function reportHighlights(body: ReportBody, scopeCtx?: Omit<FindingsScopeContext, 'approvedOrigins'>) {
  const scope = new Set(body.scope.map(asset => asset.origin))
  const rows = new Map(body.coverage.map(row => [row.origin, row.checks]))
  const counts: Record<CheckCoverage['status'], number> = { met: 0, gap: 0, inconclusive: 0, 'not-applicable': 0, untested: 0 }
  let missingDetails = 0
  for (const origin of scope) {
    const checks = rows.get(origin)
    if (!checks?.length) missingDetails++
    for (const check of checks ?? []) counts[check.status]++
  }
  const coverageParts = [
    counts.met && checkCount(counts.met) + ' met baseline',
    counts.gap && counts.gap + (counts.gap === 1 ? ' verified gap' : ' verified gaps'),
    counts.inconclusive && checkCount(counts.inconclusive) + ' inconclusive',
    counts['not-applicable'] && checkCount(counts['not-applicable']) + ' not applicable',
    counts.untested && checkCount(counts.untested) + ' untested',
    // A run that made no baseline check at all has no details to miss.
    missingDetails && missingDetails < scope.size &&
      'Check details unavailable for ' + missingDetails + (missingDetails === 1 ? ' approved host' : ' approved hosts'),
  ].filter(Boolean)

  const owaspCount = body.owaspCoverage?.length ?? 0
  if (owaspCount > 0) {
    coverageParts.push(`${owaspCount} OWASP ${owaspCount === 1 ? 'category' : 'categories'} tracked`)
  }
  const coverage = coverageParts.join(' · ')

  const projected = projectRunFindings(body.findings as readonly (Finding & FindingsViewInputRow)[], {
    ...scopeCtx,
    approvedOrigins: scope,
  })
  const withEffectiveSev = (item: typeof projected.confirmed[number]): Finding =>
    item.effectiveSeverity === item.finding.severity
      ? item.finding
      : { ...item.finding, severity: item.effectiveSeverity }
  const confirmed = projected.confirmed.map(withEffectiveSev)
  const staticVerified = projected.advisories.map(withEffectiveSev)
  const chainConfirmed = confirmed.filter(item => item.findingKind === 'multi_step_chain').length
  const headerPostureCount = confirmed.filter(item => isConsolidatedHeaderPostureFinding(item)).length
  const prominentConfirmed = confirmed.filter(item => !isConsolidatedHeaderPostureFinding(item))
  const priorityPool = prominentConfirmed.length ? prominentConfirmed : (confirmed.length ? confirmed : staticVerified)
  const first = priorityPool.reduce<Finding | undefined>((highest, finding) => {
    if (!highest || findingSeverityOrder[finding.severity] < findingSeverityOrder[highest.severity]) return finding
    return highest
  }, undefined)
  const count = first ? priorityPool.filter(item => item.severity === first.severity).length : 0
  // The headline label is user-visible copy (UI callout, plain-text export): scrub credential shapes from titles.
  const priority = first && (count === 1
    ? { label: redactCredentialText(first.title), finding: first }
    : {
        label: redactCredentialText(count + (first.severity === 'informational' ? ' informational' : ' ' + first.severity + '-severity') +
          ' findings share top priority. Start with ' + first.title + '.'),
        finding: first,
      })
  const openProofGapsCount = body.openProofGaps?.length ??
    (body.owaspCoverage?.filter(entry => entry.status === 'needs_follow_up').length ?? 0)
  const approvedPatchesCount = body.patchProposals?.filter(p => p.status === 'approved').length ?? 0
  return {
    coverage,
    confirmed: confirmed.length,
    staticVerified: staticVerified.length,
    reportable: confirmed.length + staticVerified.length,
    suppressed: projected.counts.suppressed,
    chainConfirmed,
    headerPostureCount,
    openProofGapsCount,
    approvedPatchesCount,
    threatModelHosts: body.threatModel?.length ?? 0,
    owaspTracked: owaspCount,
    priority,
  }
}

export function reportEvidenceSource(sourceMode: 'prepared' | 'public', plan?: SelectedChecks, tier?: CapabilityTier) {
  const sources: string[] = []
  if (tier !== undefined) sources.push(capabilityTierLabel(tier))
  if (!plan || plan.checks.some(id => id !== 'access-policy')) {
    sources.push(sourceMode === 'prepared' ? suppliedResponseLabel : 'Approved HTTPS responses & brokered probes')
  }
  if (plan?.checks.includes('access-policy')) sources.push('Supplied access policy records')
  return sources.join(' · ')
}

export function reportPlanLabel(plan?: SelectedChecks) {
  if (!plan) return undefined
  const label = plan.source === 'standard' ? 'Standard checks' : 'Planned checks'
  return label + ' · ' + plan.checks.map(id => assessmentCheckTitles[id]).join(', ')
}

// ---------------------------------------------------------------- reviewed and internal leads

/** Open rows of the two reviewed advisory tiers (Tier 2 Live Verified, Tier 3 Source-Evidenced): never confirmed. */
export interface ReviewedLeadCounts {
  readonly judged: number
  readonly sourceEvidenced: number
}

/** The run detail's reviewed-tier counts; a detail without them (older snapshot) reports none. */
export function reviewedLeadCounts(detail: object): ReviewedLeadCounts {
  const raw = (detail as { reviewedLeads?: unknown }).reviewedLeads
  const n = (v: unknown) =>
    typeof v === 'number' && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0
  return isRecord(raw)
    ? { judged: n(raw.judged), sourceEvidenced: n(raw.sourceEvidenced) }
    : { judged: 0, sourceEvidenced: 0 }
}

/*
 * Internal investigation leads: the projection behind the run workspace's collapsed debug drawer and Queue. A lead is an observation the confirmation kernel did NOT
 * confirm: it never carries a severity, never counts toward confirmed totals, and never offers
 * Verify Fix or patch actions. Wave 1 may add a persisted `leads` array to the run detail and a
 * `leadsCount` to run summaries; both are read defensively (`leads` optional, `leadsCount ?? 0`).
 */

export interface RunLead {
  id: string
  /** Backing finding row, when the lead came from (or links to) an unverified finding. */
  findingId: string | null
  title: string
  origin: string
  /** Kernel reject reason code (e.g. a failed oracle stage), when recorded. */
  rejectCode: string | null
  /** The premise / fact the kernel still needed to confirm, when recorded. */
  missingFact: string | null
  /** Witness kind the lead was observed through (exchange, browser, callback…), when recorded. */
  witnessKind: string | null
  /** Human-readable proof gap (why replay could not confirm), when recorded. */
  gap: string | null
  /** Observed host exchanges cited by the lead (clickable trace rows). */
  trace: { exchangeId: string }[]
  state: 'open' | 'dismissed'
  createdAt: number | null
  /** Unreviewed custody (`internalLeadCustodyOf`), never an exported tier. */
  custody: InternalLeadCustody
  /** Persisted `kernel_input_snapshots` id of the rejected attempt (`null`: no sealed attempt). */
  kisSnapshotId: string | null
  /** Stored lead admit class (`null` for finding-backed leads). */
  admitClass: string | null
}

/** Internal leads split by custody (reviewed Tier 2 / Tier 3 rows are never here). */
export interface LeadsByCustody {
  readonly kisSealed: RunLead[]
  readonly unsealedExplore: RunLead[]
}

/** Minimal finding shape the lead fallback reads (a `RunDetail` finding row satisfies it). */
export interface LeadFindingInput {
  id: string
  title: string
  origin: string
  status: string
  exchangeIds?: readonly string[] | null
  runtimeProofGap?: string | null
  verification?: string | null
}

/** Finding statuses that are unverified leads (not confirmed, not static advisory, not dismissed). */
const LEAD_FINDING_STATUSES = new Set<string>(['needs_review', 'pending', 'inconclusive'])

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function text(v: unknown): string | null {
  if (typeof v !== 'string') return null
  const t = v.trim()
  return t || null
}

function traceOf(v: unknown): RunLead['trace'] {
  if (!Array.isArray(v)) return []
  const out: RunLead['trace'] = []
  const seen = new Set<string>()
  for (const x of v) {
    const id = text(typeof x === 'string' ? x : isRecord(x) ? x.exchangeId : null)
    if (!id || seen.has(id)) continue
    seen.add(id)
    out.push({ exchangeId: id })
  }
  return out
}

/**
 * Normalizes one persisted (Wave 1) lead record; malformed entries are dropped, never guessed. The custody is re-derived
 * by `internalLeadCustodyOf` and never exceeds the custody the record itself declares (fail closed to unsealed).
 */
function normalizePersistedLead(raw: unknown): RunLead | null {
  if (!isRecord(raw)) return null
  const id = text(raw.id)
  const title = text(raw.title) ?? text(raw.summary)
  if (!id || !title) return null
  const createdAt =
    typeof raw.createdAt === 'number' && Number.isFinite(raw.createdAt) ? raw.createdAt : null
  const rejectCode = text(raw.rejectCode) ?? text(raw.reasonCode)
  const trace = traceOf(raw.trace ?? raw.exchangeIds)
  const kisSnapshotId = text(raw.kisSnapshotId)
  const admitClass = text(raw.admitClass)
  const derived = internalLeadCustodyOf({
    kisSnapshotId,
    admitClass,
    rejectCode,
    exchangeIds: trace.map(t => t.exchangeId),
  })
  const declaredUnsealed = raw.custody !== undefined && raw.custody !== 'kis_sealed'
  return {
    id,
    findingId: text(raw.findingId),
    title,
    origin: text(raw.origin) ?? '',
    rejectCode,
    missingFact: text(raw.missingFact),
    witnessKind: text(raw.witnessKind),
    gap: text(raw.gap) ?? text(raw.reason),
    trace,
    state: raw.state === 'dismissed' || raw.status === 'dismissed' ? 'dismissed' : 'open',
    createdAt,
    custody: declaredUnsealed ? 'unsealed_explore' : derived,
    kisSnapshotId,
    admitClass,
  }
}

/** Projects an unverified finding row into a lead (structured codes read only when present). */
function leadFromFinding(f: LeadFindingInput, dismissed: boolean): RunLead {
  const extra = f as LeadFindingInput & Record<string, unknown>
  return {
    id: 'finding:' + f.id,
    findingId: f.id,
    title: text(f.title) ?? 'Untitled lead',
    origin: f.origin,
    rejectCode: text(extra.rejectCode) ?? text(extra.reasonCode),
    missingFact: text(extra.missingFact),
    witnessKind: text(extra.witnessKind),
    gap: text(f.runtimeProofGap) ?? text(f.verification),
    trace: traceOf(f.exchangeIds),
    state: dismissed ? 'dismissed' : 'open',
    createdAt: typeof extra.createdAt === 'number' ? extra.createdAt : null,
    custody: 'unsealed_explore',
    kisSnapshotId: null,
    admitClass: null,
  }
}

/**
 * Every lead for a run: persisted `detail.leads` (when Wave 1 ships them) plus unverified findings
 * not already represented, open leads first. `findings` should be the projection's unverified rows
 * (scope- and dedup-filtered); `dismissedFindingIds` marks rows the operator suppressed (false
 * positive / accepted risk). Replay-dismissed findings (`status: dismissed`) are never leads.
 */
export function projectRunLeads(input: {
  leads?: unknown
  findings: readonly LeadFindingInput[]
  dismissedFindingIds?: ReadonlySet<string>
}): RunLead[] {
  const persisted = (Array.isArray(input.leads) ? input.leads : [])
    .map(normalizePersistedLead)
    .filter((l): l is RunLead => l !== null)
  const covered = new Set(persisted.map(l => l.findingId).filter(Boolean))
  const fromFindings = input.findings
    .filter(f => LEAD_FINDING_STATUSES.has(f.status) && !covered.has(f.id))
    .map(f => leadFromFinding(f, input.dismissedFindingIds?.has(f.id) ?? false))
  return [...persisted, ...fromFindings].sort(
    (a, b) =>
      Number(a.state === 'dismissed') - Number(b.state === 'dismissed') ||
      a.title.localeCompare(b.title),
  )
}

/** Split internal leads by custody, preserving order within each class. */
export function groupLeadsByCustody(leads: readonly RunLead[]): LeadsByCustody {
  const out: LeadsByCustody = { kisSealed: [], unsealedExplore: [] }
  for (const lead of leads) {
    switch (lead.custody) {
      case 'kis_sealed':
        out.kisSealed.push(lead)
        break
      case 'unsealed_explore':
        out.unsealedExplore.push(lead)
        break
      default:
        assertNever(lead.custody, 'InternalLeadCustody')
    }
  }
  return out
}

/** Open (non-dismissed) lead count. */
export const openLeadCount = (leads: readonly RunLead[]): number =>
  leads.filter(l => l.state === 'open').length

/** Run-summary lead count: Wave 1's optional `leadsCount`, else 0 (never inferred from totals). */
export function runLeadsCount(run: object): number {
  const n = (run as { leadsCount?: unknown }).leadsCount
  return typeof n === 'number' && Number.isFinite(n) && n > 0 ? Math.floor(n) : 0
}

/**
 * Confirmed-vs-leads label for run lists: "2 confirmed", "0 confirmed · 3 leads",
 * "2 confirmed · 1 lead". Leads never fold into a "findings" total.
 */
export function confirmedLeadsLabel(confirmed: number, leads: number): string {
  const l = Math.max(0, Math.floor(leads))
  const leadPart = l > 0 ? ` · ${l.toLocaleString('en-US')} ${l === 1 ? 'lead' : 'leads'}` : ''
  return `${Math.max(0, Math.floor(confirmed)).toLocaleString('en-US')} confirmed${leadPart}`
}
