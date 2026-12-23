/** CLI exit-code + summary classification (split from `scripts/cli.ts`; re-exported there). */
import type { Finding } from '../../src/domain.ts'
import { projectRunFindings, type OperatorTriageOverlay } from '../../src/findings-view.ts'
import { classifyLeadExportTier, type ExportedTierCounts } from '../../src/lead.ts'
import type { SarifLog } from '../../src/server/sarif-export.ts'
import type { StoredPolicyCorroboratedAssessment } from '../../src/server/storage/repos/policy-corroborated-assessments.ts'
import type { StoredVerificationLead } from '../../src/server/storage/repos/verification-leads.ts'
import type { FailOnSeverity } from './cli-args.ts'

const SEVERITY_ORDER: Record<string, number> = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
}

type ExitCodeFindingRow = {
  id?: string
  origin?: string
  status: string
  severity: Finding['severity'] | string
  verificationTier?: string | null
  verificationStatus?: string | null
  supersededByFindingId?: string | null
  operatorTriage?: OperatorTriageOverlay | null
  sourceOrigins?: readonly string[] | null
  assetId?: string | null
  chainFactIds?: readonly string[] | null
}

/**
 * One authoritative classifier for CLI exit codes and summary counts: every row goes through
 * `projectRunFindings`, so unverified leads (needs_review / pending / inconclusive / dismissed, or
 * `confirmed` rows whose verification class is not runtime-confirmed) can never fail CI.
 */
export function projectCliFindings(
  findings: ReadonlyArray<ExitCodeFindingRow>,
  approvedOrigins?: readonly string[],
) {
  return projectRunFindings(
    findings.map((f, i) => ({
      ...f,
      id: f.id ?? `cli-row-${i}`,
      origin: f.origin ?? '',
      severity: String(f.severity),
    })),
    approvedOrigins ? { approvedOrigins } : {},
  )
}

export function determineExitCode(
  findings: ReadonlyArray<ExitCodeFindingRow>,
  failOn: FailOnSeverity,
  runStatus?: string,
  approvedOrigins?: readonly string[],
): 0 | 1 | 2 {
  const view = projectCliFindings(findings, approvedOrigins)
  return exitCodeForReportable(
    view.reportable.map(item => item.effectiveSeverity),
    failOn,
    runStatus,
  )
}

/**
 * Reportable (confirmed + static advisory, never suppressed/superseded/out-of-scope) results of an emitted SARIF log.
 * Tier-2 review rows (`kind: 'review'`, opt-in `includeLeads` stored verification leads) are never reportable, so they
 * never raise exit 2, never mask an incomplete-run exit 1, and never inflate confirmed counts.
 */
export function sarifReportableFindings(
  log: SarifLog,
): Array<{ id: string; severity: string; runtimeConfirmed: boolean }> {
  return log.runs.flatMap(run =>
    (run.results ?? []).flatMap(result => {
      const kovo = result.properties?.kovo
      const section = kovo?.tierSection
      if (result.kind === 'review' || result.suppressions?.length) return []
      if (section !== 'confirmed' && section !== 'static_advisory') return []
      const severity = String(kovo?.effectiveSeverity ?? 'medium')
      return [
        { id: String(kovo?.findingId ?? ''), severity, runtimeConfirmed: section === 'confirmed' },
      ]
    }),
  )
}

/**
 * BH1-02: CI exit code from the SARIF log the scan emits, so the exit code and `summary.json` can
 * never disagree with SARIF (operator triage, superseded rows, scope/goalRevision, severityOverride).
 */
export function determineExitCodeFromSarif(
  log: SarifLog,
  failOn: FailOnSeverity,
  runStatus?: string,
): 0 | 1 | 2 {
  return exitCodeForReportable(
    sarifReportableFindings(log).map(f => f.severity),
    failOn,
    runStatus,
  )
}

function exitCodeForReportable(
  severities: readonly string[],
  failOn: FailOnSeverity,
  runStatus?: string,
): 0 | 1 | 2 {
  const threshold = SEVERITY_ORDER[failOn] ?? SEVERITY_ORDER.high
  if (severities.some(sev => (SEVERITY_ORDER[sev] ?? 0) >= threshold)) return 2
  // Per SPEC-v3 §4.7A: exit 0 ONLY on complete runs; incomplete/stopped/paused/budget_paused/failed runs exit 1.
  if (runStatus && runStatus !== 'complete') {
    return 1
  }
  return 0
}

export interface CliTierSummaryInput {
  /** `sarifReportableFindings(log)`: only `runtimeConfirmed` rows are Tier 1 Proved. */
  readonly sarifReportable: readonly { readonly runtimeConfirmed: boolean }[]
  /** Finding-backed unverified leads (`selectUnverifiedLeads`): always Tier 3. */
  readonly unverifiedLeadsCount: number
  /** Live, in-scope stored `verification_leads` rows (`selectStoredLeads`). */
  readonly storedLeads: readonly StoredVerificationLead[]
  /** In-scope Tier 1.5 Judged assessments; a corroborated stored lead counts only as Judged. */
  readonly judgedAssessments: readonly StoredPolicyCorroboratedAssessment[]
}

export interface CliTierSummary {
  readonly findingsTotal: number
  readonly confirmedCount: number
  readonly judgedCount: number
  readonly runtimeEvidencedLeadsCount: number
  readonly unverifiedLeadsCount: number
  readonly tierCounts: ExportedTierCounts
}

/**
 * `summary.json` four-tier projection, agreeing with SARIF `tierCounts` and `leads.json`: `confirmedCount` is Tier 1
 * Proved only; Tier 1.5 / 2 / 3 are advisory (never confirmed, never an exit code). `unverifiedLeadsCount` is every
 * non-Judged lead (Tier 2 + Tier 3), matching `leads.json#unverifiedLeadsCount`.
 */
export function buildCliTierSummary(input: CliTierSummaryInput): CliTierSummary {
  const judgedLeadIds = new Set(input.judgedAssessments.map(a => a.leadId))
  const stored = new Map<string, StoredVerificationLead>()
  for (const lead of input.storedLeads)
    if (!judgedLeadIds.has(lead.id) && !stored.has(lead.id)) stored.set(lead.id, lead)
  const tier2RuntimeEvidenced = [...stored.values()].filter(
    lead => classifyLeadExportTier(lead) === 'tier_2_runtime_evidenced',
  ).length
  const tier3Unverified = input.unverifiedLeadsCount + stored.size - tier2RuntimeEvidenced
  const confirmedCount = input.sarifReportable.filter(f => f.runtimeConfirmed).length
  return {
    findingsTotal: input.sarifReportable.length,
    confirmedCount,
    judgedCount: judgedLeadIds.size,
    runtimeEvidencedLeadsCount: tier2RuntimeEvidenced,
    unverifiedLeadsCount: tier2RuntimeEvidenced + tier3Unverified,
    tierCounts: {
      tier1Proved: confirmedCount,
      tier15Judged: judgedLeadIds.size,
      tier2RuntimeEvidenced,
      // No reviewed Tier 3 row reaches `summary.json` yet, and every stored lead is still user-facing.
      tier3SourceEvidenced: 0,
      tier3Unverified,
      internalInvestigationLeads: 0,
    },
  }
}
