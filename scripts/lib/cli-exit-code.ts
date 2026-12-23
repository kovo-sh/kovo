/** CLI exit-code + summary classification (split from `scripts/cli.ts`; re-exported there). */
import type { Finding } from '../../src/domain.ts'
import { projectRunFindings, type OperatorTriageOverlay } from '../../src/findings-view.ts'
import type { ExportedTierCounts } from '../../src/lead.ts'
import type { SarifLog } from '../../src/server/sarif-export.ts'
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
 * Review rows (`kind: 'review'`: Tier 2 Judged, Tier 3 Source-Evidenced) are never reportable, so they never raise
 * exit 2, never mask an incomplete-run exit 1, and never inflate confirmed counts.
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
  /** The run's `leads.json` tier counts (`ReviewedLeadsDocument.tierCounts`). */
  readonly reviewedTierCounts: Omit<ExportedTierCounts, 'tier1Proved'>
}

export interface CliTierSummary {
  readonly findingsTotal: number
  readonly confirmedCount: number
  readonly judgedCount: number
  readonly sourceEvidencedCount: number
  /** Additive keys: unreviewed leads are internal, so neither ever counts a user-facing row. */
  readonly runtimeEvidencedLeadsCount: 0
  readonly unverifiedLeadsCount: 0
  readonly tierCounts: ExportedTierCounts
}

/**
 * `summary.json` tier projection, agreeing with SARIF `tierCounts` and `leads.json`: `confirmedCount` is Tier 1 Proved
 * only; Tier 2 Judged and Tier 3 Source-Evidenced are advisory (never confirmed, never in `findingsTotal`, never an exit
 * code).
 */
export function buildCliTierSummary(input: CliTierSummaryInput): CliTierSummary {
  const { sarifReportable, reviewedTierCounts } = input
  const confirmedCount = sarifReportable.filter(f => f.runtimeConfirmed).length
  return {
    findingsTotal: sarifReportable.length,
    confirmedCount,
    judgedCount: reviewedTierCounts.tier15Judged,
    sourceEvidencedCount: reviewedTierCounts.tier3SourceEvidenced,
    runtimeEvidencedLeadsCount: 0,
    unverifiedLeadsCount: 0,
    tierCounts: { tier1Proved: confirmedCount, ...reviewedTierCounts },
  }
}
