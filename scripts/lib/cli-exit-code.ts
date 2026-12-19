/** CLI exit-code + summary classification (split from `scripts/cli.ts`; re-exported there). */
import type { Finding } from '../../src/domain.ts'
import { projectRunFindings, type OperatorTriageOverlay } from '../../src/findings-view.ts'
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
