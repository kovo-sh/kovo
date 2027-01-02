/**
 * Agentic matrix ledger: one per-run row per collected cell, optionally promoted to a committed ledger
 * (split from `benchmark-agentic-matrix.ts`, which re-exports the public symbols).
 */
import {
  appendPerRunLedgerRow,
  type EffectiveConfigSnapshot,
  type LedgerRow,
  promoteLedgerRows,
} from './bench-ledger.ts'
import type { MatrixCellResult } from './benchmark-agentic-matrix-results.ts'
import { buildLedgerRow, ScorecardReader } from './score-primitives.ts'

export function writeAgenticMatrixLedgerRows(input: {
  results: readonly MatrixCellResult[]
  recordedAt: string
  gitSha: string
  dirty: boolean
  benchmarkVersion: string
  effectiveConfigHash: string
  effectiveConfig?: EffectiveConfigSnapshot
  certifying: boolean
  runId?: string
  runsDir?: string
  ledgerPath?: string | null
  noLedger?: boolean
  repoRoot?: string
}): { perRunPath: string; rows: LedgerRow[] } {
  if (input.noLedger) return { perRunPath: '', rows: [] }
  const rows: LedgerRow[] = []
  let perRunPath = ''
  const runId =
    input.runId ?? `agentic-matrix-${input.recordedAt.replace(/[:.]/g, '-')}-${process.pid}`
  for (const cellResult of input.results) {
    const llm = cellResult.modelMode === 'deterministic-no-llm' ? 'deterministic-no-llm' : 'agentic'
    const cellEffectiveConfig = cellResult.effectiveConfig ?? input.effectiveConfig
    const hasObservedConfig =
      Boolean(cellEffectiveConfig) && cellResult.effectiveConfigObserved !== false
    const cellEffectiveConfigHash = cellResult.effectiveConfigHash ?? input.effectiveConfigHash
    const normalized = ScorecardReader.read(
      {
        app: cellResult.app,
        seed: cellResult.seed,
        seedSet: cellResult.seedSet,
        mode: cellResult.mode,
        llm,
        targets: cellResult.targets,
        confirmed: cellResult.confirmed,
        precision: cellResult.precision,
        rawPrecision: cellResult.rawPrecision,
        strictPrecision: cellResult.strictPrecision,
        decoys: cellResult.decoys,
        decoyFalsePositives: cellResult.decoyFp,
        unmatchedFalsePositives: cellResult.unmatchedFp,
        misclassifiedCount: cellResult.misclassifiedCount ?? 0,
        totalCostUsd: cellResult.costUsd,
        durationMs: cellResult.wallMs,
      },
      {
        failed: !cellResult.ok || cellResult.cellState === 'failed_inert',
        inert: cellResult.inert,
        configError: cellResult.configError,
        exitCode: cellResult.exitCode,
        error: cellResult.error,
      },
    )
    const built = buildLedgerRow({
      cell: normalized,
      recordedAt: input.recordedAt,
      suite: 'realistic-bench',
      gitSha: input.gitSha,
      dirty: input.dirty,
      benchmarkVersion: input.benchmarkVersion,
      effectiveConfigHash: cellEffectiveConfigHash,
      ...(cellEffectiveConfig ? { effectiveConfig: cellEffectiveConfig } : {}),
      app: cellResult.app,
      split: cellResult.seedSet,
      mode: cellResult.mode,
      llm,
      seed: cellResult.seed,
      repeat: 1,
      certifying: input.certifying && hasObservedConfig && normalized.state !== 'failed_inert',
      reportable:
        hasObservedConfig && !(cellEffectiveConfig?.wordlistOn ?? cellResult.wordlistOn ?? false),
      costUsd: cellResult.costUsd,
      durationMs: cellResult.wallMs,
      ...(!hasObservedConfig ? { notes: ['missing_observed_effective_config'] } : {}),
    })
    const row: LedgerRow = {
      ...built,
      ...(hasObservedConfig
        ? {}
        : { status: 'INVALID' as const, certifying: false, reportable: false, recall: null }),
      workerImageId: cellResult.workerImageId ?? cellEffectiveConfig?.workerImageId ?? null,
      workerSourceHash:
        cellResult.workerSourceHash ?? cellEffectiveConfig?.workerSourceHash ?? null,
      ...((cellResult.sdkVersion ?? cellEffectiveConfig?.sdkVersion)
        ? { sdkVersion: cellResult.sdkVersion ?? cellEffectiveConfig?.sdkVersion ?? null }
        : {}),
    }
    const appended = appendPerRunLedgerRow(row, {
      runId,
      runsDir: input.runsDir,
      repoRoot: input.repoRoot,
    })
    perRunPath = appended.path
    rows.push(appended.row)
  }
  const promoteTarget = input.ledgerPath
  if (promoteTarget && perRunPath) {
    promoteLedgerRows(perRunPath, {
      targetLedgerPath: promoteTarget,
      repoRoot: input.repoRoot,
    })
  }
  return { perRunPath, rows }
}
