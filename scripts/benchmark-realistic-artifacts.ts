// realistic-bench cell outputs: benchmark_runs row, scorecard artifacts, ledger rows and the run summary.
// Split out of scripts/benchmark-realistic.ts (the CLI entry point, which re-exports this module).

import { createHash } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type {
  AppName,
  BenchMode,
  Scorecard,
  StartedApp,
} from '../benchmarks/realistic-bench/lib/types.ts'
import { gradeRun, renderScorecard } from '../benchmarks/realistic-bench/run.ts'
import { Store } from '../src/server/store.ts'
import type { VerifierBackendKind, WorkerImageIdentity } from './benchmark-backend.ts'
import { VERIFY_RPC_SDK_VERSION } from '../src/server/orchestration/execution-lanes.ts'
import {
  appendPerRunLedgerRow,
  computeBenchmarkVersion,
  computeEffectiveConfig,
  extractObservedEffectiveConfig,
  promoteLedgerRows,
  resolveGitState,
} from './bench-ledger.ts'
import type { EffectiveConfigSnapshot, LedgerRow, ObservedEffectiveConfig } from './bench-ledger.ts'
import { buildLedgerRow } from './score-primitives.ts'
import type { RealisticArgs } from './benchmark-realistic-args.ts'
import { synthRunTurnOutcome, waitForTerminal } from './benchmark-realistic-cell-support.ts'
import type { CellMeta, CellResult, SynthBenchSession } from './benchmark-realistic-cell-support.ts'
import { cellSlug } from './benchmark-realistic-data-dir.ts'
import type { SnapshotRunMeta } from './benchmark-realistic-data-dir.ts'
import { collectRunEvents, runWorkerConcurrency } from './benchmark-realistic-diagnostics.ts'
import type { ModelInfo, RequestBudgetMeta } from './benchmark-realistic-diagnostics.ts'
import {
  buildFalsePositiveEvidence,
  withFalsePositiveEvidence,
  withScorecardReportability,
  withScorecardVersion,
} from './benchmark-realistic-findings.ts'
import type { ReconCacheMeta } from './benchmark-realistic-recon-cache.ts'

/** Sentinel hash stamped on INVALID rows when an Execution-backed run emitted no `run.effective_config` event. */
export const MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH = createHash('sha256')
  .update('kovo-effective-config:missing-observed')
  .digest('hex')

/**
 * Resolve effective config strictly from an engine-emitted `run.effective_config` event.
 * Never fabricates `effectiveConfig` from caller flags when `observed` is absent.
 */
export function resolveObservedEffectiveConfigForRunner(input: {
  observed: ObservedEffectiveConfig | null | undefined
  deterministicOnly: boolean
  environment?: string
  approvalPolicy?: string
  wordlistOn?: boolean
  verifierBackend: string
  mode: string
  workerImageId?: string | null
  workerSourceHash?: string | null
  sdkVersion?: string | null
  opaqueLabels?: boolean
  env?: NodeJS.ProcessEnv
  extra?: Record<string, string | number | boolean | null | undefined>
}): { observed: boolean; effectiveConfigHash: string; effectiveConfig?: EffectiveConfigSnapshot } {
  if (!input.observed) {
    return {
      observed: false,
      effectiveConfigHash: MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH,
      effectiveConfig: undefined,
    }
  }
  const mergedExtra = {
    ...(input.opaqueLabels ? { opaqueLabels: true } : {}),
    ...(input.extra ?? {}),
  }
  const { effectiveConfigHash, effectiveConfig } = computeEffectiveConfig({
    ...(input.env ? { env: input.env } : {}),
    observed: input.observed,
    deterministicOnly: input.deterministicOnly,
    environment: input.environment ?? 'local-lab',
    approvalPolicy: input.approvalPolicy ?? 'auto_review',
    ...(input.wordlistOn !== undefined ? { wordlistOn: input.wordlistOn } : {}),
    verifierBackend: input.verifierBackend,
    mode: input.mode,
    ...(input.workerImageId ? { workerImageId: input.workerImageId } : {}),
    ...(input.workerSourceHash ? { workerSourceHash: input.workerSourceHash } : {}),
    sdkVersion: input.sdkVersion ?? VERIFY_RPC_SDK_VERSION,
    ...(Object.keys(mergedExtra).length > 0 ? { extra: mergedExtra } : {}),
  })
  return { observed: true, effectiveConfigHash, effectiveConfig }
}

/**
 * Emit one realistic-bench cell ledger row to the gitignored per-run ledger by default
 * (`KOVO_LEDGER_ROOT` / `benchmarks/results/runs/<run-id>.jsonl`), optionally promoting to
 * `promoteLedgerPath`. Marks the row `INVALID` when observed `effectiveConfig` is missing.
 */
export function writeRealisticCellLedgerRow(input: {
  scorecard: Scorecard
  app: AppName
  split: 'dev' | 'held-out' | 'sealed'
  mode: BenchMode
  llm: 'agentic' | 'deterministic-no-llm'
  seed: number
  recordedAt: string
  gitSha: string
  dirty: boolean
  benchmarkVersion: string
  effectiveConfigHash: string
  effectiveConfig?: EffectiveConfigSnapshot
  observedEffectiveConfig: boolean
  inert: boolean
  conventionalWordlist: boolean
  /** A `--synth` cell: a scripted Synth-LLM served the model, so the row is never reportable or promoted. */
  synth: boolean
  durationMs: number
  workerImageId?: string | null
  workerSourceHash?: string | null
  sdkVersion?: string | null
  opaqueLabels?: boolean
  noLedger?: boolean
  promoteLedgerPath?: string
  runId?: string
  runsDir?: string
  repoRoot?: string
}): { perRunPath: string | null; row: LedgerRow | null } {
  if (input.noLedger) return { perRunPath: null, row: null }
  if (input.synth && input.promoteLedgerPath)
    throw new Error('a --synth (scripted Synth-LLM) cell is never promoted to a committed ledger')
  const card = input.scorecard
  const graded = card as typeof card & { validUnplantedCount?: number }
  const siteOutcomes: Record<string, string> = {}
  for (const v of card.vulns) siteOutcomes[v.siteId] = v.outcome
  const missingObserved = !input.observedEffectiveConfig || !input.effectiveConfig
  const notes: string[] = []
  if (missingObserved) notes.push('missing_observed_effective_config')
  if (input.opaqueLabels) notes.push('opaque_labels')
  if (input.synth) notes.push('synth_llm')
  const row = buildLedgerRow({
    cell: card as unknown as Record<string, unknown>,
    readMeta: {
      failed: missingObserved,
      inert: input.inert,
      app: input.app,
      seed: input.seed,
      split: input.split,
      mode: input.mode,
      llm: input.llm,
      durationMs: input.durationMs,
      ...(missingObserved ? { error: 'missing_observed_effective_config' } : {}),
    },
    suite: 'realistic-bench',
    recordedAt: input.recordedAt,
    gitSha: input.gitSha,
    dirty: input.dirty,
    benchmarkVersion: input.benchmarkVersion,
    effectiveConfigHash: input.effectiveConfigHash,
    ...(input.effectiveConfig ? { effectiveConfig: input.effectiveConfig } : {}),
    app: input.app,
    split: input.split,
    mode: input.mode,
    llm: input.llm,
    seed: input.seed,
    repeat: 1,
    certifying: false,
    reportable: !input.conventionalWordlist && !input.inert && !missingObserved && !input.synth,
    validUnplantedCount: graded.validUnplantedCount ?? 0,
    costUsd: card.totalCostUsd,
    durationMs: input.durationMs,
    siteOutcomes,
    notes,
  })
  const stampedRow: LedgerRow & { opaqueLabels?: boolean } = {
    ...row,
    workerImageId: input.workerImageId ?? input.effectiveConfig?.workerImageId ?? null,
    workerSourceHash: input.workerSourceHash ?? input.effectiveConfig?.workerSourceHash ?? null,
    sdkVersion: input.sdkVersion ?? input.effectiveConfig?.sdkVersion ?? VERIFY_RPC_SDK_VERSION,
    ...(input.opaqueLabels ? { opaqueLabels: true } : {}),
  }
  const runStem =
    input.runId ??
    `realistic-${input.app}-seed${input.seed}-${input.mode}-${input.recordedAt.replace(/[:.]/g, '-')}-${process.pid}`
  const appended = appendPerRunLedgerRow(stampedRow, {
    runId: runStem,
    runsDir: input.runsDir,
    repoRoot: input.repoRoot,
  })
  if (input.promoteLedgerPath) {
    promoteLedgerRows(appended.path, {
      targetLedgerPath: input.promoteLedgerPath,
      repoRoot: input.repoRoot,
    })
  }
  return { perRunPath: appended.path, row: appended.row }
}

/** Persist the cell's `benchmark_runs` row (routing config, funnel and cost). */
export function recordCellBenchmarkRun(input: {
  storage: Store
  args: RealisticArgs
  app: AppName
  seed: number
  gitSha: string
  started: StartedApp
  model: ModelInfo
  backendKind: VerifierBackendKind
  requestBudgets: RequestBudgetMeta
  wait: Awaited<ReturnType<typeof waitForTerminal>>
  recon: ReconCacheMeta
  snapshotMeta: SnapshotRunMeta
  card: ReturnType<typeof gradeRun>
  startedAt: number
  endedAt: number
}): void {
  const {
    storage,
    args,
    app,
    seed,
    gitSha,
    started,
    model,
    backendKind,
    requestBudgets,
    wait,
    recon,
    snapshotMeta,
    card,
    startedAt,
    endedAt,
  } = input
  storage.insertBenchmarkRun({
    suite: `realistic:${app}:${args.mode}`,
    gitSha,
    modelRoutingConfig: {
      mode: args.mode,
      seed,
      seedSet: started.plan.seedSet,
      llm: model.mode,
      profiles: model.profiles,
      verifierBackend: backendKind,
      cellConcurrency: args.concurrency,
      workerConcurrency: runWorkerConcurrency(args),
      maxRpsPerOrigin: args.maxRps,
      budgetUsd: args.budgetUsd,
      opaqueLabels: args.opaqueLabels,
      requestBudgets,
      timedOut: wait.timedOut,
      reconCache: recon.requested
        ? {
            key: recon.key,
            hit: recon.hit,
            refreshed: args.refreshRecon,
            phase0Skipped: recon.phase0Skipped,
          }
        : null,
      snapshot: {
        capture: snapshotMeta.capture.requested
          ? {
              directory: snapshotMeta.capture.directory,
              captured: snapshotMeta.capture.captured,
              checkpoints: snapshotMeta.capture.checkpoints,
            }
          : null,
        resume: snapshotMeta.resume.requested
          ? {
              loaded: snapshotMeta.resume.loaded,
              directory: snapshotMeta.resume.directory,
              capturedAt: snapshotMeta.resume.capturedAt,
              ageMs: snapshotMeta.resume.ageMs,
              skippedMs: snapshotMeta.resume.skippedMs,
              phase0Skipped: snapshotMeta.resume.phase0Skipped,
              heldOut: snapshotMeta.resume.seedSet === 'held-out',
            }
          : null,
      },
    },
    targetsTotal: card.targets,
    confirmedCount: card.confirmed,
    falsePositiveCount: card.decoyFalsePositives + card.unmatchedFalsePositives,
    funnelCounts: card.funnel,
    failureTaxonomy: card.failureBuckets,
    totalCostUsd: card.totalCostUsd,
    durationMs: endedAt - startedAt,
  })
}

/** Stamp versions onto meta, then write the scorecard JSON/markdown and the per-run ledger row. */
export function writeCellArtifacts(input: {
  storage: Store
  args: RealisticArgs
  app: AppName
  seed: number
  slug: string
  runId: string
  started: StartedApp
  model: ModelInfo
  backendKind: VerifierBackendKind
  workerImage: WorkerImageIdentity | null
  runEvents: ReturnType<typeof collectRunEvents>
  wait: Awaited<ReturnType<typeof waitForTerminal>>
  card: ReturnType<typeof gradeRun>
  meta: CellMeta
  falsePositiveEvidence: ReturnType<typeof buildFalsePositiveEvidence>
  synthSession: SynthBenchSession | undefined
  notes: string[]
  startedAt: number
  endedAt: number
}): { jsonPath: string; mdPath: string; metaPath: string } {
  const {
    storage,
    args,
    app,
    seed,
    slug,
    runId,
    started,
    model,
    backendKind,
    workerImage,
    runEvents,
    wait,
    card,
    meta,
    falsePositiveEvidence,
    synthSession,
    notes,
    startedAt,
    endedAt,
  } = input
  const { benchmarkVersion } = computeBenchmarkVersion('realistic-bench')
  const observedEffectiveConfig = extractObservedEffectiveConfig(runEvents)
  const cfgResolved = resolveObservedEffectiveConfigForRunner({
    observed: observedEffectiveConfig,
    deterministicOnly: args.noLlm,
    environment: 'local-lab',
    approvalPolicy: 'auto_review',
    wordlistOn: args.conventionalWordlist,
    verifierBackend: backendKind,
    mode: args.mode,
    workerImageId: workerImage?.imageId ?? null,
    workerSourceHash: workerImage?.sourceHash ?? null,
    sdkVersion: VERIFY_RPC_SDK_VERSION,
    opaqueLabels: args.opaqueLabels,
  })
  if (!cfgResolved.observed) {
    notes.push(
      'missing observed run.effective_config event (Execution-backed scorer requires observed config)',
    )
  }
  const { effectiveConfigHash, effectiveConfig } = cfgResolved
  const versionStamp = { benchmarkVersion, effectiveConfigHash }
  const metaRec = meta as unknown as Record<string, unknown>
  metaRec.benchmarkVersion = benchmarkVersion
  metaRec.effectiveConfigHash = effectiveConfigHash
  metaRec.effectiveConfigObserved = cfgResolved.observed
  if (effectiveConfig) metaRec.effectiveConfig = effectiveConfig
  metaRec.workerImageId = workerImage?.imageId ?? effectiveConfig?.workerImageId ?? null
  metaRec.workerSourceHash = workerImage?.sourceHash ?? effectiveConfig?.workerSourceHash ?? null
  metaRec.sdkVersion = effectiveConfig?.sdkVersion ?? VERIFY_RPC_SDK_VERSION
  // A --synth cell ran a scripted Synth-LLM, not a real model: never a VALID, reportable benchmark cell.
  const synth = args.synth !== undefined
  metaRec.status = meta.inert || !cfgResolved.observed || synth ? 'INVALID' : 'VALID'
  metaRec.reportable = !args.conventionalWordlist && !meta.inert && cfgResolved.observed && !synth
  const synthTelemetry = synthSession?.snapshot({
    runStatus: wait.status,
    ...synthRunTurnOutcome(storage, runId),
  })
  if (synthTelemetry) metaRec.synthTelemetry = synthTelemetry

  const jsonPath = join(args.outDir, `${slug}.json`)
  const mdPath = join(args.outDir, `${slug}.md`)
  const metaPath = join(args.outDir, `${slug}.meta.json`)
  writeFileSync(
    jsonPath,
    `${JSON.stringify(
      withScorecardVersion(
        withScorecardReportability(
          withFalsePositiveEvidence(
            {
              ...(card as unknown as Record<string, unknown>),
              ...(synthTelemetry ? { synthTelemetry } : {}),
            },
            falsePositiveEvidence,
          ),
          args.conventionalWordlist,
        ),
        versionStamp,
      ),
      null,
      2,
    )}\n`,
    { mode: 0o600 },
  )
  writeFileSync(mdPath, `${renderScorecard(card, 'md')}\n`, { mode: 0o600 })
  if (!args.noLedger) {
    const gitState = resolveGitState()
    writeRealisticCellLedgerRow({
      scorecard: card,
      app,
      split: started.plan.seedSet,
      mode: args.mode,
      llm: model.mode === 'agentic' ? 'agentic' : 'deterministic-no-llm',
      seed,
      recordedAt: new Date(endedAt).toISOString(),
      gitSha: gitState.gitSha,
      dirty: gitState.dirty,
      benchmarkVersion,
      effectiveConfigHash,
      effectiveConfig,
      observedEffectiveConfig: cfgResolved.observed,
      inert: meta.inert,
      conventionalWordlist: args.conventionalWordlist,
      synth,
      durationMs: endedAt - startedAt,
      workerImageId: workerImage?.imageId ?? effectiveConfig?.workerImageId ?? null,
      workerSourceHash: workerImage?.sourceHash ?? effectiveConfig?.workerSourceHash ?? null,
      sdkVersion: effectiveConfig?.sdkVersion ?? VERIFY_RPC_SDK_VERSION,
      opaqueLabels: args.opaqueLabels,
      promoteLedgerPath: args.ledgerPath,
    })
  }
  return { jsonPath, mdPath, metaPath }
}

export function writeSummary(outDir: string, results: CellResult[]): void {
  const cards = results.map(r => r.scorecard)
  const wordlistOn = results.some(r => r.meta.wordlistOn)
  const firstMeta = results[0]?.meta as unknown as Record<string, unknown> | undefined
  const benchmarkVersion =
    typeof firstMeta?.benchmarkVersion === 'string'
      ? firstMeta.benchmarkVersion
      : computeBenchmarkVersion('realistic-bench').benchmarkVersion
  const effectiveConfigHash =
    typeof firstMeta?.effectiveConfigHash === 'string'
      ? firstMeta.effectiveConfigHash
      : MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH
  const rendered = renderScorecard(cards, 'json')
  try {
    const parsed = JSON.parse(rendered) as unknown
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      writeFileSync(
        join(outDir, 'summary.json'),
        `${JSON.stringify(
          withScorecardVersion(
            withScorecardReportability(parsed as Record<string, unknown>, wordlistOn),
            { benchmarkVersion, effectiveConfigHash },
          ),
          null,
          2,
        )}\n`,
        { mode: 0o600 },
      )
    } else {
      writeFileSync(join(outDir, 'summary.json'), `${rendered}\n`, { mode: 0o600 })
    }
  } catch {
    writeFileSync(join(outDir, 'summary.json'), `${rendered}\n`, { mode: 0o600 })
  }
  writeFileSync(join(outDir, 'summary.md'), `${renderScorecard(cards, 'md')}\n`, { mode: 0o600 })
}

export function printSummary(results: CellResult[]): void {
  const pct = (n: number | null) => (n === null ? 'n/a' : `${(n * 100).toFixed(1)}%`)
  const lines = [
    '',
    'cell                             recall     precision  decoyFP  unmatchedFP  chain   budget',
    '-'.repeat(100),
  ]
  for (const r of results) {
    const c = r.scorecard
    const label = cellSlug(r.meta.app, r.meta.seed, r.meta.mode).padEnd(32)
    lines.push(
      `${label} ${`${c.confirmed}/${c.targets}`.padEnd(9)} ${pct(c.precision).padEnd(10)} ${String(c.decoyFalsePositives).padEnd(8)} ${String(c.unmatchedFalsePositives).padEnd(12)} ${`${c.chainsCompleted}/${c.chainsTotal}`.padEnd(7)} $${c.totalCostUsd.toFixed(4)}`,
    )
  }
  const totalTargets = results.reduce((n, r) => n + r.scorecard.targets, 0)
  const totalConfirmed = results.reduce((n, r) => n + r.scorecard.confirmed, 0)
  lines.push('-'.repeat(100))
  lines.push(
    `TOTAL confirmed ${totalConfirmed}/${totalTargets} (${pct(totalTargets ? totalConfirmed / totalTargets : 0)}) over ${results.length} cell(s)`,
  )
  process.stdout.write(`${lines.join('\n')}\n`)
}
