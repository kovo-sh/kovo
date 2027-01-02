/**
 * Agentic benchmark matrix (v5 M6 measurement).
 *
 * Runs app x seed x mode cells in parallel child processes. Every cell gets its own
 * artifact directory and an isolated Kovo data dir initialized from --data-dir, so
 * cells never contend for the source Store lock. Agentic cells require a
 * worker-session-capable verifier (`--verifier docker`); the matrix fails closed when a
 * cell is inert, when worker sessions cannot be opened, or when a preflight/lock error
 * occurs.
 *
 * Only structured scorecard/meta JSON is read back. Raw child output is never printed
 * or persisted; failures are summarized to a single short reason.
 *
 * Usage:
 *   newgrp docker -c 'KOVO_ALLOW_LOCAL_LAB=1 node scripts/benchmark-agentic-matrix.ts \
 *     --apps acme-saas,shopflow,opsportal --seeds 1,1000042 --modes white-box \
 *     --data-dir "$HOME/guardian-data" --verifier docker \
 *     --budget-usd 5 --max-duration-ms 1200000 --concurrency 3 \
 *     --out-dir /tmp/agentic-matrix'
 *
 * Held-out seeds (>= 1000000) require KOVO_RB_HELDOUT_SALT (>= 16 chars, never
 * logged or committed). `--smoke` is the CI preset: 90 s wall cap, $0.25 budget.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { computeBenchmarkVersion, HELDOUT_SEED_FLOOR, resolveGitState } from './bench-ledger.ts'
import {
  DEFAULT_MAX_ACTIVE_WORKERS,
  DEFAULT_MIN_FREE_MEM_GB,
  MATRIX_USAGE,
  type MatrixArgs,
  parseMatrixArgs,
} from './benchmark-agentic-matrix-args.ts'
import {
  buildCells,
  type CellExecutor,
  cellGroups,
  cellRunLabel,
  type MatrixCell,
  prepareGatedCellDataDirs,
  spawnCell,
} from './benchmark-agentic-matrix-cells.ts'
import { writeAgenticMatrixLedgerRows } from './benchmark-agentic-matrix-ledger.ts'
import {
  collectCellResult,
  type MatrixCellResult,
  matrixExitCode,
  renderMatrixSummary,
  renderMatrixTable,
  renderParallelStatus,
  summarizeMatrix,
  unlaunchedCellResult,
} from './benchmark-agentic-matrix-results.ts'
import { CellReaper, ModelGate, ResourceGuard } from './benchmark-parallel.ts'
import { resolveObservedEffectiveConfigForRunner } from './benchmark-realistic.ts'
import { recordMatrixSeedExposure } from './lib/heldout-seed-exposure.ts'
import { stampCertifyCohort } from './lib/matrix-certify-cohort.ts'

export {
  DEFAULT_MATRIX_BUDGET_USD,
  DEFAULT_MATRIX_CONCURRENCY,
  DEFAULT_MATRIX_MAX_DURATION_MS,
  DEFAULT_MAX_ACTIVE_WORKERS,
  DEFAULT_MIN_FREE_MEM_GB,
  MATRIX_KNOWN_APPS,
  MATRIX_KNOWN_MODES,
  MATRIX_KNOWN_VERIFIERS,
  MATRIX_USAGE,
  type MatrixApp,
  type MatrixArgs,
  type MatrixMode,
  type MatrixVerifier,
  parseMatrixArgs,
  SMOKE_BUDGET_USD,
  SMOKE_MAX_DURATION_MS,
} from './benchmark-agentic-matrix-args.ts'
export {
  buildCells,
  cellArtifactPaths,
  cellChildArgs,
  cellEnv,
  type CellExecutor,
  type CellRunOutcome,
  type MatrixCell,
  prepareGatedCellDataDirs,
  spawnCell,
} from './benchmark-agentic-matrix-cells.ts'
export { writeAgenticMatrixLedgerRows } from './benchmark-agentic-matrix-ledger.ts'
export {
  type AssignmentCounts,
  collectCellResult,
  type FunnelCounts,
  type MatrixCellResult,
  matrixExitCode,
  type MatrixTotals,
  type ParallelStatus,
  renderMatrixSummary,
  renderMatrixTable,
  renderParallelStatus,
  summarizeChildFailure,
  summarizeMatrix,
} from './benchmark-agentic-matrix-results.ts'
export { HELDOUT_SEED_FLOOR, recordMatrixSeedExposure }

export interface MatrixRunHooks {
  /** Called before a cell launches (RAM/worker watermark guard). A rejection stops all further launches and aborts `signal`. */
  beforeCell?: (cell: MatrixCell, signal: AbortSignal) => Promise<void> | void
  /** Called after a cell completes (cell-labeled reaping). */
  afterCell?: (cell: MatrixCell, result: MatrixCellResult) => Promise<void> | void
}

/**
 * Run cells with bounded concurrency; injectable executor keeps scheduling testable. A rejected `beforeCell` stops
 * further launches but never loses paid work: running cells finish, and each unlaunched cell gets a failed result.
 */
export async function runMatrix(
  args: MatrixArgs,
  execute: CellExecutor = spawnCell,
  hooks: MatrixRunHooks = {},
): Promise<MatrixCellResult[]> {
  const cells = buildCells(args)
  mkdirSync(args.outDir, { recursive: true, mode: 0o700 })
  const results: MatrixCellResult[] = []
  const launches = new AbortController()
  let next = 0
  const width = Math.min(args.concurrency, cells.length)
  const worker = async (): Promise<void> => {
    while (next < cells.length) {
      const cell = cells[next]!
      next += 1
      try {
        launches.signal.throwIfAborted()
        await hooks.beforeCell?.(cell, launches.signal)
        // Another worker's check may have failed while this one was waiting.
        launches.signal.throwIfAborted()
      } catch (error) {
        launches.abort(error) // keeps the first reason
        const { reason } = launches.signal
        results.push(unlaunchedCellResult(cell, args, reason instanceof Error ? reason.message : String(reason)))
        continue
      }
      let result: MatrixCellResult
      try {
        const outcome = await execute(cell, args)
        result = collectCellResult(cell, args, outcome)
      } catch (error) {
        result = collectCellResult(cell, args, {
          exitCode: null,
          runtimeMs: 0,
          output: `error: ${error instanceof Error ? error.message : String(error)}`,
        })
      }
      results.push(result)
      try { await hooks.afterCell?.(cell, result) } catch { /* reaping is best-effort */ }
    }
  }
  await Promise.all(Array.from({ length: width }, worker))
  return results.sort((a, b) => a.app.localeCompare(b.app) || a.seed - b.seed || a.mode.localeCompare(b.mode))
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  let args: MatrixArgs
  try {
    args = parseMatrixArgs(argv)
  } catch (error) {
    process.stderr.write(`error: ${error instanceof Error ? error.message : String(error)}\n`)
    return 2
  }
  if (args.help) {
    process.stdout.write(MATRIX_USAGE)
    return 0
  }
  if (!args.noLlm && !args.dataDir) {
    process.stderr.write('error: agentic matrix needs --data-dir (or KOVO_DATA_DIR) with an enabled model profile\n')
    return 2
  }
  // Worker sessions need the Docker backend; a model profile + local-jq is inert, so fail fast.
  if (!args.noLlm && args.verifier === 'local-jq') {
    process.stderr.write('error: agentic cells need worker sessions: use --verifier docker (local-jq cannot run agents)\n')
    return 2
  }
  const started = Date.now()
  const { runId } = args
  // Provenance is resolved once, before any spend: a certifying ledger row refuses a dirty tree, so fail
  // now rather than after the matrix budget; the exposure registry write below never flips `dirty`.
  const gitState = resolveGitState()
  if (args.certifying && !args.noLedger && gitState.dirty) {
    process.stderr.write('error: certifying held-out runs need a clean git tree (commit or stash first, or pass --no-ledger)\n')
    return 2
  }
  try {
    recordMatrixSeedExposure(args, runId, gitState.gitSha)
  } catch (error) {
    process.stderr.write(`error: held-out seed exposure not recorded: ${error instanceof Error ? error.message : String(error)}\n`)
    return 2
  }
  mkdirSync(args.outDir, { recursive: true, mode: 0o700 })
  let gate: ModelGate | undefined
  const cells = buildCells(args)
  const reaper = new CellReaper(cells.map(cell => cellRunLabel(runId, cell)))
  // Signals reap every cell group; any exit path (incl. CellReaper's process.exit) SIGKILLs survivors.
  const unbindCellGroups = cellGroups.bindProcessTeardown()
  const guard = new ResourceGuard({
    minFreeMemBytes: (args.minFreeMemGb ?? DEFAULT_MIN_FREE_MEM_GB) * 1024 ** 3,
    maxActiveWorkers: args.maxActiveWorkers ?? DEFAULT_MAX_ACTIVE_WORKERS,
    onPause: event => process.stderr.write(
      `[matrix] paused: ${event.reason} (${(event.memAvailableBytes / 1024 ** 3).toFixed(1)}GiB free, `
      + `${event.activeWorkers} workers)\n`,
    ),
    onResume: event => process.stderr.write(`[matrix] resumed: ${event.reason} cleared\n`),
  })
  let orphans: number | null = null
  try {
    if (!args.noLlm && args.modelGate !== false) {
      gate = new ModelGate({ maxInFlightStreams: args.maxInFlightStreams ?? 28 })
      await gate.start()
      const dataDirOverrides = prepareGatedCellDataDirs(args, gate)
      const credentialsDirOverride = process.env.KOVO_CREDENTIALS_DIR?.trim()
        ? resolve(process.env.KOVO_CREDENTIALS_DIR.trim())
        : (args.dataDir ? resolve(args.dataDir, 'credentials') : undefined)
      args = {
        ...args,
        dataDirOverrides,
        ...(credentialsDirOverride ? { credentialsDirOverride } : {}),
      }
      process.stdout.write(`[matrix] model gate 127.0.0.1:${gate.port} maxInFlight=${gate.stats().limit}\n`)
    }
    reaper.install()
    const results = await runMatrix(args, spawnCell, {
      beforeCell: (_cell, signal) => guard.waitForCapacity(signal),
      afterCell: async cell => { await reaper.reap(cellRunLabel(runId, cell)) },
    })
    // Reap once more after the last cell (its exit hook may still be finishing) before counting.
    await reaper.reapAll()
    await new Promise(resolvePromise => setTimeout(resolvePromise, 250))
    orphans = await reaper.orphans()
    const totals = summarizeMatrix(results)
    // --certify certifies the whole planned cohort or nothing: a lost/failed cell stamps the run non-certifying.
    const cohort = stampCertifyCohort({
      certifyRequested: args.certifying,
      nonCertifyingReason: args.nonCertifyingReason ?? null,
      expected: cells,
      results,
    })
    const { benchmarkVersion } = computeBenchmarkVersion('realistic-bench')
    const firstObservedCell = results.find(r => Boolean(r.effectiveConfig) && r.effectiveConfigObserved !== false)
    const cfgResolved = resolveObservedEffectiveConfigForRunner({
      observed: firstObservedCell?.effectiveConfig ?? null,
      deterministicOnly: args.noLlm,
      environment: 'local-lab',
      approvalPolicy: 'auto_review',
      verifierBackend: firstObservedCell?.verifierBackend && firstObservedCell.verifierBackend !== 'unknown'
        ? firstObservedCell.verifierBackend
        : args.verifier,
      mode: firstObservedCell?.mode ?? args.modes.join(','),
      workerImageId: firstObservedCell?.workerImageId ?? null,
      workerSourceHash: firstObservedCell?.workerSourceHash ?? null,
      sdkVersion: firstObservedCell?.sdkVersion ?? null,
    })
    const effectiveConfigHash = firstObservedCell?.effectiveConfigHash ?? cfgResolved.effectiveConfigHash
    const effectiveConfig = cfgResolved.effectiveConfig
    const matrix = {
      generatedAt: new Date().toISOString(),
      gitSha: gitState.gitSha,
      dirty: gitState.dirty,
      benchmarkVersion,
      effectiveConfigHash,
      certifying: cohort.certifying,
      nonCertifyingReason: cohort.nonCertifyingReason,
      ...(cohort.kind === 'incomplete'
        ? { missingCells: cohort.missingCells, failedCells: cohort.failedCells, invalidCells: cohort.invalidCells }
        : {}),
      wallMs: Date.now() - started,
      args: {
        apps: args.apps, seeds: args.seeds, modes: args.modes, budgetUsd: args.budgetUsd,
        maxDurationMs: args.maxDurationMs, concurrency: args.concurrency, noLlm: args.noLlm,
        verifier: args.verifier, smoke: args.smoke, dataDir: args.dataDir ?? null,
        allowBurnedDev: Boolean(args.allowBurnedDev),
        maxInFlightStreams: args.maxInFlightStreams ?? 28,
        minFreeMemGb: args.minFreeMemGb ?? DEFAULT_MIN_FREE_MEM_GB,
        maxActiveWorkers: args.maxActiveWorkers ?? DEFAULT_MAX_ACTIVE_WORKERS,
      },
      parallel: {
        gate: gate?.stats() ?? null,
        pauses: guard.events,
        orphans,
      },
      totals,
      cells: results,
    }
    const outPath = resolve(args.outDir, 'matrix.json')
    writeFileSync(outPath, `${JSON.stringify(matrix, null, 2)}\n`, { mode: 0o600 })
    // Default per-run ledger writing (gitignored benchmarks/results/runs/<run-id>.jsonl);
    // explicit promotion to committed ledger via --ledger [path].
    writeAgenticMatrixLedgerRows({
      results,
      recordedAt: matrix.generatedAt,
      gitSha: gitState.gitSha,
      dirty: gitState.dirty,
      benchmarkVersion,
      effectiveConfigHash,
      effectiveConfig,
      certifying: cohort.certifying,
      runId,
      ledgerPath: args.ledgerPath,
      noLedger: args.noLedger,
    })
    process.stdout.write(`[matrix] ${results.length} cell(s) -> ${outPath}\n`)
    process.stdout.write(`${renderMatrixTable(results)}\n${renderMatrixSummary(totals)}\n`)
    process.stdout.write(`${renderParallelStatus({
      gate: gate?.stats() ?? null,
      gatePort: gate?.port ?? null,
      pauses: guard.events.map(event => ({
        at: event.at, reason: event.reason,
        memGiB: event.memAvailableBytes / 1024 ** 3, workers: event.activeWorkers,
        ...(event.resumedAt !== undefined ? { resumedAt: event.resumedAt } : {}),
      })),
      orphans,
    })}\n`)
    if (cohort.kind === 'incomplete') {
      process.stderr.write(`error: --certify cohort incomplete; nothing certified: ${cohort.nonCertifyingReason}\n`)
      return Math.max(matrixExitCode(results), 1)
    }
    return matrixExitCode(results)
  } catch (error) {
    process.stderr.write(`error: ${error instanceof Error ? error.message : String(error)}\n`)
    return 2
  } finally {
    reaper.dispose()
    await cellGroups.reapAll()
    unbindCellGroups()
    await reaper.reapAll()
    await gate?.close()
  }
}

const isMain = process.argv[1] ? resolve(process.argv[1]) === fileURLToPath(import.meta.url) : false
if (isMain) {
  main().then(code => {
    process.exitCode = code
    // The matrix is a CLI: never let a stray keep-alive socket hold the process open after the
    // summary is written (all children have exited and cleanup is complete at this point).
    setTimeout(() => process.exit(code), 100)
  }).catch(error => {
    process.stderr.write(`error: ${error instanceof Error ? error.message : String(error)}\n`)
    process.exitCode = 1
    setTimeout(() => process.exit(1), 100)
  })
}
