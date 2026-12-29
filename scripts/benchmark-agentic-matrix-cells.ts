/**
 * Agentic matrix cells: the app x seed x mode plan, artifact paths, per-cell environment, child CLI, gate-routed data
 * dirs and the child process itself (split from `benchmark-agentic-matrix.ts`, which re-exports the public symbols).
 */
import { createHash } from 'node:crypto'
import { resolve } from 'node:path'
import { HELDOUT_SEED_FLOOR } from './bench-ledger.ts'
import type { MatrixApp, MatrixArgs, MatrixMode } from './benchmark-agentic-matrix-args.ts'
import { cellLabel, type ModelGate, rewriteProfileEndpoints } from './benchmark-parallel.ts'
import { prepareIsolatedDataDir } from './benchmark-realistic.ts'
import { benchmarkProviderHooksPreloadArgs } from './lib/benchmark-provider-hooks.ts'
import { ProcessGroupSet, reapGroup } from './lib/process-group-reaper.mts'

export interface MatrixCell {
  app: MatrixApp
  seed: number
  mode: MatrixMode
  seedSet: 'dev' | 'held-out'
  label: string
}

/** Stable app -> seed -> mode ordering (the order cells are scheduled in). */
export function buildCells(args: Pick<MatrixArgs, 'apps' | 'seeds' | 'modes'>): MatrixCell[] {
  const cells: MatrixCell[] = []
  for (const app of args.apps) {
    for (const seed of args.seeds) {
      for (const mode of args.modes) {
        cells.push({
          app,
          seed,
          mode,
          seedSet: seed >= HELDOUT_SEED_FLOOR ? 'held-out' : 'dev',
          label: `${app}-seed${seed}-${mode}`,
        })
      }
    }
  }
  return cells
}

export function cellArtifactPaths(
  outDir: string,
  cell: MatrixCell,
): { dir: string; jsonPath: string; metaPath: string } {
  const dir = resolve(outDir, cell.label)
  return {
    dir,
    jsonPath: resolve(dir, `${cell.label}.json`),
    metaPath: resolve(dir, `${cell.label}.meta.json`),
  }
}

export interface CellRunOutcome {
  exitCode: number | null
  runtimeMs: number
  output: string
}

export type CellExecutor = (cell: MatrixCell, args: MatrixArgs) => Promise<CellRunOutcome>

function childEnv(base: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return { ...base, KOVO_ALLOW_LOCAL_LAB: '1' }
}

/**
 * Docker label of one cell's workers in one matrix invocation. The reaper force-removes every container that
 * carries it, so it names the run too: concurrent matrices of the same cell must not share it. The run digest
 * comes first because `cellLabel` truncates the end.
 */
export function cellRunLabel(runId: string, cell: Pick<MatrixCell, 'label'>): string {
  const run = createHash('sha256').update(runId).digest('hex').slice(0, 12)
  return cellLabel(`${run}-${cell.label}`)
}

/**
 * Per-cell environment: a docker cell label and run label unique to this run and cell, and a
 * cell-private data dir. Cells never share a data dir or a run label.
 */
export function cellEnv(
  cell: MatrixCell,
  args: Pick<MatrixArgs, 'runId' | 'dataDir' | 'outDir' | 'modelGate' | 'dataDirOverrides'> &
    Partial<Pick<MatrixArgs, 'noLlm' | 'credentialsDirOverride'>>,
  base: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const id = cellRunLabel(args.runId, cell)
  const env = childEnv(base)
  env.KOVO_CELL_ID = id
  env.KOVO_RUN_LABEL = id
  if (!args.modelGate) env.KOVO_MODEL_GATE = '0'
  if (
    !args.noLlm &&
    args.modelGate !== false &&
    (args.dataDirOverrides?.[cell.label] || args.dataDir)
  ) {
    env.KOVO_ALLOW_LOCAL_MODEL = '1'
  }
  if (args.dataDir) {
    env.KOVO_DATA_DIR =
      args.dataDirOverrides?.[cell.label] ?? resolve(args.outDir, 'data', cell.label)
    if (!args.noLlm && !env.KOVO_CREDENTIALS_DIR?.trim()) {
      env.KOVO_CREDENTIALS_DIR = args.credentialsDirOverride ?? resolve(args.dataDir, 'credentials')
    }
  }
  return env
}

/** Build the child CLI for one cell (exported for scheduling/plan tests). */
export function cellChildArgs(cell: MatrixCell, args: MatrixArgs): string[] {
  const { dir } = cellArtifactPaths(args.outDir, cell)
  const dataDir = args.dataDirOverrides?.[cell.label] ?? args.dataDir
  const childArgs = [
    'scripts/benchmark-realistic.ts',
    '--app',
    cell.app,
    '--seed',
    String(cell.seed),
    '--mode',
    cell.mode,
    '--budget-usd',
    String(args.budgetUsd),
    '--max-duration-ms',
    String(args.maxDurationMs),
    '--out-dir',
    dir,
    '--verifier',
    args.verifier,
    // The matrix writes the authoritative per-run ledger rows from collected cells; a child row is a double write.
    '--no-ledger',
  ]
  if (cell.seedSet === 'held-out') {
    // The child records exposure through the same helper: same registry, same HMAC domain (no-op once recorded here).
    childArgs.push('--held-out')
    if (args.exposedSeedsPath) childArgs.push('--exposed-seeds', args.exposedSeedsPath)
    if (args.heldoutDraw?.domain === 'smoke') {
      // Bounds let the child re-derive (and so verify) the smoke claim instead of trusting it.
      childArgs.push(
        '--heldout-smoke-draw',
        `${args.heldoutDraw.startIndex}:${args.heldoutDraw.endIndex}`,
      )
    }
  }
  if (args.noLlm) {
    childArgs.push('--no-llm')
  } else if (dataDir) {
    childArgs.push('--data-dir', dataDir, '--isolate-data-dir')
  }
  if (args.keepDataDirs) childArgs.push('--keep-data-dirs')
  return childArgs
}

/** Every live cell's process group (benchmark child + its servers / docker CLI / workers). */
export const cellGroups = new ProcessGroupSet()

/** Spawn one benchmark cell in its own process group; artifacts land in its own directory. */
export const spawnCell: CellExecutor = (cell, args) => {
  const { dir } = cellArtifactPaths(args.outDir, cell)
  const childArgs = cellChildArgs(cell, args)

  return new Promise<CellRunOutcome>((resolvePromise, rejectPromise) => {
    const started = Date.now()
    const child = cellGroups.spawn(
      process.execPath,
      [...benchmarkProviderHooksPreloadArgs(), ...childArgs],
      {
        cwd: resolve(import.meta.dirname, '..'),
        env: cellEnv(cell, args),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let output = ''
    const cap = (chunk: Buffer): void => {
      if (output.length < 16_000) output += chunk.toString()
    }
    child.stdout.on('data', cap)
    child.stderr.on('data', cap)
    const timer = setTimeout(() => {
      void reapGroup(child.pid)
    }, args.childTimeoutMs) // TERM -> grace -> KILL group
    child.on('error', error => {
      clearTimeout(timer)
      rejectPromise(error)
    })
    child.on('close', code => {
      clearTimeout(timer)
      resolvePromise({ exitCode: code, runtimeMs: Date.now() - started, output })
    })
  })
}

/**
 * Prepare a gate-routed source data dir per cell. The child still isolates again from this dir;
 * only enabled profile endpoints change (credentials stay in the real host directory and are
 * referenced read-only via `KOVO_CREDENTIALS_DIR`, never copied or symlinked).
 */
export function prepareGatedCellDataDirs(
  args: MatrixArgs,
  gate: ModelGate,
): Record<string, string> {
  const overrides: Record<string, string> = {}
  const source = args.dataDir
  if (!source) return overrides
  for (const cell of buildCells(args)) {
    const target = resolve(args.outDir, 'cells', cellLabel(cell.label), 'source')
    prepareIsolatedDataDir({ sourceDataDir: source, targetDir: target })
    rewriteProfileEndpoints(target, endpoint => gate.endpointFor(endpoint))
    overrides[cell.label] = target
  }
  return overrides
}
