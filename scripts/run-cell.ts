#!/usr/bin/env node
/**
 * Run ONE engine cell over the production in-process seam (`src/server/app/run-cell.ts`) and print its typed
 * `RunCellResult` as JSON on stdout.
 *
 *   node scripts/run-cell.ts --cell-json <path> [--engine <slug>] [--data-dir <dir>] [--budget-usd <n>]
 *        [--duration-sec <n>]
 *
 * `--cell-json` declares the cell: `{ target, environment, capabilityTier, goal?, personas: [{ id, tenantId, role,
 * privilegeTier, multiTenant?, authKind, headerName?, secret }] }`. Persona privilege / tenant / role are taken as
 * declared (never classified from the persona id). `--engine` resolves through the arena's experiment registry
 * (default: the production coding swarm). `--data-dir` (else `KOVO_DATA_DIR`) holds the model profiles; the cell's
 * project, personas and run are created there. App-lifetime services are composed by `AppRuntime` exactly as
 * `Execution` composes them.
 *
 * Exit: 0 = the cell stopped for a host reason (completed / budget / deadline / abort), 1 = engine error, 2 = usage.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import type { InProcessPersonaConfig } from '../src/server/app/in-process-execution-seam.ts'
import { runCell, type RunCellResult } from '../src/server/app/run-cell.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/minimal-engine.ts'
import { createBroker } from '../src/server/execution.ts'
import { resolveExperimentEngine } from '../src/server/experiments/registry.ts'
import { Store } from '../src/server/store.ts'
import { loadExperimentEngines } from './arena-race.ts'

class RunCellUsageError extends Error {}

interface CellFile {
  readonly target: string
  readonly environment: 'public' | 'local-lab'
  readonly capabilityTier: 0 | 1 | 2 | 3
  readonly goal?: string
  readonly personas: readonly InProcessPersonaConfig[]
}

interface RunCellCliOptions {
  readonly cellJson: string
  readonly engine: string
  readonly dataDir: string
  readonly budgetUsd: number
  readonly durationSec: number
}

const TIERS: readonly unknown[] = [0, 1, 2, 3]
const PRIVILEGE_TIERS: readonly unknown[] = ['low', 'mid', 'high', 'service']
const AUTH_KINDS: readonly unknown[] = ['bearer', 'cookie', 'header']

function positiveNumber(flag: string, raw: string): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0)
    throw new RunCellUsageError(`${flag} must be a positive number`)
  return n
}

function parseRunCellArgs(argv: readonly string[]): RunCellCliOptions {
  const flags = new Map<string, string>()
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i]!
    const value = argv[i + 1]
    if (!flag.startsWith('--') || value === undefined || value.startsWith('--'))
      throw new RunCellUsageError(`${flag} needs a value`)
    flags.set(flag, value)
    i += 1
  }
  const known = new Set(['--cell-json', '--engine', '--data-dir', '--budget-usd', '--duration-sec'])
  for (const flag of flags.keys())
    if (!known.has(flag)) throw new RunCellUsageError(`unknown flag ${flag}`)
  const cellJson = flags.get('--cell-json')
  if (!cellJson) throw new RunCellUsageError('--cell-json is required')
  const dataDir = flags.get('--data-dir') ?? process.env.KOVO_DATA_DIR?.trim()
  if (!dataDir) throw new RunCellUsageError('--data-dir (or KOVO_DATA_DIR) is required')
  return {
    cellJson: resolve(cellJson),
    engine: flags.get('--engine') ?? codingSwarmEngine.id,
    dataDir: resolve(dataDir),
    budgetUsd: positiveNumber('--budget-usd', flags.get('--budget-usd') ?? '1'),
    durationSec: positiveNumber('--duration-sec', flags.get('--duration-sec') ?? '600'),
  }
}

function parsePersona(raw: unknown, i: number): InProcessPersonaConfig {
  const p = (raw ?? {}) as Record<string, unknown>
  const str = (k: string): string => {
    const v = p[k]
    if (typeof v !== 'string' || v.trim() === '')
      throw new RunCellUsageError(`personas[${i}].${k} must be a non-empty string`)
    return v
  }
  if (!PRIVILEGE_TIERS.includes(p.privilegeTier))
    throw new RunCellUsageError(`personas[${i}].privilegeTier must be one of low|mid|high|service`)
  if (!AUTH_KINDS.includes(p.authKind))
    throw new RunCellUsageError(`personas[${i}].authKind must be one of bearer|cookie|header`)
  return {
    id: str('id'),
    tenantId: str('tenantId'),
    role: str('role'),
    privilegeTier: p.privilegeTier as InProcessPersonaConfig['privilegeTier'],
    ...(typeof p.multiTenant === 'boolean' ? { multiTenant: p.multiTenant } : {}),
    authKind: p.authKind as InProcessPersonaConfig['authKind'],
    ...(typeof p.headerName === 'string' ? { headerName: p.headerName } : {}),
    secret: str('secret'),
  }
}

function loadCellFile(path: string): CellFile {
  const doc = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
  if (typeof doc.target !== 'string' || !URL.canParse(doc.target))
    throw new RunCellUsageError('cell target must be an absolute URL')
  if (doc.environment !== 'public' && doc.environment !== 'local-lab')
    throw new RunCellUsageError('cell environment must be public|local-lab')
  if (!TIERS.includes(doc.capabilityTier))
    throw new RunCellUsageError('cell capabilityTier must be 0|1|2|3')
  if (!Array.isArray(doc.personas)) throw new RunCellUsageError('cell personas must be an array')
  return {
    target: doc.target,
    environment: doc.environment,
    capabilityTier: doc.capabilityTier as CellFile['capabilityTier'],
    ...(typeof doc.goal === 'string' ? { goal: doc.goal } : {}),
    personas: doc.personas.map(parsePersona),
  }
}

async function main(argv: readonly string[]): Promise<RunCellResult> {
  const opts = parseRunCellArgs(argv)
  const cell = loadCellFile(opts.cellJson)
  await loadExperimentEngines()
  const { engine } = resolveExperimentEngine(opts.engine)
  const storage = new Store(opts.dataDir)
  const runtime = getAppRuntime({ dataDir: opts.dataDir, store: storage })
  const services = runtime.composeExecutionServices(storage, {}, createBroker)
  const abort = new AbortController()
  const onSignal = (): void => abort.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  try {
    return await runCell({
      storage,
      services,
      engine,
      target: cell.target,
      environment: cell.environment,
      capabilityTier: cell.capabilityTier,
      goal: cell.goal ?? `In-process engine cell (${engine.id})`,
      personas: cell.personas,
      budgetUsd: opts.budgetUsd,
      maxDurationMs: opts.durationSec * 1000,
      signal: abort.signal,
    })
  } finally {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
    if (services.ownsBrowser) await services.browser.close()
    await runtime.dispose()
    storage.close()
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    result => {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
      process.exitCode = result.stopReason === 'engine_error' ? 1 : 0
    },
    (err: unknown) => {
      process.stderr.write(`run-cell: ${err instanceof Error ? err.message : String(err)}\n`)
      process.exitCode = err instanceof RunCellUsageError ? 2 : 1
    },
  )
}
