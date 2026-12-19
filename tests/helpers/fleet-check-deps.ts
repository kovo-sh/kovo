/**
 * Fleet decision ticks in-process. fleet-saturation-check: `main(argv, deps)` runs in the test process with the fixture env, the fleet
 * snapshot is collected in-process by the real `collectFleetSnapshot`, and the pool scheduler runs as the real
 * `pool-scheduler.mjs status --json` child on fixed probes (KOVO_POOL_PROBE_FIXTURE: no ssh). `runCli` spawns the
 * real check script end to end under the same env. coord-backlog-drainer: `drainInProcess` runs one `runDrainerCli`
 * pass under a fixture env (pool probes from KOVO_POOL_PROBE_FIXTURE, never ssh).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { runDrainerCli } from '../../scripts/coord-backlog-drainer.mts'
import { main } from '../../scripts/fleet-saturation-check.mts'
import { collectFleetSnapshot, parseArgs } from '../../scripts/fleet-snapshot.mts'
import { spawnSources } from '../../scripts/lib/fleet-saturation-sources.mts'
import type { FleetCheckDeps, SourceRun } from '../../scripts/lib/fleet-saturation-sources.mts'
import { poolConfigPath } from '../../scripts/lib/pool-registry.mts'

const CHECK = join(import.meta.dirname, '..', '..', 'scripts', 'fleet-saturation-check.mts')
/** Wall-clock bound on one real-process check (the in-process tick has the test's own timeout). */
const CLI_TIMEOUT_MS = 4500

export type CheckRun = { status: number | null; stdout: string; stderr: string }
/** Remote node name -> its scheduler probe line, or null (offline). */
export type ProbeLines = Record<string, string | null>

/** The scheduler's remote probe line for a node at `headroomPct` (100 cores, no reserve: the CPU ratio is exact). */
export const probeLine = (headroomPct: number) =>
  `${100 - headroomPct} 0 100 104857600 104857600 1 0`

const readIfPresent = (path: string | undefined) =>
  path && existsSync(path) ? readFileSync(path, 'utf8') : null

/** `fleet-snapshot.mts <args>` answered in-process: the same collector, exit code and JSON the CLI prints. */
function snapshotSource(env: NodeJS.ProcessEnv, args: readonly string[]): SourceRun {
  const o = parseArgs(args)
  const exec = (cmd: string, argv: readonly string[]) => {
    const r = spawnSync(cmd, [...argv], { encoding: 'utf8', env })
    return { status: r.status ?? 1, stdout: r.stdout ?? '', stderr: r.stderr ?? String(r.error) }
  }
  const { stateDir, repoDir, radar } = o
  const snap = collectFleetSnapshot({ stateDir, repoDir, radar, env, exec })
  return {
    exit: { kind: 'exited', code: snap.errors.length ? 1 : 0 },
    stdout: JSON.stringify(snap),
  }
}

/** The check under `env` with the scheduler probing `probes` (never ssh). */
export function fleetCheck(env: NodeJS.ProcessEnv, probes: ProbeLines) {
  const runEnv: NodeJS.ProcessEnv = { ...env, KOVO_POOL_PROBE_FIXTURE: JSON.stringify(probes) }
  const spawned = new Map<string, Promise<SourceRun>>()
  const run = async (...argv: string[]): Promise<CheckRun> => {
    const out: string[] = []
    const err: string[] = []
    const stderr = { write: (chunk: string) => err.push(chunk) }
    const scheduler = spawnSources(runEnv, stderr)
    const deps: FleetCheckDeps = {
      env: runEnv,
      stdout: { write: (chunk: string) => out.push(chunk) },
      stderr,
      runSource: async (script, args, timeoutMs) => {
        if (script === 'fleet-snapshot.mts') return snapshotSource(runEnv, args)
        // One real scheduler status per argv, registry and lease ledger: unchanged inputs give the same status.
        const inputs = [poolConfigPath(runEnv), runEnv.KOVO_POOL_LEASES_PATH].map(readIfPresent)
        const key = JSON.stringify([args, inputs])
        const status = spawned.get(key) ?? scheduler(script, args, timeoutMs)
        spawned.set(key, status)
        return status
      },
    }
    const status = await main(argv, deps)
    return { status, stdout: out.join(''), stderr: err.join('') }
  }
  const runCli = (...argv: string[]): CheckRun => {
    const result = spawnSync(process.execPath, [CHECK, ...argv], {
      encoding: 'utf8',
      timeout: CLI_TIMEOUT_MS,
      env: runEnv,
    })
    assert.ifError(result.error)
    return result
  }
  return { run, runCli }
}

/**
 * One `coord-backlog-drainer <argv>` run in this process under exactly `env` (process.env is swapped for the run and
 * restored, as is the cwd the drainer pins to the checkout). Never for daemon / lock-holder cases: they stay processes.
 */
export async function drainInProcess(
  env: Record<string, string | undefined>,
  argv: string[],
): Promise<CheckRun> {
  const out: string[] = []
  const err: string[] = []
  const io = {
    stdout: { write: (chunk: string) => out.push(chunk) },
    stderr: { write: (chunk: string) => err.push(chunk) },
  }
  const hostEnv = process.env
  const cwd = process.cwd()
  process.env = { ...env }
  try {
    const status = await runDrainerCli(argv, io)
    return { status, stdout: out.join(''), stderr: err.join('') }
  } finally {
    process.env = hostEnv
    process.chdir(cwd)
  }
}
