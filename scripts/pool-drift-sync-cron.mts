#!/usr/bin/env node
/**
 * Drift-only pool sync for the `kovo-pool-drift-sync.timer` (FLEET-OPS-AUTOMATIONS: a), $0.
 *
 *   node scripts/pool-drift-sync-cron.mts [--nodes w1,w2=host] [--dry-run]
 *
 * 1. `kovo-pool-sync.mjs --check --with-creds --with-image --json` (read-only; never writes to a node).
 * 2. Every node converged -> `POOL_DRIFT_SYNC converged`, exit 0, no sync run at all.
 * 3. Otherwise `kovo-pool-sync.mjs --nodes <drifted> --with-creds --with-image --json` for the DRIFTED nodes only
 *    (`--dry-run` stops after reporting them). Errored nodes (unreachable, operator-needed) are reported, never synced.
 *
 * A `testsOnly` node (kovo-pool-sync) never gets credentials or the worker image; lacking them is not drift.
 *
 * One run at a time: a non-blocking `flock(1)` on `~/.cache/kovo/pool-drift-sync.lock`, held by a helper whose
 * lifetime is tied to this process's stdin pipe (released on exit, crash, or SIGKILL). A run that finds the lock
 * held prints `POOL_DRIFT_SYNC skipped reason=lock_held` and exits 0, so an overlapping timer tick is benign.
 * `KOVO_FOUNDRY_DIR` defaults to `$HOME/foundry` when that directory exists.
 *
 * Output is ONE summary line built from node names, states, and pool-sync error codes; child stdout is parsed as
 * JSON and never echoed, so credential material cannot reach the journal.
 * Exit: 0 converged / synced / dry-run / lock held, 1 node error or failed sync, 2 usage or pool config error,
 * 128+signal when interrupted (the active pool-sync child is terminated first).
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync, mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { parseArgs as parseCliArgs } from 'node:util'
import { fileURLToPath, pathToFileURL } from 'node:url'

const TAG = 'POOL_DRIFT_SYNC'
const POOL_SYNC = join(dirname(fileURLToPath(import.meta.url)), 'kovo-pool-sync.mjs')
const SYNC_FLAGS = ['--with-creds', '--with-image', '--json']
const LOCK_HELD_EXIT = 75
const USAGE = 'usage: node scripts/pool-drift-sync-cron.mts [--nodes w1,w2=host] [--dry-run]\n'
const SIGNAL_EXIT: Record<'SIGINT' | 'SIGTERM', number> = { SIGINT: 130, SIGTERM: 143 }

export type Env = Record<string, string | undefined>
export interface RunResult {
  code: number | null
  stdout: string
  stderr: string
}
export type RunCmd = (cmd: string, args: string[], opts: { env: Env }) => Promise<RunResult>
export type DriftStatus = 'converged' | 'dry-run' | 'synced' | 'sync-failed' | 'error' | 'failed'
export interface DriftSyncResult {
  exitCode: 0 | 1 | 2
  status: DriftStatus
  drifted: string[]
  errored: string[]
  summary: string
}
/** The slice of a `kovo-pool-sync --json` result this script reads. */
interface PoolNode {
  node: string
  status: string
  error?: string
  /** Only on a `testsOnly` node: the sync names a missing Playwright Chromium, the machine's own setup installs it. */
  chromium?: { state: string; detail: string | null }
}
interface PoolResult {
  ok: boolean
  nodes: PoolNode[]
}

/** Child env: `KOVO_FOUNDRY_DIR` auto-detected from `$HOME/foundry` unless the operator already pinned it. */
export function driftSyncEnv(env: Env, exists: (p: string) => boolean = existsSync): Env {
  if (env.KOVO_FOUNDRY_DIR) return env
  const foundry = join(env.HOME || homedir(), 'foundry')
  return exists(foundry) ? { ...env, KOVO_FOUNDRY_DIR: foundry } : env
}

/** Parse a pool-sync `--json` document; null when stdout is not the expected result shape. */
function parsePoolResult(stdout: string): PoolResult | null {
  try {
    const doc = JSON.parse(stdout.trim()) as PoolResult | null
    return doc && Array.isArray(doc.nodes) ? doc : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

/** Last non-empty stderr line (pool-sync's own `[kovo-pool-sync] ...` message; it never prints secrets). */
const lastLine = (text: string): string => text.trim().split('\n').pop()?.trim() ?? ''
const csv = (xs: string[]): string => (xs.length ? xs.join(',') : 'none')
const nodeCell = (n: PoolNode): string => {
  const chromium = n.chromium?.state === 'missing' ? `chromium_missing:${n.chromium.detail}` : null
  const why = n.error ?? chromium
  return why ? `${n.node}:${n.status}(${why})` : `${n.node}:${n.status}`
}

/** A failed pool-sync invocation: exit 2 (usage/config) propagates, anything else is a node-level failure (1). */
function invocationFailure(
  stage: 'check' | 'sync',
  r: RunResult,
  startedAt: number,
): Pick<DriftSyncResult, 'exitCode' | 'status' | 'summary'> {
  const reason = lastLine(r.stderr) || 'no_json_result'
  return {
    exitCode: r.code === 2 ? 2 : 1,
    status: 'failed',
    summary: `${TAG} failed stage=${stage} exit=${r.code} reason=${JSON.stringify(reason)} elapsed_ms=${Date.now() - startedAt}`,
  }
}

/**
 * Drift-only sync. `nodes` are `name[=host]` entries narrowing the check (empty: the whole pool registry).
 * `dryRun` stops after the read-only check; errored nodes never reach the sync call.
 */
export async function runDriftSync(opts: {
  runCmd: RunCmd
  nodes: string[]
  dryRun: boolean
  env: Env
}): Promise<DriftSyncResult> {
  const { runCmd, nodes, dryRun } = opts
  const startedAt = Date.now()
  const env = driftSyncEnv(opts.env)
  const node = process.execPath
  const narrow = nodes.length ? ['--nodes', nodes.join(',')] : []
  const check = await runCmd(node, [POOL_SYNC, '--check', ...SYNC_FLAGS, ...narrow], { env })
  const checked = parsePoolResult(check.stdout)
  if (!checked || (check.code !== 0 && check.code !== 1))
    return { drifted: [], errored: [], ...invocationFailure('check', check, startedAt) }
  const drifted = checked.nodes.filter(n => n.status === 'drifted').map(n => n.node)
  const erroredNodes = checked.nodes.filter(n => n.status === 'error')
  const base = { drifted, errored: erroredNodes.map(n => n.node) }
  const errExit = erroredNodes.length ? 1 : 0
  const tail = () =>
    `errored=${csv(erroredNodes.map(nodeCell))} elapsed_ms=${Date.now() - startedAt}`
  if (!drifted.length) {
    const status = erroredNodes.length ? 'error' : 'converged'
    const summary = `${TAG} ${status} nodes=${checked.nodes.length} drifted=none ${tail()}`
    return { ...base, exitCode: errExit, status, summary }
  }
  if (dryRun) {
    const summary = `${TAG} dry-run would_sync=${csv(drifted)} ${tail()}`
    return { ...base, exitCode: errExit, status: 'dry-run', summary }
  }
  // Keep any `name=host` override the operator passed for a drifted node; registry names stay bare.
  const entryFor = (name: string) => nodes.find(e => e.split('=')[0] === name) ?? name
  const syncArgs = [POOL_SYNC, '--nodes', drifted.map(entryFor).join(','), ...SYNC_FLAGS]
  const sync = await runCmd(node, syncArgs, { env })
  const synced = parsePoolResult(sync.stdout)
  if (!synced) return { ...base, ...invocationFailure('sync', sync, startedAt) }
  const ok = sync.code === 0 && synced.ok === true
  const status = ok ? 'synced' : 'sync-failed'
  const result = csv(synced.nodes.map(nodeCell))
  const summary = `${TAG} ${status} drifted=${csv(drifted)} result=${result} ${tail()}`
  return { ...base, exitCode: ok ? errExit : 1, status, summary }
}

export function parseArgs(argv: string[]): { nodes: string[]; dryRun: boolean; help: boolean } {
  const { values } = parseCliArgs({
    args: argv,
    options: {
      nodes: { type: 'string' },
      'dry-run': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  const nodes = (values.nodes ?? '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
  return { nodes, dryRun: values['dry-run'] === true, help: values.help === true }
}

type RunLock = { held: true; release: () => void } | { held: false }

/**
 * Non-blocking run lock: `flock -n` holds the lock file while its `cat` reads our stdin pipe, so the lock dies
 * with this process however it exits. Resolves held / not-held; rejects when `flock` itself cannot run.
 */
function acquireRunLock(lockPath: string): Promise<RunLock> {
  mkdirSync(dirname(lockPath), { recursive: true, mode: 0o700 })
  return new Promise((done, fail) => {
    const holder = spawn(
      'flock',
      ['-n', '-E', String(LOCK_HELD_EXIT), lockPath, 'sh', '-c', 'echo held; exec cat >/dev/null'],
      { stdio: ['pipe', 'pipe', 'pipe'] },
    )
    let out = ''
    let err = ''
    let settled = false
    const settle = (fn: () => void) => {
      if (settled) return
      settled = true
      fn()
    }
    holder.stdout.on('data', (d: Buffer) => {
      out += d
      if (out.includes('held\n'))
        settle(() => done({ held: true, release: () => holder.stdin.end() }))
    })
    holder.stderr.on('data', (d: Buffer) => (err += d))
    holder.on('error', (e: NodeJS.ErrnoException) =>
      settle(() => fail(new Error(`flock_unavailable: ${e.code ?? e.message}`))),
    )
    holder.on('close', code =>
      settle(() =>
        code === LOCK_HELD_EXIT
          ? done({ held: false })
          : fail(new Error(`flock_failed exit=${code} ${lastLine(err)}`.trim())),
      ),
    )
  })
}

/** Real runner: captures output, never rejects, and tracks live children so a signal can terminate them. */
function makeRunner(live: Set<ChildProcess>): RunCmd {
  return (cmd, args, { env }) =>
    new Promise(done => {
      const child = spawn(cmd, args, { env, stdio: ['ignore', 'pipe', 'pipe'] })
      live.add(child)
      let stdout = ''
      let stderr = ''
      child.stdout.on('data', (d: Buffer) => (stdout += d))
      child.stderr.on('data', (d: Buffer) => (stderr += d))
      child.on('error', (e: NodeJS.ErrnoException) => {
        live.delete(child)
        done({ code: null, stdout, stderr: `${stderr}${e.code ?? e.message}\n` })
      })
      child.on('close', code => {
        live.delete(child)
        done({ code, stdout, stderr })
      })
    })
}

async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  let opts: ReturnType<typeof parseArgs>
  try {
    opts = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`${TAG} usage_error ${(err as Error).message}\n${USAGE}`)
    return 2
  }
  if (opts.help) {
    process.stdout.write(USAGE)
    return 0
  }
  const home = process.env.HOME || homedir()
  const lock = await acquireRunLock(join(home, '.cache', 'kovo', 'pool-drift-sync.lock'))
  if (!lock.held) {
    process.stdout.write(`${TAG} skipped reason=lock_held\n`)
    return 0
  }
  const live = new Set<ChildProcess>()
  const onSignal = (sig: 'SIGINT' | 'SIGTERM') => {
    for (const child of live) child.kill('SIGTERM')
    process.stdout.write(`${TAG} interrupted signal=${sig}\n`)
    lock.release()
    process.exit(SIGNAL_EXIT[sig])
  }
  process.once('SIGTERM', onSignal)
  process.once('SIGINT', onSignal)
  try {
    const { nodes, dryRun } = opts
    const res = await runDriftSync({ runCmd: makeRunner(live), nodes, dryRun, env: process.env })
    process.stdout.write(`${res.summary}\n`)
    return res.exitCode
  } finally {
    lock.release()
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().then(
    code => {
      process.exitCode = code
    },
    (err: Error) => {
      process.stderr.write(`${TAG} fatal ${err.message}\n`)
      process.exitCode = 1
    },
  )
}
