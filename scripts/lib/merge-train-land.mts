#!/usr/bin/env node
/**
 * `scripts/merge-stream.sh <branch>` onto main, default path: enqueue the branch head onto the ONE coalescing
 * merge train (merge-train-queue.mjs tickets, exactly what `kovo-dispatch --auto-merge` enqueues) and wait for
 * its batch verdict. The train consumer (`merge-queue-daemon.mjs --once --queued-only`) gates a lone ticket at
 * once when no other feeder lease is live, else holds it up to KOVO_MERGE_COALESCE_MS (coalesceSingleTicket).
 *
 * Usage (merge-stream.sh execs it; never a direct-execution knob):
 *   node scripts/lib/merge-train-land.mts <branch> [--push|--no-push] [--sync-warm-farm] [--remote-gate auto|local] [--json]
 * Push: verified landings push main to origin by default (when an `origin` remote exists); `--no-push` or
 * KOVO_MERGE_NO_PUSH=1 opts out, `--push` forces it.
 * Prints ONE `merge-stream: <STATUS> ...` line (or a JSON summary with --json) like merge-stream.sh.
 * Enqueue-time precheck: installs the generated-JSON merge driver (repo-local config, idempotent), then runs
 * `git merge-tree --write-tree` of the branch against main; a conflict that survives the drivers prints
 * `merge-stream: PRECHECK_CONFLICT <files>` and exits 3 WITHOUT enqueueing (dispatch one rebase repair instead
 * of burning the train's re-queue budget).
 * Exit: 0 landed (MERGED / NOOP), 1 rejected / unresolved / STILL_QUEUED (ticket not landed by the
 * KOVO_MERGE_LOCK_WAIT_SEC deadline) / precheck error, 2 usage, 3 precheck conflict.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawn, spawnSync } from 'node:child_process'
import { installGeneratedJsonMergeDriver } from './merge-driver-generated-json.mts'
import { createDagMergeTrain } from './merge-train-queue.mjs'

/** Default for KOVO_MERGE_LOCK_WAIT_SEC (merge-stream.sh's documented lock wait). */
const LAND_WAIT_SEC = 3600
/** Re-sweep interval while another consumer holds the train lock (kovo-dispatch's MERGE_LOCK_POLL_MS). */
const LAND_POLL_MS = 2000
const DIGEST_LINES = 15
const BASE_REF = 'main'
export const PRECHECK_CONFLICT_EXIT = 3
const EXPORT_RADAR = fileURLToPath(new URL('../merge-train-export-radar.mts', import.meta.url))

type LandOptions = {
  branch: string
  /** null = the train default (push when `origin` exists); true = `--push`; false = `--no-push`. */
  push: boolean | null
  syncWarmFarm: boolean
  remoteGate: 'auto' | 'local'
  json: boolean
}

type Env = Record<string, string | undefined>

class LandUsageError extends Error {}

function parseLandArgs(argv: readonly string[]): LandOptions {
  const o: LandOptions = {
    branch: '',
    push: null,
    syncWarmFarm: false,
    remoteGate: 'auto',
    json: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--push') o.push = true
    else if (a === '--no-push') o.push = false
    else if (a === '--sync-warm-farm') o.syncWarmFarm = true
    else if (a === '--json') o.json = true
    else if (a === '--remote-gate') {
      const v = argv[++i]
      if (v !== 'auto' && v !== 'local')
        throw new LandUsageError(`--remote-gate must be auto|local (got '${v}')`)
      o.remoteGate = v
    } else if (a.startsWith('-') || o.branch) throw new LandUsageError(`unexpected argument: ${a}`)
    else o.branch = a
  }
  if (!o.branch) throw new LandUsageError('missing <branch>')
  return o
}

/** Positive KOVO_MERGE_LOCK_WAIT_SEC in ms (else LAND_WAIT_SEC); invalid -> throws (fail fast). */
function landWaitMs(env: Env): number {
  const raw = env.KOVO_MERGE_LOCK_WAIT_SEC
  if (raw === undefined || raw === '') return LAND_WAIT_SEC * 1000
  const sec = Number(raw)
  if (!Number.isFinite(sec) || sec <= 0)
    throw new LandUsageError(`KOVO_MERGE_LOCK_WAIT_SEC must be > 0 (got '${raw}')`)
  return sec * 1000
}

/** Train-consumer env: the post-landing opt-ins + gate placement reach merge-batch through its env contract. */
function trainEnv(o: LandOptions, env: Env): Env {
  return {
    ...env,
    KOVO_MERGE_REMOTE_GATE: o.remoteGate,
    ...(o.push === true ? { KOVO_MERGE_AUTO_PUSH: '1' } : {}),
    ...(o.push === false ? { KOVO_MERGE_NO_PUSH: '1' } : {}),
    ...(o.syncWarmFarm ? { KOVO_MERGE_AUTO_SYNC_FARM: '1' } : {}),
  }
}

function readTail(path: string | undefined): string[] {
  if (!path) return []
  try {
    const lines = readFileSync(path, 'utf8')
      .split('\n')
      .filter(l => l.trim())
    return lines.slice(-DIGEST_LINES).map(l => `  | ${l.slice(0, 240)}`)
  } catch (err) {
    return [`  | (log unreadable: ${(err as Error).message})`]
  }
}

function mainSha(repo: string): string | null {
  const r = spawnSync('git', ['rev-parse', '--verify', `${BASE_REF}^{commit}`], {
    cwd: repo,
    encoding: 'utf8',
  })
  return r.status === 0 ? r.stdout.trim() : null
}

/**
 * After a MERGED landing, spawn the export radar detached (never blocks landing): it flags in-flight branches
 * importing an export this landing removed. Hermetic tests without KOVO_STATE_DIR never touch the real logs.
 */
function launchExportRadar(
  repo: string,
  before: string | null,
  branch: string,
  deps: { env: Env; say: (l: string) => void },
) {
  if (deps.env.NODE_TEST_CONTEXT && !deps.env.KOVO_STATE_DIR) return
  const after = mainSha(repo)
  if (!before || !after)
    return deps.say(
      `merge-stream: export radar skipped — cannot resolve ${BASE_REF} (before=${before} after=${after})`,
    )
  if (before === after) return
  const args = [
    EXPORT_RADAR,
    '--repo',
    repo,
    '--before',
    before,
    '--after',
    after,
    '--branch',
    branch,
  ]
  const child = spawn(process.execPath, args, {
    cwd: repo,
    env: deps.env,
    detached: true,
    stdio: 'ignore',
  })
  child.on('error', err => deps.say(`merge-stream: export radar spawn failed: ${err.message}`))
  child.unref()
}

export type PrecheckResult =
  | { kind: 'clean' }
  | { kind: 'conflict'; files: string[] }
  | { kind: 'error'; reason: string }

/** `git merge-tree --write-tree` of `branch` onto BASE_REF (merge drivers apply); no worktree/ref is touched. */
export function precheckMerge(repo: string, branch: string): PrecheckResult {
  installGeneratedJsonMergeDriver(repo)
  const r = spawnSync(
    'git',
    ['merge-tree', '--write-tree', '--name-only', '--no-messages', BASE_REF, branch],
    { cwd: repo, encoding: 'utf8' },
  )
  if (r.status === 0) return { kind: 'clean' }
  // Exit 1 is also an unresolvable ref; a real conflict always prints the (conflicted) tree OID first.
  const [treeOid, ...rest] = r.stdout.split('\n')
  if (r.status === 1 && /^[0-9a-f]{40,64}$/.test(treeOid ?? ''))
    return { kind: 'conflict', files: [...new Set(rest.filter(Boolean))] }
  const why = r.error?.message ?? (r.stderr.trim() || `exit ${r.status}`)
  return { kind: 'error', reason: `git merge-tree ${BASE_REF} ${branch} failed: ${why}` }
}

async function landViaMergeTrain(
  o: LandOptions,
  deps: { repo: string; env: Env; say: (line: string) => void; waitMs: number },
): Promise<{ exit: number; out: string; err: string }> {
  const pre = precheckMerge(deps.repo, o.branch)
  if (pre.kind !== 'clean') {
    const line =
      pre.kind === 'conflict'
        ? `merge-stream: PRECHECK_CONFLICT ${pre.files.join(' ')} (base=${BASE_REF}, stream=${o.branch})`
        : `merge-stream: PRECHECK_ERROR — ${pre.reason} (base=${BASE_REF}, stream=${o.branch})`
    const exit = pre.kind === 'conflict' ? PRECHECK_CONFLICT_EXIT : 1
    if (!o.json) return { exit, out: '', err: `${line}\n` }
    const status = pre.kind === 'conflict' ? 'PRECHECK_CONFLICT' : 'PRECHECK_ERROR'
    const summary = {
      ok: false,
      status,
      base: BASE_REF,
      stream: o.branch,
      via: 'precheck',
      reason: pre.kind === 'conflict' ? `conflicting files: ${pre.files.join(' ')}` : pre.reason,
      files: pre.kind === 'conflict' ? pre.files : [],
    }
    return { exit, out: `${JSON.stringify(summary)}\n`, err: '' }
  }
  const t0 = Date.now()
  const train = createDagMergeTrain({
    repo: deps.repo,
    env: trainEnv(o, deps.env),
    say: deps.say,
    lockTimeoutMs: deps.waitMs,
    lockPollMs: LAND_POLL_MS,
  })
  deps.say(`merge-stream: enqueue ${o.branch} onto the coalescing merge train (base=main)`)
  const preMain = mainSha(deps.repo)
  const r = await train.enqueue(o.branch, { stream: o.branch, preflightVerified: false })
  if (r.exit === 0 && r.status === 'MERGED') launchExportRadar(deps.repo, preMain, o.branch, deps)
  const elapsed = Math.round((Date.now() - t0) / 1000)
  const reason = r.exit === 0 ? '' : r.line
  const log = r.logPath ? `, log=${r.logPath}` : ''
  const line =
    r.exit === 0
      ? `merge-stream: ${r.status} (base=main, stream=${o.branch}, via=merge-train, elapsed=${elapsed}s${log})`
      : `merge-stream: ${r.status} — ${reason} (base=main, stream=${o.branch}, via=merge-train, elapsed=${elapsed}s${log})`
  const digest = r.exit === 0 ? [] : readTail(r.logPath)
  if (o.json) {
    const summary = {
      ok: r.exit === 0,
      status: r.status,
      base: 'main',
      stream: o.branch,
      via: 'merge-train',
      elapsedSeconds: elapsed,
      reason,
      log: r.logPath ?? '',
    }
    return {
      exit: r.exit,
      out: `${JSON.stringify(summary)}\n`,
      err: digest.map(l => `${l}\n`).join(''),
    }
  }
  if (r.exit === 0) return { exit: 0, out: `${line}\n`, err: '' }
  return { exit: r.exit, out: '', err: [line, ...digest].map(l => `${l}\n`).join('') }
}

async function main(argv: readonly string[]): Promise<number> {
  let o: LandOptions
  let waitMs: number
  try {
    o = parseLandArgs(argv)
    waitMs = landWaitMs(process.env)
  } catch (err) {
    if (!(err instanceof LandUsageError)) throw err
    process.stderr.write(`merge-stream: ${err.message}\n`)
    return 2
  }
  const r = await landViaMergeTrain(o, {
    repo: process.cwd(),
    env: process.env,
    say: line => process.stderr.write(`${line}\n`),
    waitMs,
  })
  process.stdout.write(r.out)
  process.stderr.write(r.err)
  return r.exit
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    (err: unknown) => {
      process.stderr.write(
        `merge-stream: merge-train landing failed: ${(err as Error)?.message ?? err}\n`,
      )
      process.exitCode = 1
    },
  )
}
