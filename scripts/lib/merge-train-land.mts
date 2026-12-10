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
 * Exit: 0 landed (MERGED / NOOP), 1 rejected / unresolved, 2 usage.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createDagMergeTrain } from './merge-train-queue.mjs'

/** Default for KOVO_MERGE_LOCK_WAIT_SEC (merge-stream.sh's documented lock wait). */
const LAND_WAIT_SEC = 3600
/** Re-sweep interval while another consumer holds the train lock (kovo-dispatch's MERGE_LOCK_POLL_MS). */
const LAND_POLL_MS = 2000
const DIGEST_LINES = 15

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

async function landViaMergeTrain(
  o: LandOptions,
  deps: { repo: string; env: Env; say: (line: string) => void; waitMs: number },
): Promise<{ exit: number; out: string; err: string }> {
  const t0 = Date.now()
  const train = createDagMergeTrain({
    repo: deps.repo,
    env: trainEnv(o, deps.env),
    say: deps.say,
    lockTimeoutMs: deps.waitMs,
    lockPollMs: LAND_POLL_MS,
  })
  deps.say(`merge-stream: enqueue ${o.branch} onto the coalescing merge train (base=main)`)
  const r = await train.enqueue(o.branch, { stream: o.branch, preflightVerified: false })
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
