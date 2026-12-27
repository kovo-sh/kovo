#!/usr/bin/env node
/**
 * `scripts/merge-stream.sh <branch>` onto main, default path: enqueue the branch head onto the ONE coalescing
 * merge train (merge-train-queue.mjs tickets, exactly what `kovo-dispatch --auto-merge` enqueues) and wait for
 * its batch verdict. The train consumer (`merge-queue-daemon.mjs --once --queued-only`) gates a lone ticket at
 * once when no pre-enqueue-check lease is live, else holds it up to KOVO_MERGE_COALESCE_MS (coalesceSingleTicket).
 *
 * Usage (merge-stream.sh execs it; never a direct-execution knob):
 *   node scripts/lib/merge-train-land.mts <branch> [--push|--no-push] [--sync-warm-farm] [--remote-gate auto|local] [--json]
 *     [--merge-priority <lane>] [--drum <id>]
 * Lane + drum: `--merge-priority` is the ticket's merge lane (default: the train's); `--drum <id>` (needs
 * `--merge-priority high`) feeds a value-stream drum. Without `--drum`, a Proof-GT funnel branch auto-tags
 * `drum=proof_gt_ceiling` while that drum is active (merge-train-drum-autotag.mts; a `DRUM_AUTOTAG` line says so).
 * Push: verified landings push main to origin by default (when an `origin` remote exists); `--no-push` or
 * KOVO_MERGE_NO_PUSH=1 opts out, `--push` forces it. Push, `--remote-gate` and `--sync-warm-farm` travel ONLY on the
 * ticket's typed `landing` (merge-batch-ticket-landing.mts), so a standing consumer lands it exactly as asked.
 * Prints ONE `merge-stream: <STATUS> ...` line (or a JSON summary with --json) like merge-stream.sh.
 * Enqueue-time precheck: installs the generated-JSON merge driver (repo-local config, idempotent), then runs
 * `git merge-tree --write-tree` of the branch against main; a conflict that survives the drivers prints
 * `merge-stream: PRECHECK_CONFLICT <files>` and exits 3 WITHOUT enqueueing (dispatch one rebase repair instead
 * of burning the train's re-queue budget). A conflict confined to train-owned generated JSONs
 * (merge-train-owned-paths.mts) is waived: the ticket enqueues (`merge-stream: PRECHECK_WAIVED <files>`) and the
 * train's buildTip resets + rebuilds them; a mixed conflict reports only the non-train-owned files.
 * Exit: 0 landed (MERGED / NOOP), 1 rejected / unresolved / STILL_QUEUED (ticket not landed by the
 * KOVO_MERGE_LOCK_WAIT_SEC deadline) / precheck error, 2 usage, 3 precheck conflict.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { installGeneratedJsonMergeDriver } from './merge-driver-generated-json.mts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { splitTrainOwned } from './merge-train-owned-paths.mts'
import { createDagMergeTrain } from './merge-train-dag-train.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'
import { type TicketLanding, withoutConsumerLandingEnv } from './merge-batch-ticket-landing.mts'
import { decideTicketDrum, drumDecisionLine } from './merge-train-drum-autotag.mts'
import { readActiveDrum, resolveTicketDrum } from './merge-train-drum.mts'
import { parseTicketPriority, type TicketPriority } from './merge-train-priority.mts'

/** Default for KOVO_MERGE_LOCK_WAIT_SEC (merge-stream.sh's documented lock wait). */
const LAND_WAIT_SEC = 3600
/** Ticket re-read interval and base kick backoff (kovo-dispatch's MERGE_LOCK_POLL_MS; merge-train-dag-wait.mts). */
const LAND_POLL_MS = 2000
const DIGEST_LINES = 15
const BASE_REF = 'main'
export const PRECHECK_CONFLICT_EXIT = 3

type LandOptions = {
  branch: string
  /** null = the train default (push when `origin` exists); true = `--push`; false = `--no-push`. */
  push: boolean | null
  syncWarmFarm: boolean
  remoteGate: 'auto' | 'local'
  json: boolean
  /** Requested merge lane (normalized); undefined = the train default. */
  priority: TicketPriority | undefined
  /** Explicit `--drum <id>`; undefined = auto-tag decides. */
  drum: string | undefined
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
    priority: undefined,
    drum: undefined,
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
    } else if (a === '--merge-priority') {
      try {
        o.priority = parseTicketPriority(argv[++i] ?? '') ?? undefined
      } catch (err) {
        throw new LandUsageError((err as Error).message)
      }
    } else if (a === '--drum') {
      const v = argv[++i]
      if (!v || v.startsWith('-')) throw new LandUsageError('--drum requires a drum id')
      o.drum = v
    } else if (a.startsWith('-') || o.branch) throw new LandUsageError(`unexpected argument: ${a}`)
    else o.branch = a
  }
  if (!o.branch) throw new LandUsageError('missing <branch>')
  try {
    if (o.drum !== undefined) resolveTicketDrum(o.drum, o.priority ?? 'normal', null) // drum needs a high lane
  } catch (err) {
    throw new LandUsageError((err as Error).message)
  }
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

/** The ticket's landing: an explicit `--push` / `--no-push` wins, else KOVO_MERGE_NO_PUSH=1 opts out. */
function landingOf(o: LandOptions, env: Env): TicketLanding {
  const push =
    o.push === true
      ? 'push'
      : o.push === false || env.KOVO_MERGE_NO_PUSH === '1'
        ? 'no-push'
        : 'default'
  return { push, remoteGate: o.remoteGate, syncWarmFarm: o.syncWarmFarm }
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

export type PrecheckResult =
  | { kind: 'clean' }
  /** Every conflicted file is train-owned (rebuilt on the composed tip): enqueue, naming what was waived. */
  | { kind: 'clean_generated_only'; files: string[] }
  | { kind: 'conflict'; files: string[] }
  | { kind: 'error'; reason: string }

/** `git merge-tree --write-tree` of `branch` onto BASE_REF (merge drivers apply); no worktree/ref is touched. */
export function precheckMerge(repo: string, branch: string): PrecheckResult {
  installGeneratedJsonMergeDriver(repo)
  const args = ['merge-tree', '--write-tree', '--name-only', '--no-messages', BASE_REF, branch]
  // merge-tree --write-tree: 0 clean, 1 conflicts; any other end (or a kill / spawn failure) is an error.
  const r = gitVerdict(trainGit(repo, args, process.env), 'git merge-tree', [0, 1])
  const failed = (why: string): PrecheckResult => ({
    kind: 'error',
    reason: `git merge-tree ${BASE_REF} ${branch} failed: ${why}`,
  })
  if (r.kind !== 'verdict') return failed(r.detail)
  if (r.code === 0) return { kind: 'clean' }
  // Exit 1 is also an unresolvable ref; a real conflict always prints the (conflicted) tree OID first.
  const [treeOid, ...rest] = r.stdout.split('\n')
  if (!/^[0-9a-f]{40,64}$/.test(treeOid ?? '')) return failed(r.stderr.trim() || 'exit 1')
  const { owned, others } = splitTrainOwned([...new Set(rest.filter(Boolean))])
  if (owned.length && !others.length) return { kind: 'clean_generated_only', files: owned }
  return { kind: 'conflict', files: others }
}

async function landViaMergeTrain(
  o: LandOptions,
  deps: { repo: string; env: Env; say: (line: string) => void; waitMs: number },
): Promise<{ exit: number; out: string; err: string }> {
  const pre = precheckMerge(deps.repo, o.branch)
  if (pre.kind === 'clean_generated_only')
    deps.say(
      `merge-stream: PRECHECK_WAIVED ${pre.files.join(' ')} (train-owned, rebuilt by the merge train; ` +
        `base=${BASE_REF}, stream=${o.branch})`,
    )
  else if (pre.kind !== 'clean') {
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
    env: withoutConsumerLandingEnv(deps.env), // the landing rides the ticket only (landingOf below)
    say: deps.say,
    lockTimeoutMs: deps.waitMs,
    lockPollMs: LAND_POLL_MS,
  })
  const stream = streamKeyOf(o.branch)
  const labels = [o.branch, stream]
  const active = readActiveDrum(deps.env)
  const lane = decideTicketDrum({ drum: o.drum, priority: o.priority, labels, active })
  const drumLine = drumDecisionLine(stream, lane)
  if (drumLine) deps.say(`merge-stream: ${drumLine}`)
  deps.say(`merge-stream: enqueue ${o.branch} onto the coalescing merge train (base=main)`)
  const r = await train.enqueue(o.branch, {
    stream,
    preflightVerified: false,
    priority: lane.priority,
    drum: lane.kind === 'none' ? null : lane.drumId,
    landing: landingOf(o, deps.env),
  })
  const elapsed = Math.round((Date.now() - t0) / 1000)
  const reason = r.exit === 0 ? '' : r.line
  // `mainRed`: the structured red-main fact beside a non-red verdict; never dropped (MergeTrainOutcome.mainRed).
  const log = `${r.logPath ? `, log=${r.logPath}` : ''}${r.mainRed ? `, main_red=${r.mainRed}` : ''}`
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
      mainRed: r.mainRed ?? null,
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
