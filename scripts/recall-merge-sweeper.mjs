#!/usr/bin/env node
/**
 * Recall-queue merge sweeper: each sweep lands up to `--max-batch` (1..8) ready `agents/<stream>` branches through ONE
 * `node scripts/merge-batch.mjs <branches...> --remote-gate auto --json` call (bisecting, so a bad branch
 * costs O(log N) gates) instead of N serial merge-stream.sh locks; every merge-batch gate/review still applies.
 * Queue: `--queue` | `KOVO_RECALL_QUEUE_PATH` | `~/.config/kovo/recall-queue.json` (array or `{ items }`;
 * item `{ id?, stream|branch, status, priority?, finishedAt? }`). Atomic same-dir temp+rename writes onto a
 * fresh re-read under the feeder's `<queue>.lock` (`withQueueLock`), so feeder writes during a gate
 * survive. `main-red.lock` -> `YIELD_RED_MAIN`, no mutations. A retryable verdict re-offers the item next sweep, but
 * every non-neutral one spends the train's MAX_ATTEMPTS re-queue budget (`sweepAttempts`); an exhausted item leaves
 * as `merge_blocked` / `retry_budget_exhausted` instead of being re-batched forever. An `infra_fault` row spends no
 * attempt; its fault kind is settled by merge-infra-verdict settleRow (a repeating head fault is bounded by the same
 * budget, counted in `infraFaults`). A merge-batch run that names no verdict at all (crash, kill, unparsable summary)
 * is settled the same way: one head infra fault (its InfraFault kind) on every batched head, unless the run never
 * started or the sweeper's own shutdown killed it (an environment fault: merge-infra-verdict runFaultRow, never charged).
 * A branch-ref probe whose git call gave no answer (spawn failure, kill, unexpected exit) is an infra fault that gated no
 * head: the item stays ready, uncharged, and `once` exits 1; only git answering "no such ref" is MISSING.
 * Usage:
 *   node scripts/recall-merge-sweeper.mjs once [--max-batch 8] [--dry-run] [--json]
 *   node scripts/recall-merge-sweeper.mjs run [--interval-sec 20] [--max-batch 8] [--stop-when-idle]
 *   common: [--queue <path>] [--repo <dir>] [--base main] [--state-dir <dir>]
 */
import { spawn, spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs as parseCli } from 'node:util'
import { parseMergeBatchResultV1 } from './lib/harness-contracts.mts'
import {
  assertNever,
  conclusive,
  childVerdict,
  closeExit,
  foldInfraVerdict,
  inconclusive,
  runFaultRow,
  settleRow,
} from './lib/merge-infra-verdict.mts'
import {
  isMergeStatus,
  LANDED_STATUSES,
  MERGE_STATUS,
  NEUTRAL_STATUSES,
  RETRY_STATUSES,
} from './lib/merge-status.mts'
import { MAX_ATTEMPTS } from './lib/merge-train-settlement.mts'
import { acquirePidLock, releasePidLock } from './lib/pid-claim.mts'
import { resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { withQueueLock } from './recall-feeder.mjs'
import './lib/script-beacon.mts' // [stale-watch]

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
const KOVO_DIR = join(homedir(), '.config', 'kovo')
export const READY = 'ready_to_merge'
export const MAX_BATCH_CEILING = 8
/** blockReason of an item whose retryable verdicts spent the whole MAX_ATTEMPTS re-queue budget. */
export const RETRY_BUDGET_EXHAUSTED = 'retry_budget_exhausted'
/** Terminal merge-batch status -> conclusive blockReason (the item leaves the queue as `merge_blocked`). */
export const BLOCK_VERDICTS = Object.freeze({
  [MERGE_STATUS.BLOCKED_OPUS_REVIEW]: conclusive('opus_review'),
  [MERGE_STATUS.BLOCKED_KERNEL_REVIEW]: conclusive('kernel_review'),
  [MERGE_STATUS.KERNEL_REVIEW_FAILED]: conclusive('kernel_review'),
  [MERGE_STATUS.GATE_FAILED]: conclusive('gate_or_conflict'),
  [MERGE_STATUS.CONFLICT]: conclusive('gate_or_conflict'),
  [MERGE_STATUS.MISSING]: conclusive('missing_branch'),
})

/**
 * A non-landed merge-batch status -> InfraVerdict<blockReason>. Only a real conflict / review / gate verdict is
 * conclusive (terminal). A retryable or neutral outcome (CONFLICT_DEFERRED = "re-queue after this batch",
 * GATE_UNAVAILABLE, BASE_MOVED, BLOCKED_RED_MAIN, ...) or an unknown status is inconclusive: the item stays
 * `ready_to_merge` for the next sweep.
 */
export function blockVerdict(status) {
  if (RETRY_STATUSES.includes(status) || NEUTRAL_STATUSES.includes(status))
    return inconclusive('no_verdict', `${status}: retryable, re-queued for the next sweep`)
  return Object.hasOwn(BLOCK_VERDICTS, status)
    ? BLOCK_VERDICTS[status]
    : inconclusive('no_verdict', `${status}: not a terminal merge verdict`)
}

export const resolveQueuePath = (opts = {}, env = process.env) =>
  resolve(opts.queue || env.KOVO_RECALL_QUEUE_PATH || join(KOVO_DIR, 'recall-queue.json'))
export const resolveStateDir = (opts = {}, env = process.env) =>
  resolve(opts.stateDir || resolveKovoStatePath('gate', env))

export function branchOf(item) {
  if (typeof item?.branch === 'string' && item.branch) return item.branch
  const s = typeof item?.stream === 'string' ? item.stream : ''
  return !s || s.startsWith('agents/') ? s : `agents/${s}`
}
const keyOf = item => (item?.id != null ? `id:${item.id}` : `br:${branchOf(item)}`)
const safeUnlink = p => fs.rmSync(p, { force: true })

/** Queue JSON / shape corruption: the one ledger error the `run` loop never retries (every later sweep fails alike). */
const corruptQueue = message => Object.assign(new Error(message), { queueCorrupt: true })

/** Returns `{ doc, items }`; `doc` is what gets written back (array or object with `items`). */
export function readQueue(path) {
  const raw = fs.existsSync(path) ? fs.readFileSync(path, 'utf8') : ''
  let doc
  try {
    doc = raw.trim() ? JSON.parse(raw) : { items: [] }
  } catch (err) {
    throw corruptQueue(`recall queue ${path} is not valid JSON: ${err.message}`)
  }
  if (Array.isArray(doc)) return { doc, items: doc }
  if (!doc || typeof doc !== 'object')
    throw corruptQueue(`recall queue ${path} is not JSON array/object`)
  if (!Array.isArray(doc.items)) doc.items = []
  return { doc, items: doc.items }
}

/** Atomic write: temp file in the SAME directory as the queue (never the system temp dir) + rename. */
export function writeQueueAtomic(path, doc) {
  fs.mkdirSync(dirname(path), { recursive: true })
  const rand = Math.random().toString(36).slice(2, 8)
  const tmp = join(dirname(path), `.${basename(path)}.${process.pid}.${rand}.tmp`)
  try {
    fs.writeFileSync(tmp, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 })
    fs.renameSync(tmp, path)
  } catch (err) {
    safeUnlink(tmp)
    throw err
  }
}

const prio = it => Number(it.priority) || 0
const tsOf = v => {
  const t = typeof v === 'number' ? v : typeof v === 'string' ? Date.parse(v) : NaN
  return Number.isFinite(t) ? t : Number.POSITIVE_INFINITY
}
export const sortReady = items =>
  items
    .filter(it => it && it.status === READY && branchOf(it))
    .map((it, idx) => ({ it, idx }))
    .sort(
      (a, b) =>
        prio(b.it) - prio(a.it) || tsOf(a.it.finishedAt) - tsOf(b.it.finishedAt) || a.idx - b.idx,
    )
    .map(x => x.it)

export function clampBatch(n) {
  const v = Math.trunc(Number(n))
  return Number.isFinite(v) ? Math.min(MAX_BATCH_CEILING, Math.max(1, v)) : MAX_BATCH_CEILING
}

/**
 * One git call -> GitProbe: `ok` (exit 0, trimmed stdout), `absent` (exit `absentCode`: git answered "no such ref"), or
 * `failed` (a spawn failure, kill or any other exit: git gave no answer, an InfraFault via childVerdict).
 */
function gitProbe(repo, args, absentCode = null) {
  const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
  const exit = r.error
    ? { kind: 'spawn_error', message: r.error.message }
    : closeExit(r.status, r.signal, '')
  const answer = code =>
    code === 0
      ? { kind: 'ok', out: (r.stdout || '').trim() }
      : code === absentCode
        ? { kind: 'absent' }
        : null
  return foldInfraVerdict(childVerdict(exit, `git ${args[0]}`, answer), {
    conclusive: v => v,
    inconclusive: (fault, detail) => {
      const why = String(r.stderr || '')
        .trim()
        .split('\n')
        .at(-1)
      return { kind: 'failed', fault, detail: why ? `${detail}: ${why}` : detail }
    },
  })
}
/**
 * `resolve` -> `{ kind: 'ok', sha }` | `{ kind: 'absent' }` (the ref does not exist: MISSING) | `{ kind: 'failed',
 * fault, detail }` (no answer: never MISSING). `aheadCount` -1 when unknown (the branch is batched; merge-batch decides).
 */
export const defaultGitOps = {
  resolve: (repo, ref) => {
    const p = gitProbe(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], 1)
    return p.kind === 'ok' ? { kind: 'ok', sha: p.out } : p
  },
  aheadCount: (repo, base, br) => {
    const p = gitProbe(repo, ['rev-list', '--count', `${base}..${br}`])
    return p.kind === 'ok' ? Number(p.out) : -1
  },
}

/**
 * The fast-path row of one ready branch from its ref probe, or null (batched). A failed probe is an infra fault that
 * gated no head (`sha` empty: settleRow re-offers it next sweep, never charged); only git answering "no such ref" is
 * MISSING.
 */
function probeRow(ref, branch, ahead, base) {
  switch (ref.kind) {
    case 'failed':
      return {
        status: MERGE_STATUS.UNRESOLVED,
        outcome: 'infra_fault',
        fault: ref.fault,
        sha: '',
        note: ref.detail,
      }
    case 'absent':
      return { status: MERGE_STATUS.MISSING, note: `${branch} does not resolve in git` }
    case 'ok':
      return ahead() === 0
        ? { status: MERGE_STATUS.NOOP, sha: ref.sha, note: `already in ${base}` }
        : null
    default:
      return assertNever(ref)
  }
}

/**
 * merge-batch argv. `--base` is always forwarded so the sweeper's `already in <base>` check and the
 * actual merge target never split-brain (merge-batch would otherwise fall back to `main`).
 */
export function mergeBatchArgv({ branches, base }) {
  const args = [join(SCRIPT_DIR, 'merge-batch.mjs'), ...branches, '--remote-gate', 'auto', '--json']
  if (base) args.push('--base', base)
  return args
}

/** Runs merge-batch asynchronously (signals stay responsive) and parses its `--json` summary. */
export function defaultExecMergeBatch({ repo, branches, base, spawnFn = spawn }) {
  const args = mergeBatchArgv({ branches, base })
  return new Promise(done => {
    const child = spawnFn(process.execPath, args, { cwd: repo, stdio: ['ignore', 'pipe', 'pipe'] })
    const out = []
    let err = ''
    child.stdout.on('data', d => out.push(d))
    child.stderr.on('data', d => (err = (err + d).slice(-4000)))
    const settle = (exit, reason = 'no output') =>
      foldInfraVerdict(
        childVerdict(exit, 'merge-batch', () => {
          const parsed = parseMergeBatchResultV1(Buffer.concat(out).toString('utf8'))
          if (parsed.ok) return parsed.value
          reason = parsed.reason
          return null
        }),
        {
          conclusive: done,
          inconclusive: (fault, detail) => {
            const tail = err.trim().split('\n').slice(-2).join(' | ').slice(0, 240)
            done({ error: `${detail} (${reason})${tail ? `: ${tail}` : ''}`, fault })
          },
        },
      )
    child.on('error', e => settle({ kind: 'spawn_error', message: e.message }))
    child.on('close', (code, signal) => settle(closeExit(code, signal, '')))
  })
}

/**
 * Queue patch for one merge-batch result row, given the item's counters so far (`sweepAttempts`, `infraFaults`). A
 * neutral verdict (red main, dry-run) is free; an `infra_fault` row is settled by settleRow (free re-sweep, or terminal
 * `retry_budget_exhausted` once a head fault spent the budget); any other inconclusive one spends one attempt of the
 * train's MAX_ATTEMPTS budget and, once spent, is terminal (the same rules as merge-train-queue's verdictPatch).
 */
export function patchFor(r, at, fallbackSha, item) {
  const status = isMergeStatus(r?.status) ? r.status : MERGE_STATUS.UNRESOLVED
  const note = String(r?.note || '').slice(0, 500)
  if (LANDED_STATUSES.includes(status))
    return { status: 'merged', mergedAt: at, mergedSha: r?.sha || fallbackSha, note }
  const attempts = attemptsOf(item)
  const infra = settleRow(r, infraFaultsOf(item))
  const free = NEUTRAL_STATUSES.includes(status) || infra.kind === 'infra_retry'
  const spent = free || infra.kind === 'infra_exhausted' ? attempts : attempts + 1
  const verdict = blockVerdict(status)
  // An inconclusive verdict that spent the whole budget is itself conclusive: the item stops being re-batched.
  const exhausted =
    infra.kind === 'infra_exhausted' || (verdict.kind === 'inconclusive' && spent >= MAX_ATTEMPTS)
  const budgeted =
    exhausted && verdict.kind === 'inconclusive' ? conclusive(RETRY_BUDGET_EXHAUSTED) : verdict
  return foldInfraVerdict(budgeted, {
    conclusive: blockReason => ({
      status: 'merge_blocked',
      blockReason,
      note:
        blockReason === RETRY_BUDGET_EXHAUSTED
          ? `${budgetNote(infra, spent)}: ${status}${note ? ` ${note}` : ''}`.slice(0, 500)
          : note || status,
      lastSweepAt: at,
    }),
    inconclusive: () => ({
      lastSweepStatus: status,
      lastSweepAt: at,
      sweepAttempts: spent,
      ...(infra.kind === 'infra_retry' && infra.infraFaults
        ? { infraFaults: infra.infraFaults }
        : {}),
      ...(note ? { lastSweepNote: note } : {}),
    }),
  })
}
const counterOf = v => Math.max(0, Math.trunc(Number(v)) || 0)
const attemptsOf = item => counterOf(item?.sweepAttempts)
const infraFaultsOf = item => counterOf(item?.infraFaults)
const budgetNote = (infra, spent) =>
  infra.kind === 'infra_exhausted'
    ? `infra retry budget exhausted after ${infra.infraFaults} fault(s) on this head`
    : `re-queue budget exhausted after ${spent} attempt(s)`

/**
 * Apply `updates` (key -> item => patch) onto a FRESH read under the feeder's queue lock (`withQueueLock`,
 * the ONE `<queue>.lock`), so concurrent feeder ticks / adds are never clobbered. Only items still
 * `ready_to_merge` move (the patch sees the fresh item, so its `sweepAttempts` is never a stale snapshot). A terminal
 * patch clears the retry counter. The lock is held only for this read-modify-write, never across merge-batch.
 */
export function persistUpdates(queuePath, updates, lockDeps) {
  if (!updates.size) return 0
  return withQueueLock(
    queuePath,
    () => {
      const { doc, items } = readQueue(queuePath)
      let changed = 0
      for (const it of items) {
        const patchOf = it?.status === READY ? updates.get(keyOf(it)) : undefined
        if (!patchOf) continue
        const patch = patchOf(it)
        Object.assign(it, patch)
        if (patch.status === 'merged') delete it.blockReason
        if (patch.status) {
          delete it.sweepAttempts
          delete it.infraFaults
        }
        changed += 1
      }
      if (changed) writeQueueAtomic(queuePath, doc)
      return changed
    },
    lockDeps,
  )
}

/**
 * One sweep. opts: { queue, stateDir, repo, base, maxBatch, dryRun, now, execMergeBatch, gitOps, env, stopping }.
 * Returns { action: YIELD_RED_MAIN|IDLE|DRY_RUN|FAST_PATH|SWEPT|ERROR, batch, fastMerged, updates, ... }.
 */
export async function sweepOnce(opts = {}) {
  const env = opts.env || process.env
  const now = opts.now || (() => new Date().toISOString())
  const gitOps = opts.gitOps || defaultGitOps
  const execMergeBatch = opts.execMergeBatch || defaultExecMergeBatch
  const stopping = opts.stopping || (() => false) // runLoop: a stop signal arrived (our shutdown kills merge-batch)
  const queuePath = resolveQueuePath(opts, env)
  const base = opts.base || 'main'
  const top = opts.repo ? null : gitProbe(process.cwd(), ['rev-parse', '--show-toplevel'])
  const repo = opts.repo || (top?.kind === 'ok' && top.out) || process.cwd()
  const maxBatch = clampBatch(opts.maxBatch ?? MAX_BATCH_CEILING)
  const t0 = Date.now()
  const updates = new Map()
  const rows = []
  const batch = []
  const fastMerged = []
  const done = (action, extra = {}) => ({
    action,
    queue: queuePath,
    dryRun: !!opts.dryRun,
    batch: batch.map(b => b.branch),
    fastMerged,
    updates: rows,
    ...extra,
    elapsedMs: Date.now() - t0,
  })
  if (fs.existsSync(join(resolveStateDir(opts, env), 'main-red.lock')))
    return done('YIELD_RED_MAIN')
  const ready = sortReady(readQueue(queuePath).items)
  if (!ready.length) return done('IDLE')
  for (const it of ready) {
    if (batch.length >= maxBatch) break
    const branch = branchOf(it)
    if (batch.some(b => b.branch === branch) || rows.some(r => r.branch === branch)) continue
    const ref = gitOps.resolve(repo, branch)
    const fast = probeRow(ref, branch, () => gitOps.aheadCount(repo, base, branch), base)
    if (!fast) {
      batch.push({ key: keyOf(it), branch, sha: ref.sha, item: it })
      continue
    }
    const at = now()
    updates.set(keyOf(it), cur => patchFor(fast, at, '', cur))
    const { blockReason } = patchFor(fast, at, '', it)
    rows.push({
      branch,
      status: fast.status,
      ...(blockReason ? { blockReason } : {}),
      ...(fast.fault ? { fault: fast.fault } : {}),
    })
    if (fast.status === MERGE_STATUS.NOOP) fastMerged.push(branch)
  }
  if (opts.dryRun) return done('DRY_RUN')
  if (!batch.length) return done('FAST_PATH', { changed: persistUpdates(queuePath, updates) })
  const mb = await execMergeBatch({ repo, branches: batch.map(b => b.branch), base })
  const noVerdict = !mb || mb.error || !Array.isArray(mb.results)
  const error = noVerdict ? mb?.error || 'merge-batch returned no results' : ''
  const byBranch = new Map(noVerdict ? [] : mb.results.map(r => [r.branch, r]))
  for (const b of batch) {
    // No merge-batch verdict at all is a head infra fault on every batched head (fault-kind table + RETRY_BUDGET via
    // settleRow), so a merge-batch that keeps crashing ends the item `retry_budget_exhausted`, never re-batched forever;
    // a run that never started or that our own shutdown killed gated no head and is never charged (runFaultRow).
    const r = noVerdict
      ? { status: MERGE_STATUS.UNRESOLVED, ...runFaultRow(mb?.fault, b.sha, stopping()) }
      : byBranch.get(b.branch) || { status: MERGE_STATUS.UNRESOLVED }
    const at = now()
    updates.set(b.key, cur => patchFor(r, at, mb.baseSha, cur))
    const { blockReason } = patchFor(r, at, mb.baseSha, b.item)
    rows.push({ branch: b.branch, status: r.status, ...(blockReason ? { blockReason } : {}) })
  }
  const changed = persistUpdates(queuePath, updates)
  if (noVerdict) return done('ERROR', { changed, error })
  return done('SWEPT', { changed, gateCalls: mb.gateCalls ?? 0 })
}

/**
 * Single-sweeper guard: the shared pid-file claim (scripts/lib/pid-claim.mts) on `recall-merge-sweeper.lock` in the
 * state dir. The claim is never observable empty (published by link), two reclaimers of one dead holder never both
 * win (tombstone check), and release removes the lock only while this process still holds it.
 */
export function acquireSweepLock(stateDir) {
  const paths = { stateDir, pidFile: join(stateDir, 'recall-merge-sweeper.lock') }
  return acquirePidLock(paths) ? () => releasePidLock(paths) : null
}

/**
 * `run`: sweep every intervalSec; quiet on IDLE / repeated yields; 1 JSON line per acting sweep. A sweep that throws
 * (queue-lock wait, an unreadable ledger, a git probe) gated no head: it is logged as an `ERROR` sweep and the next
 * interval sweeps again; only a corrupt queue (`queueCorrupt`) ends the loop, since every later sweep fails alike.
 */
export async function runLoop(opts = {}, io = {}) {
  const log = io.log || (s => process.stdout.write(`${s}\n`))
  const intervalMs = Math.max(1, Number(opts.intervalSec ?? 20) * 1000)
  const signals = io.signals ?? ['SIGINT', 'SIGTERM']
  let stopping = false
  let wake = null
  const stop = () => {
    stopping = true
    wake?.()
  }
  for (const s of signals) process.on(s, stop)
  let last = ''
  let sweeps = 0
  try {
    while (!stopping) {
      const s = await sweepOnce({ ...opts, stopping: () => stopping }).catch(err => {
        if (err?.queueCorrupt) throw err
        return { action: 'ERROR', error: err?.message ?? String(err) }
      })
      sweeps += 1
      const quiet = s.action === 'IDLE' || (s.action === 'YIELD_RED_MAIN' && last === s.action)
      if (!quiet) log(JSON.stringify({ ts: new Date().toISOString(), ...s }))
      last = s.action
      if ((opts.stopWhenIdle && s.action === 'IDLE') || stopping) break
      await new Promise(r => {
        const t = setTimeout(r, intervalMs)
        wake = () => (clearTimeout(t), r())
      })
      wake = null
    }
  } finally {
    for (const s of signals) process.off(s, stop)
  }
  return { sweeps, stopped: stopping }
}

const CLI_OPTIONS = {
  'max-batch': { type: 'string', default: String(MAX_BATCH_CEILING) },
  'interval-sec': { type: 'string', default: '20' },
  queue: { type: 'string' },
  repo: { type: 'string' },
  base: { type: 'string' },
  'state-dir': { type: 'string' },
  'dry-run': { type: 'boolean', default: false },
  json: { type: 'boolean', default: false },
  'stop-when-idle': { type: 'boolean', default: false },
}
const camel = k => k.replace(/-(\w)/g, (_, c) => c.toUpperCase())
export function parseArgs(argv) {
  const cli = { args: argv, options: CLI_OPTIONS, allowPositionals: true }
  const { values: v, positionals } = parseCli(cli)
  const [cmd, ...extra] = positionals
  if (!['once', 'run'].includes(cmd))
    throw new Error(`expected subcommand once|run, got '${cmd ?? ''}'`)
  if (extra.length) throw new Error(`unknown argument: ${extra[0]}`)
  const intervalSec = Number(v['interval-sec'])
  if (!(intervalSec > 0)) throw new Error('--interval-sec must be a positive number')
  const o = Object.fromEntries(Object.entries(v).map(([k, x]) => [camel(k), x]))
  o.repo &&= resolve(o.repo)
  return { ...o, cmd, intervalSec, maxBatch: clampBatch(o.maxBatch) }
}

const fmtRow = u =>
  `  ${u.branch}  ${u.status}${u.blockReason ? ` (${u.blockReason})` : ''}${u.fault ? ` [git ${u.fault}]` : ''}`
function formatHuman(s) {
  const head = `${s.action} batch=${s.batch.length} fast_merged=${s.fastMerged.length}`
  const rows = s.updates.map(fmtRow)
  return `${[head + (s.error ? ` error=${s.error}` : ''), ...rows].join('\n')}\n`
}

async function main(argv) {
  let o
  try {
    o = parseArgs(argv)
  } catch (e) {
    process.stderr.write(
      `recall-merge-sweeper: ${e.message}\nusage: once|run [flags] (see header)\n`,
    )
    return 2
  }
  const release = o.dryRun ? () => {} : acquireSweepLock(resolveStateDir(o))
  if (!release) {
    process.stderr.write('recall-merge-sweeper: another sweeper holds the lock; exiting\n')
    return 0
  }
  try {
    if (o.cmd === 'run') return (await runLoop(o), 0)
    const s = await sweepOnce(o)
    process.stdout.write(o.json ? `${JSON.stringify(s)}\n` : formatHuman(s))
    return s.action === 'ERROR' || s.updates.some(u => u.fault) ? 1 : 0
  } finally {
    release()
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main(process.argv.slice(2)).then(
    code => (process.exitCode = code),
    err => {
      process.stderr.write(`recall-merge-sweeper: fatal: ${err?.message ?? err}\n`)
      process.exitCode = 2
    },
  )
}
