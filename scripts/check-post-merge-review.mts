#!/usr/bin/env node
/**
 * check-post-merge-review — backstop over the post-merge Opus review ledger (scripts/lib/post-merge-review.mts).
 *
 *   node scripts/check-post-merge-review.mts --list-open [--json]       open findings (deferred P0s marked with their
 *                                                                       ticket), review errors, pending reviews
 *   node scripts/check-post-merge-review.mts --fail-on-open [--json]    exit 1 while any P0 is `open`, any range's
 *                                                                       latest outcome is review_error, any review is
 *                                                                       still pending, or the ledger has an unparsable
 *                                                                       line (a blind review never passes: fail closed)
 *   node scripts/check-post-merge-review.mts --close <id> --by <sha>    close a finding with its fix-forward commit
 *                                                                       (`--by` must resolve to a commit in --root)
 *   node scripts/check-post-merge-review.mts --dispatch-open [--json]   claim + dispatch a fix-forward worker for every
 *                                                                       unowned open P0 (scripts/lib/post-merge-p0-
 *                                                                       dispatch.mts; same path the review child runs)
 *   node scripts/check-post-merge-review.mts --replay-errors [--concurrency N] [--dry-run] [--queue <file>] [--json]
 *                                                                       re-run (oldest first, `nice -n 10`, N at a
 *                                                                       time, default 2) every range whose latest
 *                                                                       outcome is review_error (orphaned starts are
 *                                                                       ledgered review_orphaned first) via the child
 *                                                                       (`post-merge-review.mts run`); each landed
 *                                                                       branch sha is the closest `landed` merge-train
 *                                                                       entry by updatedAt (fallback: range head).
 *                                                                       Never probes local Claude auth: the child's
 *                                                                       reviewer routes to authenticated pool nodes.
 *                                                                       A safety-stopped reviewer walks the child's
 *                                                                       opus -> opus-cyber ladder; REPLAY lines name
 *                                                                       the `tier=` that produced the outcome.
 * Options: --state-dir <dir> (default KOVO_GATE_STATE_DIR or ~/.config/kovo), --ledger <file>, --root <repo> (cwd).
 * scripts/verify-flip-gates.sh runs `--fail-on-open --json` next to check-kernel-review --fail-on-pending, so
 * default-ON flips and releases fail closed until every post-merge P0 is closed.
 * Exit: 0 ok, 1 open P0 / unresolved review error or pending review / malformed ledger / close rejected /
 * P0 left unowned / replay left errors, 2 usage error.
 * The dispatch / review / queue modules are imported lazily: the flip-gate backstop modes stay dependency-free.
 */
import { spawn, spawnSync } from 'node:child_process'
import { closeSync, mkdirSync, openSync, realpathSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  type FoldedDeferral,
  type FoldedFinding,
  type FoldedReview,
  type LedgerRecord,
  closeFinding,
  foldLedger,
  isOpenP0,
  ledgerPath,
  readLedger,
  resolveStateDir,
  recordOrphanedReviews,
  reviewBlindness,
  reviewLogPath,
} from './lib/post-merge-review-ledger.mts'

const TAG = 'check-post-merge-review'
const SHA_RE = /^[0-9a-f]{7,64}$/

interface Opts {
  mode: 'list' | 'fail' | 'close' | 'dispatch' | 'replay' | 'help'
  json: boolean
  dryRun: boolean
  concurrency: number
  /** Merge-train queue file for --replay-errors ('' = merge-train-queue.mjs queuePath(env)). */
  queue: string
  stateDir: string
  ledger: string
  root: string
  id: string
  by: string
}

export function parseArgs(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Opts {
  const o: Opts = {
    mode: 'help',
    json: false,
    dryRun: false,
    concurrency: 2,
    queue: '',
    stateDir: resolveStateDir(env),
    ledger: '',
    root: process.cwd(),
    id: '',
    by: '',
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!
    const val = (): string => {
      const v = argv[++i]
      if (!v || v.startsWith('--')) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--list-open') o.mode = 'list'
    else if (a === '--fail-on-open') o.mode = 'fail'
    else if (a === '--dispatch-open') o.mode = 'dispatch'
    else if (a === '--replay-errors') o.mode = 'replay'
    else if (a === '--dry-run') o.dryRun = true
    else if (a === '--queue') o.queue = resolve(val())
    else if (a === '--concurrency') {
      o.concurrency = Number(val())
      if (!Number.isInteger(o.concurrency) || o.concurrency < 1)
        throw new Error('--concurrency expects a positive integer')
    } else if (a === '--close') [o.mode, o.id] = ['close', val()]
    else if (a === '--by') o.by = val()
    else if (a === '--json') o.json = true
    else if (a === '--state-dir') o.stateDir = resolve(val())
    else if (a === '--ledger') o.ledger = resolve(val())
    else if (a === '--root') o.root = resolve(val())
    else if (a === '-h' || a === '--help') o.mode = 'help'
    else throw new Error(`unknown argument: ${a}`)
  }
  if (o.mode === 'close' && !o.by) throw new Error('--close requires --by <fix-forward sha>')
  if ((o.mode === 'dispatch' || o.mode === 'replay') && o.ledger)
    throw new Error(
      `${o.mode === 'dispatch' ? '--dispatch-open' : '--replay-errors'} uses --state-dir, not --ledger`,
    )
  o.ledger ||= ledgerPath(o.stateDir)
  return o
}

const brief = (f: FoldedFinding, deferral: FoldedDeferral | null) => ({
  id: f.id,
  severity: f.severity,
  ruleId: f.ruleId,
  branch: f.branch,
  file: f.file,
  line: f.line,
  edge: f.edge,
  proof: f.proof,
  head: f.head,
  ts: f.ts,
  /** Auto-own withheld under a structural ticket (scripts/lib/post-merge-p0-dispatch.mts); still open + blocking. */
  deferred: deferral ? { ticket: deferral.ticket, reason: deferral.reason, ts: deferral.ts } : null,
})

/**
 * Scan the ledger: open findings (P0 first), review errors, still-pending reviews. `ok` requires all of them empty:
 * an errored (unreplayed) or pending range was never fully reviewed, so its P0s are unknown, not absent.
 */
export function scanLedger(file: string) {
  const { records, malformed } = readLedger(file)
  const { findings, reviews, deferrals } = foldLedger(records)
  const withDeferral = (f: FoldedFinding) => brief(f, deferrals.get(f.id) ?? null)
  const open = findings.filter(f => f.status === 'open')
  open.sort((a, b) => a.severity.localeCompare(b.severity))
  const openP0 = open.filter(isOpenP0)
  const reviewErrors = reviewBlindness(records).errored
  const pending = reviews.filter(r => r.state === 'pending')
  return {
    ok: openP0.length === 0 && malformed === 0 && reviewErrors.length === 0 && pending.length === 0,
    ledger: file,
    malformed,
    openP0Count: openP0.length,
    openP0: openP0.map(withDeferral),
    open: open.map(withDeferral),
    closedCount: findings.filter(f => f.status === 'closed').length,
    reviewErrors,
    pending,
  }
}

function resolveCommit(root: string, sha: string): string {
  if (!SHA_RE.test(sha)) return ''
  const r = spawnSync('git', ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`], {
    cwd: root,
    encoding: 'utf8',
  })
  return r.status === 0 ? r.stdout.trim() : ''
}

/** Claim + dispatch every open P0 (already-owned ones are reported, never re-dispatched). */
async function dispatchOpen(o: Opts, env: NodeJS.ProcessEnv): Promise<number> {
  const { dispatchOpenP0s } = await import('./lib/post-merge-p0-dispatch.mts')
  const { findings } = foldLedger(readLedger(o.ledger).records)
  const say = (m: string) => process.stderr.write(`${m}\n`)
  const outcomes = await dispatchOpenP0s(
    { repo: o.root, stateDir: o.stateDir, findings: findings.filter(isOpenP0) },
    { env, say },
  )
  const ok = !outcomes.some(r => r.status === 'error')
  if (o.json) process.stdout.write(`${JSON.stringify({ ok, outcomes })}\n`)
  else
    for (const r of outcomes)
      process.stdout.write(`${r.status.toUpperCase()} ${r.id} ${r.stream}\n`)
  return ok ? 0 : 1
}

/** Merge-train queue ticket fields replay reads (the queue file carries more). */
export interface ReplayQueueTicket {
  branch: string
  sha: string
  state: string
  updatedAt: string
}
export interface ReplayPlan {
  review: FoldedReview
  branches: Array<{ name: string; sha: string; source: 'queue' | 'head' }>
}

/**
 * Every range whose latest outcome is review_error (oldest error first). Each landed branch resolves to the
 * `landed` queue entry closest (by updatedAt) to the review's start; with none, to the range head.
 */
export function planReplay(
  records: readonly LedgerRecord[],
  entries: readonly ReplayQueueTicket[],
): ReplayPlan[] {
  return reviewBlindness(records).errored.map(review => {
    const ref = Date.parse(review.startedAt ?? review.outcomeAt ?? '')
    const branches = review.landed.map(name => {
      let best: ReplayQueueTicket | null = null
      for (const e of entries) {
        if (e.branch !== name || e.state !== 'landed') continue
        const d = Math.abs(Date.parse(e.updatedAt) - ref)
        if (!best || d < Math.abs(Date.parse(best.updatedAt) - ref)) best = e
      }
      return best
        ? { name, sha: best.sha, source: 'queue' as const }
        : { name, sha: review.head, source: 'head' as const }
    })
    return { review, branches }
  })
}

async function readReplayQueue(o: Opts, env: NodeJS.ProcessEnv): Promise<ReplayQueueTicket[]> {
  const q = await import('./lib/merge-train-queue.mjs')
  const out: ReplayQueueTicket[] = []
  for (const e of q.readQueue(o.queue || q.queuePath(env)).entries)
    if ('updatedAt' in e && typeof e.updatedAt === 'string')
      out.push({ branch: e.branch, sha: e.sha, state: e.state, updatedAt: e.updatedAt })
  return out
}

/** Run one plan through the review child (`nice -n 10 node post-merge-review.mts run ...`); resolves its exit. */
function runReplayChild(o: Opts, p: ReplayPlan, env: NodeJS.ProcessEnv): Promise<number | null> {
  const child = join(dirname(fileURLToPath(import.meta.url)), 'lib', 'post-merge-review.mts')
  const reviewQueue = env.KOVO_REVIEW_QUEUE_FILE || join(o.stateDir, 'review-queue.json')
  const log = reviewLogPath(o.stateDir, p.review.reviewId)
  mkdirSync(dirname(log), { recursive: true })
  const fd = openSync(log, 'a')
  const args = [
    ...['-n', '10', process.execPath, child, 'run', '--repo', o.root],
    ...['--base', p.review.base, '--head', p.review.head, '--state-dir', o.stateDir],
    ...[
      '--queue-file',
      reviewQueue,
      ...p.branches.flatMap(b => ['--branch', `${b.name}=${b.sha}`]),
    ],
  ]
  return new Promise(done => {
    const c = spawn('nice', args, { cwd: o.root, env, stdio: ['ignore', fd, fd] })
    closeSync(fd)
    c.on('error', err => {
      process.stderr.write(`${TAG}: replay ${p.review.reviewId} spawn failed: ${err.message}\n`)
      done(null)
    })
    c.on('close', code => done(code))
  })
}

/** --replay-errors: re-run every errored range, bounded concurrency, one line per range + a summary. */
async function replayErrors(o: Opts, env: NodeJS.ProcessEnv): Promise<number> {
  const { records } = recordOrphanedReviews(o.stateDir, Date.now())
  const plans = planReplay(records, await readReplayQueue(o, env))
  const label = (p: ReplayPlan) =>
    `${p.review.reviewId} ${p.review.base.slice(0, 8)}..${p.review.head.slice(0, 8)} ` +
    `branches=${p.branches.map(b => `${b.name}@${b.sha.slice(0, 8)}(${b.source})`).join(',')}`
  if (o.dryRun) {
    if (o.json) process.stdout.write(`${JSON.stringify({ ok: true, dryRun: true, plans })}\n`)
    else for (const p of plans) process.stdout.write(`WOULD_REPLAY ${label(p)}\n`)
    process.stderr.write(`${TAG}: ${plans.length} errored range(s) to replay (dry run)\n`)
    return 0
  }
  const results: Array<{ reviewId: string; exit: number | null; state: string; detail: string }> =
    []
  let next = 0
  const worker = async () => {
    while (next < plans.length) {
      const p = plans[next++]!
      const exit = await runReplayChild(o, p, env)
      const { reviews } = foldLedger(readLedger(o.ledger).records)
      const rv = reviews.find(r => r.reviewId === p.review.reviewId)
      const ok = rv?.state === 'done' && rv.outcomeAt !== p.review.outcomeAt
      const tier = rv?.tier ? ` tier=${rv.tier}` : ''
      const detail = ok
        ? `verdict=${rv.verdict}${tier}`
        : `${rv?.errorClass ?? 'no_outcome'}${tier}: ${rv?.reason ?? `child exit ${exit}`}`
      results.push({ reviewId: p.review.reviewId, exit, state: ok ? 'done' : 'error', detail })
      if (!o.json)
        process.stdout.write(`REPLAY ${label(p)} -> ${ok ? 'done' : 'error'} ${detail}\n`)
    }
  }
  await Promise.all(Array.from({ length: Math.min(o.concurrency, plans.length) }, worker))
  const failed = results.filter(r => r.state !== 'done').length
  if (o.json) process.stdout.write(`${JSON.stringify({ ok: failed === 0, results })}\n`)
  process.stderr.write(
    `${TAG}: replayed ${plans.length} errored range(s): ${plans.length - failed} done, ${failed} still errored\n`,
  )
  return failed ? 1 : 0
}

export async function main(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  const out = (s: string) => process.stdout.write(`${s}\n`)
  const err = (s: string) => process.stderr.write(`${TAG}: ${s}\n`)
  let o: Opts
  try {
    o = parseArgs(argv, env)
  } catch (e) {
    err((e as Error).message)
    return 2
  }
  if (o.mode === 'help') {
    out(
      'usage: check-post-merge-review.mts --list-open | --fail-on-open | --dispatch-open ' +
        '| --close <id> --by <sha> | --replay-errors [--concurrency N] [--dry-run] [--queue <file>] [--json]',
    )
    return argv.length ? 0 : 2
  }
  if (o.mode === 'close') {
    const by = resolveCommit(o.root, o.by)
    if (!by) {
      err(`--by ${o.by} does not resolve to a commit in ${o.root}`)
      return 1
    }
    try {
      const f = closeFinding(o.ledger, o.id, by)
      out(
        o.json
          ? JSON.stringify({ ok: true, closed: brief(f, null), by })
          : `closed ${f.id} by ${by}`,
      )
      return 0
    } catch (e) {
      err((e as Error).message)
      return 1
    }
  }
  if (o.mode === 'dispatch') return dispatchOpen(o, env)
  if (o.mode === 'replay') return replayErrors(o, env)
  const scan = scanLedger(o.ledger)
  if (o.json) out(JSON.stringify(scan))
  else {
    for (const f of scan.open)
      out(
        `OPEN ${f.severity} ${f.id} ${f.ruleId} branch=${f.branch ?? 'unattributed'} ${f.file}:${f.line ?? '-'}` +
          (f.deferred ? ` deferred=${f.deferred.ticket}` : ''),
      )
    for (const r of scan.reviewErrors)
      out(
        `REVIEW_ERROR ${r.reviewId} ${r.base.slice(0, 8)}..${r.head.slice(0, 8)} ` +
          `class=${r.errorClass}: ${r.reason}`,
      )
    for (const r of scan.pending) out(`PENDING ${r.reviewId} started ${r.startedAt ?? '-'}`)
    if (scan.malformed)
      err(`${scan.malformed} unparsable ledger line(s) in ${scan.ledger} (fails closed)`)
    out(
      `${TAG}: ${scan.openP0Count} open P0, ${scan.open.length} open total, ${scan.closedCount} closed, ` +
        `${scan.reviewErrors.length} review error(s), ${scan.pending.length} pending`,
    )
  }
  return o.mode === 'fail' && !scan.ok ? 1 : 0
}

const isMain = (): boolean => {
  try {
    return (
      !!process.argv[1] &&
      realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
    )
  } catch {
    return false
  }
}
if (isMain()) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(`${TAG}: fatal: ${(err as Error)?.stack ?? err}\n`)
      process.exitCode = 1
    },
  )
}
