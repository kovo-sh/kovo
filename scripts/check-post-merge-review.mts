#!/usr/bin/env node
/**
 * check-post-merge-review — backstop over the post-merge Opus review ledger (scripts/lib/post-merge-review.mts).
 *
 *   node scripts/check-post-merge-review.mts --list-open [--json]       open findings (deferred P0s marked with their
 *                                                                       ticket), review errors (REPLAY_STOPPED: auto-
 *                                                                       replay stopped on a repeated failure signature,
 *                                                                       needs an owner), pending reviews
 *   node scripts/check-post-merge-review.mts --fail-on-open [--json]    exit 1 while any P0 is `open`, any range's
 *                                                                       latest outcome is review_error, any review is
 *                                                                       still pending, or the ledger has an unparsable
 *                                                                       line (a blind review never passes: fail closed)
 *   Both exit 1 and name the path when the ledger is missing or unreadable: a mistyped --ledger / --state-dir, or a
 *   host without the merge train's state, has reviewed nothing.
 *   ... --fail-on-open --snapshot-pending-wait [--json]                 snapshot the pending review ids at start and
 *                                                                       wait (ledger poll) only for THOSE to resolve;
 *                                                                       reviews started later are ignored (reported as
 *                                                                       ignoredConcurrentPending). Any open P0, review
 *                                                                       error, malformed line, or snapshot review past
 *                                                                       its own orphan backstop fails closed at once.
 *   ... --fail-on-open --commit <sha> [--json]                          the same check for a release of <sha>, on `main` or
 *                                                                       on a `release/v*` branch: an open P0 filed against
 *                                                                       code git proves is not in <sha>'s history is
 *                                                                       excluded (EXCLUDED lines, `releaseScope` in JSON).
 *                                                                       Code it cherry-picked (`-x`) counts as in it. A
 *                                                                       closed P0 blocks too when <sha> holds its code but
 *                                                                       not its fix (fix_not_in_release), or reverted that
 *                                                                       fix and kept the code (fix_reverted). A P0 filed
 *                                                                       against a revert also blocks when <sha> holds
 *                                                                       neither the revert nor the reverted change: it may
 *                                                                       hold the code the revert brought back
 *                                                                       (restored_by_revert), unless git proves that the
 *                                                                       revert took back only what the reviewed range
 *                                                                       itself brought, or came with another branch of the
 *                                                                       landing and touches no file of the P0 or its
 *                                                                       branch. A
 *                                                                       history that starts from a snapshot of an older
 *                                                                       one is judged joined with it, at the identical
 *                                                                       tree. One git cannot place still blocks
 *                                                                       (unknown_ancestry), and so do review errors, pending
 *                                                                       reviews and unparsable lines.
 *                                                                       (scripts/lib/post-merge-review-release-scope.mts)
 *   A P0 that only the coordinator's backlog names blocks --fail-on-open too, with --commit for every release, until it is
 *   done and names its fix. After that it blocks with --commit alone, each release that does not hold the fix. A missing
 *   backlog fails like a missing ledger (scripts/lib/post-merge-review-backlog-p0.mts).
 *   node scripts/check-post-merge-review.mts --file <row id> --findings <json file> [--dry-run] [--json]
 *                                                                       file every defect of that backlog row as an open
 *                                                                       P0 finding: an array of { base, head, file, line,
 *                                                                       ruleId, proof, edge?, branch? }, base..head being
 *                                                                       the commits that brought it. The fix of a done
 *                                                                       row closes them at once. The ledger then judges
 *                                                                       each like one a review found
 *   node scripts/check-post-merge-review.mts --prove-absent <id> --commit <release> --control <test name>
 *       [--adapted-tests <patch>] [--dry-run] [--json]                  for a closed P0 that blocks as restored_by_revert:
 *                                                                       runs the tests of its fix on the fault, the fix
 *                                                                       and the release (pool machines) and asks an
 *                                                                       independent reviewer. A proof is recorded, and
 *                                                                       --fail-on-open --commit then excludes the P0 for
 *                                                                       exactly that release and closing commit
 *                                                                       (scripts/lib/post-merge-review-absence-proof.mts)
 *   node scripts/check-post-merge-review.mts --close <id> --by <sha>    close a finding with its fix-forward commit
 *                                                                       (`--by` must resolve to a commit in --root)
 *   ... --close <id> --by <sha> --reason <text>                         close a closed finding again: its fix was reverted, and
 *                                                                       it no longer holds since <sha>, for this reason
 *   --close and --fail-on-open then mark every coord-backlog `r305-pm-*` row whose findings all settled done
 *   (scripts/lib/pmr-backlog-reconcile.mts; reported on stderr, never part of the exit code).
 *   node scripts/check-post-merge-review.mts --dispatch-open [--json]   claim + dispatch a fix-forward worker for every
 *                                                                       unowned open P0 (scripts/lib/post-merge-p0-
 *                                                                       dispatch.mts; same path the review child runs)
 *   node scripts/check-post-merge-review.mts --replay-errors [--concurrency N] [--dry-run] [--queue <file>] [--json]
 *                                                                       re-run (oldest first, own kovo-pmr scope, N at a
 *                                                                       time, default 2) every range whose latest
 *                                                                       outcome is review_error (orphaned starts are
 *                                                                       ledgered review_orphaned first) via the child
 *                                                                       (`post-merge-review.mts run`); each landed
 *                                                                       branch sha is the closest `landed` merge-train
 *                                                                       entry by updatedAt (fallback: range head).
 *                                                                       Each range is claimed first (a fresh
 *                                                                       review_started: pending, single-flight with
 *                                                                       post-merge-review-auto-replay.mts); a child
 *                                                                       with no outcome is ledgered review_error
 *                                                                       (exit 0: the typed REPLAY_CHILD_NO_OUTCOME
 *                                                                       fault, transport_failed). An old `kernel-*` id
 *                                                                       is never replayed (kernel changes are reviewed
 *                                                                       before landing): it stays errored.
 *                                                                       Refused up front (REPLAY_REFUSED, nothing
 *                                                                       ledgered) when this env configures no
 *                                                                       reviewer route (presence check only).
 *                                                                       A safety-stopped reviewer walks the child's
 *                                                                       opus -> opus-cyber ladder; REPLAY lines name
 *                                                                       the `tier=` that produced the outcome.
 * Options: --state-dir <dir> (default: lib/kovo-state-dir.mts `gate`), --ledger <file>, --root <repo> (cwd).
 * A release cut runs `--fail-on-open`: with `--commit` it fails closed on every P0 that commit may hold, without it on
 * every open P0.
 * Exit: 0 ok, 1 open P0 / unresolved review error or pending review / malformed ledger / close or --commit rejected /
 * P0 left unowned / replay left errors / no absence proof / missing or unreadable ledger (--list-open, --fail-on-open), 2 usage error.
 * The dispatch / review / queue modules are imported lazily: the flip-gate backstop modes stay dependency-free.
 */
import { spawn } from 'node:child_process'
import { readFileSync, realpathSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import {
  type AbsenceProofRecord,
  absenceProofOf,
} from './lib/post-merge-review-absence-proof-record.mts'
import {
  type FoldedDeferral,
  type FoldedFinding,
  type FoldedReview,
  type LedgerRecord,
  type ReviewStartedRecord,
  UnreadableLedgerError,
  appendLedger,
  closeFinding,
  findOrphanedReviews,
  foldLedger,
  isOpenP0,
  ledgerPath,
  readLedger,
  readRequiredLedger,
  resolveStateDir,
  reviewBlindness,
  reviewLogPath,
} from './lib/post-merge-review-ledger.mts'
import {
  asClosedFinding,
  type BacklogP0,
  filedRecords,
  unfiledBacklogP0s,
} from './lib/post-merge-review-backlog-p0.mts'
import { backlogPathForLedger } from './lib/pmr-backlog-reconcile.mts'
import {
  type ReleaseScopeVerdict,
  judgeRelease,
  resolveCommit,
} from './lib/post-merge-review-release-scope.mts'
import type { ReviewSpawnFailure, ScopeProbe } from './lib/post-merge-review-spawn.mts'
import type { SpawnableReplay } from './lib/post-merge-review-replay-child.mts'
import { replayStopNote, replayStops } from './lib/post-merge-review-replay-stop.mts'
import { foldReviewStates } from './lib/post-merge-review-state.mts'
import { recordOrphanedReviews } from './lib/post-merge-review-writer.mts'
import { type ChildExit, closeExit, exitStatus } from './lib/merge-infra-verdict.mts'

const TAG = 'check-post-merge-review'
/** --snapshot-pending-wait ledger poll interval; the wait itself ends at each review's own orphan backstop. */
const SNAPSHOT_POLL_MS = 500

interface Opts {
  mode: 'list' | 'fail' | 'file' | 'close' | 'dispatch' | 'replay' | 'prove' | 'help'
  json: boolean
  /** --fail-on-open only: wait for the reviews pending at gate start, ignore reviews started later. */
  snapshotPendingWait: boolean
  /** --replay-errors, --file: print what would be done and write nothing. --prove-absent: print the record instead of writing it. */
  dryRun: boolean
  concurrency: number
  /** Merge-train queue file for --replay-errors ('' = merge-train-queue-store.mts queuePath(env)). */
  queue: string
  stateDir: string
  ledger: string
  root: string
  /** The finding to close, or the backlog row to file. */
  id: string
  /** --file only: the JSON file with the findings. */
  findings: string
  by: string
  /** --close only: why a closed finding whose fix was reverted no longer holds ('' = `by` is its fix). */
  reason: string
  /** The release commit. --fail-on-open: its history decides which open P0s block ('' = every one does). */
  commit: string
  /** --prove-absent only: the test that shows a wanted match, and the patch that adapts the tests ('' = none). */
  control: string
  adaptedTests: string
}

export function parseArgs(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Opts {
  const o: Opts = {
    mode: 'help',
    json: false,
    snapshotPendingWait: false,
    dryRun: false,
    concurrency: 2,
    queue: '',
    stateDir: resolveStateDir(env),
    ledger: '',
    root: process.cwd(),
    id: '',
    findings: '',
    by: '',
    reason: '',
    commit: '',
    control: '',
    adaptedTests: '',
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
    else if (a === '--snapshot-pending-wait') o.snapshotPendingWait = true
    else if (a === '--dry-run') o.dryRun = true
    else if (a === '--queue') o.queue = resolve(val())
    else if (a === '--concurrency') {
      o.concurrency = Number(val())
      if (!Number.isInteger(o.concurrency) || o.concurrency < 1)
        throw new Error('--concurrency expects a positive integer')
    } else if (a === '--close') [o.mode, o.id] = ['close', val()]
    else if (a === '--file') [o.mode, o.id] = ['file', val()]
    else if (a === '--findings') o.findings = resolve(val())
    else if (a === '--prove-absent') [o.mode, o.id] = ['prove', val()]
    else if (a === '--control') o.control = val()
    else if (a === '--adapted-tests') o.adaptedTests = resolve(val())
    else if (a === '--by') o.by = val()
    else if (a === '--reason') o.reason = val().trim()
    else if (a === '--commit') o.commit = val()
    else if (a === '--json') o.json = true
    else if (a === '--state-dir') o.stateDir = resolve(val())
    else if (a === '--ledger') o.ledger = resolve(val())
    else if (a === '--root') o.root = resolve(val())
    else if (a === '-h' || a === '--help') o.mode = 'help'
    else throw new Error(`unknown argument: ${a}`)
  }
  if (o.snapshotPendingWait && o.mode !== 'fail')
    throw new Error('--snapshot-pending-wait requires --fail-on-open')
  const proving = o.mode === 'prove'
  if (o.commit && o.mode !== 'fail' && !proving)
    throw new Error('--commit requires --fail-on-open or --prove-absent')
  if (o.dryRun && o.mode !== 'replay' && o.mode !== 'file' && !proving)
    throw new Error('--dry-run requires --replay-errors, --file or --prove-absent')
  if ((o.mode === 'file') !== (o.findings !== ''))
    throw new Error('--file <backlog row id> and --findings <json file> go together')
  if (proving && (!o.commit || !o.control))
    throw new Error('--prove-absent requires --commit <release> and --control <test name>')
  if (!proving && (o.control || o.adaptedTests))
    throw new Error('--control and --adapted-tests require --prove-absent')
  if (o.mode === 'close' && !o.by) throw new Error('--close requires --by <fix-forward sha>')
  if (argv.includes('--reason') && (o.mode !== 'close' || !o.reason))
    throw new Error('--reason requires --close and a text')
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
 * an errored (unreplayed) or pending range was never fully reviewed, so its P0s are unknown, not absent. The P0s that only
 * the backlog names count as well.
 */
export function scanLedger(
  file: string,
  read = readRequiredLedger(file),
  env: NodeJS.ProcessEnv = process.env,
) {
  const { records, malformed } = read
  const { findings, reviews, deferrals } = foldLedger(records)
  const withDeferral = (f: FoldedFinding) => brief(f, deferrals.get(f.id) ?? null)
  const open = findings.filter(f => f.status === 'open')
  open.sort((a, b) => a.severity.localeCompare(b.severity))
  const openP0 = open.filter(isOpenP0)
  const reviewErrors = reviewBlindness(records).errored
  // Errored ranges auto-replay stopped on a repeated failure signature: still blocking, they need an owner.
  const stops = replayStops(records)
  const replayStopped = reviewErrors.flatMap(r => stops.get(r.reviewId) ?? [])
  const pending = reviews.filter(r => r.state === 'pending')
  const backlog = unfiledBacklogP0s(backlogPathForLedger(file, env), records)
  const backlogP0: readonly BacklogP0[] = backlog.blocking
  return {
    ok: openP0.length + malformed + reviewErrors.length + pending.length + backlogP0.length === 0,
    ledger: file,
    malformed,
    openP0Count: openP0.length,
    openP0: openP0.map(withDeferral),
    open: open.map(withDeferral),
    closedCount: findings.filter(f => f.status === 'closed').length,
    reviewErrors,
    replayStopped,
    pending,
    /** P0s no finding stands for: nothing says which commits hold them. With --commit also the done ones it lacks the fix of. */
    backlogP0,
    backlogFixed: backlog.fixed,
    backlogMissedFindings: backlog.missedFindings,
  }
}

type LedgerScan = ReturnType<typeof scanLedger>
interface GateScan extends LedgerScan {
  /** Present only with --commit. `blocking` also names the closed P0s whose fix the release lacks. */
  releaseScope?: {
    commit: string
    blocking: Array<{ id: string } & Exclude<ReleaseScopeVerdict, { kind: 'excluded' }>>
    closedBlockingCount: number
    excludedCount: number
    excluded: LedgerScan['openP0']
    /** The closed P0s that a recorded test run and review cleared, not git. */
    provenAbsent: AbsenceProofRecord[]
  }
}

/**
 * The scan --fail-on-open judges: every open P0, or with --commit (resolved by `main`) those that commit may hold, plus
 * the closed P0s whose code it may hold without their fix. A closed P0 that only a revert may have brought back is out
 * when its fault was proven absent from this very commit, for the commit that closes it now.
 */
function gateScan(o: Opts, env: NodeJS.ProcessEnv, read = readRequiredLedger(o.ledger)): GateScan {
  const scan = scanLedger(o.ledger, read, env)
  if (!o.commit) return scan
  const { findings } = foldLedger(read.records)
  const closedP0 = findings.filter(f => f.status === 'closed' && f.severity === 'P0')
  const judged = judgeRelease(o.root, o.commit, {
    open: findings.filter(isOpenP0),
    closed: [...closedP0, ...scan.backlogFixed.map(asClosedFinding)],
  })
  const blocking: NonNullable<GateScan['releaseScope']>['blocking'] = []
  const excluded: LedgerScan['openP0'] = []
  for (const p0 of scan.openP0) {
    const verdict = judged.open.get(p0.id)!
    if (verdict.kind === 'excluded') excluded.push(p0)
    else blocking.push({ id: p0.id, ...verdict })
  }
  let closedBlockingCount = 0
  const provenAbsent: AbsenceProofRecord[] = []
  const fixed = new Map(scan.backlogFixed.map(row => [row.id, row]))
  const closedBy = new Map(closedP0.map(f => [f.id, f.closedBy]))
  const backlogP0 = [...scan.backlogP0]
  for (const [id, verdict] of judged.closed) {
    if (verdict.kind === 'excluded') continue
    const row = fixed.get(id)
    if (row) {
      const { source, summary } = row
      backlogP0.push({ id, source, summary, reason: 'fix_not_in_release' })
      continue
    }
    if (verdict.reason === 'restored_by_revert') {
      const closing = () => resolveCommit(o.root, closedBy.get(id))
      const proof = absenceProofOf(read.absenceProofs, { id, release: o.commit, closing })
      if (proof) {
        provenAbsent.push(proof)
        continue
      }
    }
    closedBlockingCount += 1
    blocking.push({ id, ...verdict })
  }
  const out = new Set(excluded.map(f => f.id))
  const openP0 = scan.openP0.filter(f => !out.has(f.id))
  const { malformed, reviewErrors, pending } = scan
  return {
    ...scan,
    ok: blocking.length + malformed + reviewErrors.length + pending.length + backlogP0.length === 0,
    openP0Count: openP0.length,
    openP0,
    backlogP0,
    open: scan.open.filter(f => !out.has(f.id)),
    releaseScope: {
      commit: o.commit,
      blocking,
      closedBlockingCount,
      excludedCount: excluded.length,
      excluded,
      provenAbsent,
    },
  }
}

/**
 * --fail-on-open --snapshot-pending-wait: snapshot the pending review ids, then poll the ledger until every snapshot
 * id resolves. Fails closed (ok=false) the moment any open P0 / review error / malformed line appears, or a snapshot
 * review is past its own orphan backstop (findOrphanedReviews: backstopSec + idle log). Reviews that start after the
 * snapshot never block (ignoredConcurrentPending); their P0s / errors still fail closed once recorded.
 */
async function snapshotPendingScan(o: Opts, env: NodeJS.ProcessEnv) {
  const startedMs = Date.now()
  const logMtime = (id: string) =>
    statSync(reviewLogPath(o.stateDir, id), { throwIfNoEntry: false })?.mtimeMs ?? null
  let initialPendingIds: string[] | null = null
  for (;;) {
    const read = readRequiredLedger(o.ledger)
    const scan = gateScan(o, env, read)
    if (!initialPendingIds) {
      initialPendingIds = scan.pending.map(r => r.reviewId)
      process.stderr.write(
        `${TAG}: snapshot: waiting on ${initialPendingIds.length} pre-existing pending review(s)\n`,
      )
    }
    const initial = new Set(initialPendingIds)
    const blocking =
      scan.openP0Count > 0 ||
      (scan.releaseScope?.closedBlockingCount ?? 0) > 0 ||
      scan.reviewErrors.length > 0 ||
      scan.backlogP0.length > 0 ||
      scan.malformed > 0
    const orphanedSnapshotIds = findOrphanedReviews(read.records, Date.now(), logMtime)
      .map(r => r.reviewId)
      .filter(id => initial.has(id))
    const waitingOn = scan.pending.filter(r => initial.has(r.reviewId)).map(r => r.reviewId)
    if (blocking || orphanedSnapshotIds.length > 0 || waitingOn.length === 0)
      return {
        ...scan,
        ok: !blocking && orphanedSnapshotIds.length === 0,
        snapshotPendingWait: {
          initialPendingIds,
          waitingOn,
          orphanedSnapshotIds,
          ignoredConcurrentPending: scan.pending
            .filter(r => !initial.has(r.reviewId))
            .map(r => r.reviewId),
          waitedMs: Date.now() - startedMs,
        },
      }
    await delay(SNAPSHOT_POLL_MS)
  }
}

/** Claim + dispatch every open P0 (already-owned ones are reported, never re-dispatched). */
async function dispatchOpen(o: Opts, env: NodeJS.ProcessEnv): Promise<number> {
  const { dispatchOpenP0s, p0OutcomeLine } = await import('./lib/post-merge-p0-dispatch.mts')
  const { findings } = foldLedger(readLedger(o.ledger).records)
  const say = (m: string) => process.stderr.write(`${m}\n`)
  const outcomes = await dispatchOpenP0s(
    { repo: o.root, stateDir: o.stateDir, findings: findings.filter(isOpenP0) },
    { env, say },
  )
  const ok = !outcomes.some(r => r.status === 'error')
  if (o.json) process.stdout.write(`${JSON.stringify({ ok, outcomes })}\n`)
  else for (const r of outcomes) process.stdout.write(`${p0OutcomeLine(r)}\n`)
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
 * `landed` queue entry closest (by updatedAt) to the range's ORIGINAL review start (its first `review_started`,
 * i.e. the landing), never a replay claim's time; with none, to the range head.
 */
export function planReplay(
  records: readonly LedgerRecord[],
  entries: readonly ReplayQueueTicket[],
): ReplayPlan[] {
  const states = foldReviewStates(records)
  return reviewBlindness(records).errored.map(review => {
    const landedAt = states.get(review.reviewId)?.firstStartedAt ?? null
    const ref = Date.parse(landedAt ?? review.outcomeAt ?? '')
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

/** The merge-train queue's tickets (`queueFile` '' = merge-train-queue-store.mts queuePath(env)). */
export async function readReplayQueue(
  queueFile: string,
  env: NodeJS.ProcessEnv,
): Promise<ReplayQueueTicket[]> {
  const q = await import('./lib/merge-train-queue-store.mts')
  const out: ReplayQueueTicket[] = []
  for (const e of q.readQueue(queueFile || q.queuePath(env)).entries)
    if ('updatedAt' in e && typeof e.updatedAt === 'string')
      out.push({ branch: e.branch, sha: e.sha, state: e.state, updatedAt: e.updatedAt })
  return out
}

/** The replay child spawner + its scope probe (tests inject a fake spawn; production: node `spawn`). */
export interface ReplaySpawnDeps {
  readonly spawnChild: typeof spawn
  readonly scopeProbe: (env: NodeJS.ProcessEnv) => ScopeProbe
}

/** Run one plan's child command through the scoped review child (post-merge-review-spawn.mts); resolves its exit. */
async function runReplayChild(
  o: Opts,
  p: ReplayPlan,
  cmd: SpawnableReplay,
  env: NodeJS.ProcessEnv,
  deps: ReplaySpawnDeps,
): Promise<ChildExit> {
  const { spawnScopedReviewChild } = await import('./lib/post-merge-review-spawn.mts')
  return new Promise(done => {
    const failed = (f: ReviewSpawnFailure) => {
      process.stderr.write(`${TAG}: replay ${p.review.reviewId} spawn failed: ${f.reason}\n`)
      done({ kind: 'spawn_error', message: f.reason })
    }
    const r = spawnScopedReviewChild(p.review.reviewId, cmd.argv, {
      cwd: o.root,
      env: cmd.env,
      logPath: cmd.log,
      detached: false,
      spawnChild: deps.spawnChild,
      scopeProbe: deps.scopeProbe(env),
      say: l => process.stderr.write(`${l}\n`),
      onSpawnError: failed,
    })
    if (r.kind === 'spawn_failed') return failed(r)
    r.child.on('close', (code, signal) => {
      // systemd-run exited before node ran (e.g. it refused the unit): transport, never the review child's verdict.
      if (r.startWitness() === 'not_started')
        return failed({
          errorClass: 'transport_failed',
          reason: `systemd-run exit ${code ?? signal} before the review child started`,
        })
      done(closeExit(code, signal, ''))
    })
  })
}

/**
 * Re-claim one queued plan right before its child spawns (fresh `review_started`, so its orphan backstop counts
 * from the spawn, never from the up-front claim while it waited behind other plans). Proceeds only while the range
 * is still ours: pending on our own claim, or errored again (our aged claim was orphaned and nobody re-claimed it).
 * Any other state means another replayer claimed it (or it reached a verdict): skip, never double dispatch.
 */
export function reclaimForSpawn(
  ledgerFile: string,
  review: FoldedReview,
  claimedAt: string,
  claim: (ts: string) => ReviewStartedRecord,
  now: string,
): boolean {
  const r = foldLedger(readLedger(ledgerFile).records).reviews.find(
    x => x.reviewId === review.reviewId,
  )
  const ours = r?.state === 'error' || (r?.state === 'pending' && r.startedAt === claimedAt)
  if (ours) appendLedger(ledgerFile, [claim(now)])
  return ours
}

/** --replay-errors: re-run every errored range, bounded concurrency, one line per range + a summary. */
async function replayErrors(
  o: Opts,
  env: NodeJS.ProcessEnv,
  deps: ReplaySpawnDeps,
): Promise<number> {
  const rc = await import('./lib/post-merge-review-replay-child.mts')
  // Refused before any ledger write (no orphan rows, no claim, no outage): a wrong env is an operator fault.
  const routes = o.dryRun ? null : rc.reviewerRouteConfig(env)
  if (routes?.kind === 'none') {
    process.stderr.write(
      `${TAG}: REPLAY_REFUSED no reviewer route configured in this env (${routes.detail}); ` +
        `run from the merge-queue daemon's env\n`,
    )
    return 1
  }
  const { records } = recordOrphanedReviews(o.stateDir, Date.now())
  const plans = planReplay(records, await readReplayQueue(o.queue, env))
  const label = (p: ReplayPlan) =>
    `${p.review.reviewId} ${p.review.base.slice(0, 8)}..${p.review.head.slice(0, 8)} ` +
    `branches=${p.branches.map(b => `${b.name}@${b.sha.slice(0, 8)}(${b.source})`).join(',')}`
  if (o.dryRun) {
    if (o.json) process.stdout.write(`${JSON.stringify({ ok: true, dryRun: true, plans })}\n`)
    else for (const p of plans) process.stdout.write(`WOULD_REPLAY ${label(p)}\n`)
    process.stderr.write(`${TAG}: ${plans.length} errored range(s) to replay (dry run)\n`)
    return 0
  }
  const results: Array<{ reviewId: string; exit: number; state: string; detail: string }> = []
  const { REVIEW_BACKSTOP_SEC } = await import('./lib/post-merge-review.mts')
  // A retired (old kernel) review is never claimed and stays errored.
  const ready: Array<{ p: ReplayPlan; cmd: SpawnableReplay }> = []
  for (const p of plans) {
    const cmd = rc.replayChildCommand(o, p, env, { rangeBackstopSec: REVIEW_BACKSTOP_SEC })
    if (cmd.kind !== 'retired') {
      ready.push({ p, cmd })
      continue
    }
    results.push({ reviewId: p.review.reviewId, exit: 0, state: 'retired', detail: cmd.reason })
    if (!o.json) process.stdout.write(`REPLAY ${label(p)} -> retired ${cmd.reason}\n`)
  }
  // Single-flight: every selected range is claimed (pending) up front, so a concurrent auto-replay skips it.
  const claimedAt = new Date().toISOString()
  appendLedger(
    o.ledger,
    ready.map(({ p, cmd }) => rc.replayClaimRecord(p.review, cmd, claimedAt)),
  )
  let next = 0
  const worker = async () => {
    while (next < ready.length) {
      const { p, cmd } = ready[next++]!
      const claim = (ts: string) => rc.replayClaimRecord(p.review, cmd, ts)
      if (!reclaimForSpawn(o.ledger, p.review, claimedAt, claim, new Date().toISOString())) {
        results.push({ reviewId: p.review.reviewId, exit: 0, state: 'skipped', detail: 'claimed' })
        if (!o.json) process.stdout.write(`REPLAY ${label(p)} -> skipped claimed elsewhere\n`)
        continue
      }
      const childExit = await runReplayChild(o, p, cmd, env, deps)
      const exit = exitStatus(childExit)
      const fold = () => foldLedger(readLedger(o.ledger).records).reviews
      if (fold().find(r => r.reviewId === p.review.reviewId)?.state === 'pending') {
        // The child ledgered no outcome (spawn failure / crash): release the claim as a blocking error now.
        const { reviewId, base, head, landed } = p.review
        // Exit 0 with nothing ledgered is the typed REPLAY_CHILD_NO_OUTCOME fault; spawn / crash / kill is transport.
        const { reason, errorClass } = rc.noOutcomeError(reviewId, childExit)
        const ts = new Date().toISOString()
        appendLedger(o.ledger, [
          {
            kind: 'review_error',
            reviewId,
            base,
            head,
            landed,
            ts,
            reason,
            errorClass,
            gateFailures: [],
          },
        ])
      }
      const rv = fold().find(r => r.reviewId === p.review.reviewId)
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
  await Promise.all(Array.from({ length: Math.min(o.concurrency, ready.length) }, worker))
  const failed = results.filter(r => r.state === 'error').length
  const retired = results.filter(r => r.state === 'retired').length
  const done = results.filter(r => r.state === 'done').length
  const ok = failed + retired === 0
  if (o.json) process.stdout.write(`${JSON.stringify({ ok, results })}\n`)
  process.stderr.write(
    `${TAG}: replayed ${plans.length} errored range(s): ${done} done, ${failed} still errored, ` +
      `${retired} retired, ${plans.length - done - failed - retired} claimed elsewhere\n`,
  )
  return ok ? 0 : 1
}

/** Close the coord-backlog rows this ledger has settled (lazy import: listing modes stay dependency-free). */
async function reconcileBacklog(o: Opts, env: NodeJS.ProcessEnv): Promise<void> {
  const pmr = await import('./lib/pmr-backlog-reconcile.mts')
  const backlogPath = pmr.backlogPathForLedger(o.ledger, env)
  pmr.reconcilePmrBacklogAfterSettle(
    { backlogPath, pmrLedgerPath: o.ledger },
    l => void process.stderr.write(`${TAG}: ${l}\n`),
  )
}

export async function main(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
  deps?: ReplaySpawnDeps,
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
      'usage: check-post-merge-review.mts --list-open | --fail-on-open [--snapshot-pending-wait] [--commit <sha>] ' +
        '| --dispatch-open | --file <backlog row id> --findings <json file> [--dry-run] | --close <id> --by <sha> [--reason <text>] | --replay-errors [--concurrency N] [--dry-run] [--queue <file>] ' +
        '| --prove-absent <id> --commit <sha> --control <test name> [--adapted-tests <patch>] [--dry-run] [--json]',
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
      const f = closeFinding(
        o.ledger,
        o.id,
        by,
        o.reason ? { kind: 'fix_reverted', reason: o.reason } : { kind: 'fix' },
      )
      out(
        o.json
          ? JSON.stringify({ ok: true, closed: brief(f, null), by })
          : `closed ${f.id} by ${by}`,
      )
    } catch (e) {
      err((e as Error).message)
      return 1
    }
    await reconcileBacklog(o, env)
    return 0
  }
  if (o.mode === 'file') {
    try {
      const { records } = readRequiredLedger(o.ledger)
      const { findings, closes } = filedRecords(
        {
          ...{ root: o.root, backlog: backlogPathForLedger(o.ledger, env), rowId: o.id },
          json: readFileSync(o.findings, 'utf8'),
        },
        records,
      )
      if (!o.dryRun) appendLedger(o.ledger, [...findings, ...closes])
      if (o.json)
        out(JSON.stringify({ ok: true, dryRun: o.dryRun, filed: findings, closed: closes }))
      else
        for (const f of findings)
          out(
            `${o.dryRun ? 'WOULD_FILE' : 'FILED'} ${f.id} from ${o.id} ${f.base}..${f.head} ${f.file}:${f.line}` +
              closes
                .filter(c => c.id === f.id)
                .map(c => ` closed by ${c.by}`)
                .join(''),
          )
      return 0
    } catch (e) {
      err(`nothing filed: ${(e as Error).message}`)
      return 1
    }
  }
  if (o.mode === 'dispatch') return dispatchOpen(o, env)
  if (o.mode === 'replay') {
    const { defaultScopeProbe } = await import('./lib/post-merge-review-spawn.mts')
    return replayErrors(o, env, deps ?? { spawnChild: spawn, scopeProbe: defaultScopeProbe })
  }
  if (o.commit) {
    const release = resolveCommit(o.root, o.commit)
    if (!release) {
      const error = `--commit ${o.commit} does not resolve to a commit in ${o.root} (fails closed)`
      if (o.json) out(JSON.stringify({ ok: false, error }))
      err(error)
      return 1
    }
    o.commit = release
  }
  if (o.mode === 'prove') {
    const { proveAbsent } = await import('./lib/post-merge-review-absence-proof-cli.mts')
    return proveAbsent(o, env, { out, err })
  }
  let snap: Awaited<ReturnType<typeof snapshotPendingScan>> | null
  let scan: GateScan
  try {
    snap = o.snapshotPendingWait ? await snapshotPendingScan(o, env) : null
    scan = snap ?? gateScan(o, env)
  } catch (e) {
    if (!(e instanceof UnreadableLedgerError)) throw e
    const error = e.message
    if (o.json) out(JSON.stringify({ ok: false, error }))
    err(`${error} (fails closed)`)
    return 1
  }
  if (o.json) out(JSON.stringify(scan))
  else {
    for (const f of scan.open)
      out(
        `OPEN ${f.severity} ${f.id} ${f.ruleId} branch=${f.branch ?? 'unattributed'} ${f.file}:${f.line ?? '-'}` +
          (f.deferred ? ` deferred=${f.deferred.ticket}` : ''),
      )
    const scope = scan.releaseScope
    for (const b of scope?.blocking ?? []) out(`BLOCKING ${b.id} ${b.reason}: ${b.detail}`)
    for (const f of scope?.excluded ?? [])
      out(`EXCLUDED ${f.id} head=${f.head} not in release commit ${scope?.commit}`)
    for (const p of scope?.provenAbsent ?? [])
      out(
        `EXCLUDED ${p.id} proven absent from release commit ${p.release} by ${p.tests.length} test(s) of its fix ` +
          `${p.closing}, not by git (control ${JSON.stringify(p.control)}, review ${p.review.id} by ${p.review.model})`,
      )
    for (const p of scan.backlogP0)
      out(
        `BLOCKING ${p.id} only_in_backlog (${p.reason}): P0 of ${p.source} with no finding that names its commits; ` +
          `file it with --file ${p.id} --findings <json file>`,
      )
    for (const r of scan.reviewErrors)
      out(
        `REVIEW_ERROR ${r.reviewId} ${r.base.slice(0, 8)}..${r.head.slice(0, 8)} ` +
          `class=${r.errorClass}: ${r.reason}`,
      )
    for (const s of scan.replayStopped) out(`REPLAY_STOPPED ${s.reviewId} ${replayStopNote(s)}`)
    for (const r of scan.pending) out(`PENDING ${r.reviewId} started ${r.startedAt ?? '-'}`)
    if (snap) {
      const w = snap.snapshotPendingWait
      out(
        `SNAPSHOT initial=${w.initialPendingIds.length} orphaned=${w.orphanedSnapshotIds.join(',') || '-'} ` +
          `ignoredConcurrentPending=${w.ignoredConcurrentPending.join(',') || '-'} waitedMs=${w.waitedMs}`,
      )
    }
    if (scan.malformed)
      err(`${scan.malformed} unparsable ledger line(s) in ${scan.ledger} (fails closed)`)
    out(
      `${TAG}: ${scan.openP0Count} open P0, ${scan.open.length} open total, ${scan.closedCount} closed, ` +
        `${scan.reviewErrors.length} review error(s), ${scan.pending.length} pending, ` +
        `${scan.backlogP0.length} P0 only in the backlog ` +
        `(${scan.backlogMissedFindings.length} missed finding(s) left out)` +
        (scope
          ? `, ${scope.excludedCount} open P0 excluded (not in ${scope.commit}), ` +
            `${scope.closedBlockingCount} closed P0 without a proven fix in it, ` +
            `${scope.provenAbsent.length} closed P0 excluded by an absence proof`
          : ''),
    )
  }
  if (o.mode !== 'fail') return 0
  await reconcileBacklog(o, env)
  return scan.ok ? 0 : 1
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
