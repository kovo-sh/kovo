#!/usr/bin/env node
/**
 * Async post-merge R3-05 kernel review (`DECISION: R305-POST-MERGE-POLICY: a`): closes the `Post-review: pending <id>`
 * obligations that kovo-dispatch kernel merges land with (kernel-async-post-review.mts), with the SAME bar as the
 * synchronous lane: an independent fresh-session `claude-opus-5-5` reviewer reads the raw landed diff + oracle spec
 * and must author a rejecting FP bypass corpus case (`scripts/kernel-redblue-loop.mjs`, one round, no author fixes).
 * R305-GEMINI-SPILLOVER (kernel-review-route.mts): each dispatch takes ONE route: Opus; Opus Cyber once this review's
 * Opus session safety-stopped (exit 42); `gemini-4-neon-high` on a non-coordinator AgY node while Opus is unavailable
 * for the review and summed Gemini quota is >= 150% (an hourly Opus probe); else `wait` (`deferred_reviewer_route`,
 * no row). The `review_started` row carries the route (`reviewer`), every `review_error` row its `tier`. A safety stop
 * is never a verdict: it is recorded for the review (the next landing escalates it) and ledgered `transport_failed`.
 *
 * Dispatch (`dispatchKernelPostReviews`, called by `post-land-orchestrator.mts` on every main landing): the trusted
 * backlog scan (`check-kernel-review.ts` `scanPostReviews`, the `--fail-on-pending` authority) lists open IDs at the
 * repo HEAD; every open ID whose pending commit is in the landed history and is not already in flight / approved /
 * awaiting a fix-forward (the `kernel-<id>` review in `<gate state>/post-merge-reviews.jsonl`) gets a
 * `review_started` row and a detached child (`run`, below; output appended to its review log, own process group) in its
 * own `kovo-pmr-` systemd scope (post-merge-review-spawn.mts); a spawn failure is a replayable `transport_failed` row.
 * Format-equivalent / `Kernel-cosmetic:` / reviewed commits never carry a pending ID, so they never dispatch.
 * One dispatcher at a time: `<state>/kernel-post-merge-review.lock` (a live holder = `busy`; the next landing retries).
 *
 * Child: the pre-round FP fuzz at the landing commit M that brought the pending commit onto main's first-parent line
 * runs on a pool node (fuzz-failure-verdict `runPoolFuzz`: the gate's `pick --job worker-gate --exclude-node local`
 * placement under the trusted harness; this host never runs it). Green: a fresh worktree `agents/r305-close-<id>-<epoch>`
 * at M, reviewed over `M^1..M` by redblue with `--fuzz-attested M`, then:
 *   - APPROVED (redblue exit 0: corpus pin + `Reviewed-by:` + `Closes-post-review: <id>` on one commit, verified by
 *     check-kernel-review.ts --list-pending and worker-gate --preflight on a pool node, the preflight at `M..HEAD`
 *     recut onto current main via `--recut-from M` so main's tooling fixes govern a retry): the reviewer's commits are
 *     recut onto fresh main (settle `recutCloserOnMain`), then the branch is enqueued on the merge train
 *     (`merge-train-queue.mjs enqueue`) and `review_done { verdict: R305_APPROVED }` is ledgered;
 *   - REJECTED (final-round reject with >= 1 P0 the host repro gate did not mark unverified, or a failing pool fuzz
 *     case at M, typed `blocking_fp_regression`; redblue-log `settleLoopVerdict`): one P0 `finding` per distinct
 *     sanitized finding (redblue `sanitizeFinding`: zero raw probe strings) under its content-addressed id
 *     (post-merge-p0-id.mts `kernelP0Id`: review id + file/line/edge/proof), `review_done { verdict: R305_REJECTED }` and
 *     a terminal `findings_filed` row, all in ONE ledger write; then a `POST_MERGE_P0` line and one `p0` / `interrupt`
 *     coord-backlog fix-forward row (`r305-pm-<hash16 of id>`, any id length) for the ids the ledger did not know yet
 *     (a re-find of an already filed id, open or closed, is deduped). One settle per (reviewId, base, head): a settled
 *     range is never re-dispatched (a child started for one anyway skips, `range_settled`), not even once its
 *     fix-forwards close every P0: re-reviewing `M^1..M` at M cannot see a fix-forward, so a re-run only re-rolls the
 *     reviewer over unfixed code. Its `Post-review: pending` id stays open (release cuts stay
 *     blocked) until a `Closes-post-review: <id>` + `Reviewed-by:` closer lands, i.e. `kernel-redblue-loop.mjs
 *     --review-id <id>` approving a worktree at a main tip that carries the fix-forwards;
 *   - ADVISORY (final-round P1-only: `pre_existing_monotone` / `hardening_advisory` / repro-unverified):
 *     `review_done { verdict: R305_ADVISORY }` + an id-less `findings_filed` (settled once, never re-run) and one
 *     non-cascading p1 coord-backlog row; a rejection's P1s ride the same row. No P0, no fix-forward;
 *   - anything else (no pool node, a fuzz budget overrun / timeout / transport fault, handoff 42, no verdict, approval gates
 *     red, enqueue failure, setup failure, any infra throw: `KERNEL_POST_REVIEW_INFRA`): `review_error`,
 *     which the next landing re-dispatches. A red approval gate's failures ride the row (`gateFailures`, from the
 *     loop's `approval_gates` event) and the next attempt of that id passes them to the reviewer
 *     (`--prior-gate-failures`), so a one-round reviewer never repeats the same gate mistake blind.
 * Every state read goes through the one review state machine (post-merge-review-state.mts): an attempt in flight
 * blocks re-dispatch of its id whatever range a later fast-forward landing computes; every terminal row the child
 * writes (settle, skip, error) goes through the one serialized writer (post-merge-review-writer.mts).
 * The child runs in the standing consumer unit's env with its reviewer CLI resolved first (kernel-post-review-preflight.mts):
 * a missing CLI / unloaded unit is a `preflight_fault` outcome, never a `review_started` row or a review attempt.
 * Host load (devbox load-125 P0, DEVBOX-LOAD: a): this host runs no gate and no reviewer session (fuzz, preflight
 * and the reviewer's dispatch-worker session are pool-placed: redblue-pool-preflight.mts,
 * kernel-post-review-pool-session.mts; a placement / transport fault is `review_error { transport_failed }`, never a
 * local run); settled review worktrees are pruned once the loop returns. Every review run starts at once
 * (`DECISION: REVIEW-LIMIT-2`, no host run slot): its heavy steps are admitted by pool-scheduler node headroom (`admissionFloor`), never by a fixed count here.
 * Until the closer lands, `check-kernel-review.ts --fail-on-pending` and a pending row or an open P0 here
 * (`check-post-merge-review.mts --fail-on-open`) block release cuts only (`release-kovo`); landings never wait.
 *
 *   node scripts/lib/kernel-post-merge-review.mts run --review-id <id> --pending-sha <sha> --base <sha> --head <sha>
 *     --repo-dir <dir> --state-dir <dir>
 * Test hooks: KOVO_REDBLUE_DISPATCH_BIN (forwarded to the redblue loop's dispatch-worker stand-in),
 * KOVO_R305_POOL_SCHEDULER_BIN (a pool-scheduler.mjs stand-in with the same pick / remote-exec / release CLI).
 */
import { spawn, spawnSync } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { createLockFile, pidSignalable, readLockFile, removeLockIf } from './file-lock.mts'
import { runPoolFuzz } from './fuzz-failure-verdict.mts'
import {
  type LedgerRecord,
  type ReviewErrorClass,
  appendLedger,
  foldLedger,
  isOpenP0,
  ledgerPath,
  readLedger,
  resolveStateDir,
  reviewLogPath,
} from './post-merge-review-ledger.mts'
import { type ReviewState, foldReviewStates, settledVerdict } from './post-merge-review-state.mts'
import { commitTerminal, commitTerminalRows, uncommittedNote } from './post-merge-review-writer.mts'
import {
  type KernelSettled,
  advisoryBacklogLine,
  advisoryKernelReview,
  approveKernelReview,
  exitOf,
  recutCloserOnMain,
  rejectKernelReview,
} from './post-merge-review-kernel-settle.mts'
import {
  type RedblueFinding,
  type RedblueLib,
  readLoopVerdict,
  readRedblueAttemptLog,
  settleLoopVerdict,
} from './post-merge-review-redblue-log.mts'
import {
  readReviewerHealth,
  recordReviewerAuthOutage,
  recordReviewerHealthy,
} from './post-merge-review-health.mts'
import { type VerifierPool, schedulerPool } from './post-land-pool-verifier.mts'
import { type ReviewerPreflight, kernelReviewerPreflight } from './kernel-post-review-preflight.mts'
import {
  pruneSettledReviewWorktrees,
  reviewWorktreeRoot,
  runPooledRedblue,
} from './kernel-post-review-pool-session.mts'
import {
  type KernelReviewerRoute,
  classifyReviewerSessionEnd,
  dispatchReviewRoute,
  formatKernelReviewRoute,
  kernelReviewerTier,
  recordReviewerSessionEnd,
} from './kernel-review-route.mts'
import {
  KERNEL_REVIEW_MODEL,
  KERNEL_REVIEW_NEON_MODEL,
} from './kernel-review-spillover-fallback.mts'
import {
  type ReviewSpawnFailure,
  type ScopeProbe,
  defaultScopeProbe,
  spawnScopedReviewChild,
} from './post-merge-review-spawn.mts'

const SCRIPTS_DIR = dirname(dirname(fileURLToPath(import.meta.url)))
const SELF = fileURLToPath(import.meta.url)
const LOCK_FILE = 'kernel-post-merge-review.lock'
/** Every main tip's merge-gate PASS stamp (merge-batch-landing.mts / merge-stream.sh `fast_forward_base`). */
const MERGE_GATE_NOTES = 'refs/notes/merge-gate'
// kovo-cap: physical:R305_POST_MERGE_REVIEWER_WALL_CLOCK (one Opus reviewer session; redblue --dispatch-timeout-ms)
const DISPATCH_TIMEOUT_MS = 2 * 60 * 60_000
// kovo-cap: physical:R305_POST_MERGE_STEP_WALL_CLOCK (fuzz / range gate / preflight; redblue --step-timeout-ms)
const STEP_TIMEOUT_MS = 30 * 60_000
/** The child's orphan backstop: the reviewer session + its fuzz, two gates, preflight, setup and enqueue slack. */
const BACKSTOP_SEC = Math.ceil((DISPATCH_TIMEOUT_MS + 4 * STEP_TIMEOUT_MS) / 1000)

type Say = (line: string) => void
type Git = (args: readonly string[]) => { ok: boolean; out: string }
const gitIn =
  (cwd: string): Git =>
  args => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', maxBuffer: 64 << 20 })
    return { ok: exitOf(r, `git ${args[0]}`) === 0, out: String(r.stdout ?? '').trim() }
  }
const ledgerReviewId = (id: string) => `kernel-${id}`
const nowIso = () => new Date().toISOString()

export type KernelPostReviewOutcome =
  | {
      readonly kind: 'dispatched'
      readonly id: string
      readonly base: string
      readonly head: string
    }
  /** `findings_filed`: a settled rejection (terminal; see the module doc for how its pending id closes). */
  | {
      readonly kind: 'in_flight' | 'approved' | 'awaiting_fix' | 'findings_filed' | 'not_landed'
      readonly id: string
    }
  /** Reviewer auth outage (post-merge-review-health.json): one probe review is in flight, the rest wait for it. */
  | { readonly kind: 'deferred_auth_outage'; readonly id: string }
  /** R305-GEMINI-SPILLOVER `wait` (kernel-review-route.mts): no row, the next landing re-decides. Never settled. */
  | { readonly kind: 'deferred_reviewer_route'; readonly id: string; readonly reason: string }
  | { readonly kind: 'busy' }
  /** Reviewer preflight infra fault: no review started, nothing ledgered; the next landing re-runs the preflight. */
  | {
      readonly kind: 'preflight_fault'
      readonly fault: 'env_unresolved' | 'cli_missing'
      readonly detail: string
    }
  | { readonly kind: 'error'; readonly id: string | null; readonly detail: string }

/**
 * The review range of the landing that brought `pending` onto `landing`'s first-parent line.
 *   - Merge landing: M = the OLDEST first-parent commit of `landing` that contains `pending` (the ancestry path
 *     without `--first-parent`, intersected with the first-parent line: `--first-parent --ancestry-path` prunes the
 *     merge's second-parent edge and lists nothing); the range is `M^1..M`.
 *   - Fast-forward landing (`pending` itself is on the first-parent line): the branch's own commits, from the newest
 *     first-parent ancestor of `pending` that was a main tip (it carries the `refs/notes/merge-gate` PASS stamp every
 *     main tip gets; .githooks/reference-transaction) to `pending`. A branch that synced main in reaches back to its
 *     fork point: the range only widens, never drops a branch commit.
 * Fails closed when neither shape is found.
 */
function landingRange(
  git: Git,
  pending: string,
  landing: string,
): { base: string; head: string } | string {
  const span = `${pending.slice(0, 12)}..${landing.slice(0, 12)}`
  const firstParent = git(['rev-list', '--first-parent', landing])
  if (!firstParent.ok) return `git rev-list --first-parent ${landing.slice(0, 12)} failed`
  const line = firstParent.out.split('\n').filter(Boolean)
  const fullPending = git(['rev-parse', '--verify', `${pending}^{commit}`])
  if (!fullPending.ok) return `cannot resolve pending commit ${pending.slice(0, 12)}`
  const at = line.indexOf(fullPending.out)
  if (at >= 0) {
    const notes = git(['notes', `--ref=${MERGE_GATE_NOTES}`, 'list'])
    if (!notes.ok) return `git notes --ref=${MERGE_GATE_NOTES} list failed`
    const stamped = new Set(
      notes.out
        .split('\n')
        .map(l => l.split(' ')[1])
        .filter(Boolean),
    )
    const previous = line.slice(at + 1).find(c => stamped.has(c))
    if (!previous)
      return `fast-forward landing of ${pending.slice(0, 12)}: no earlier stamped main tip bounds the branch`
    return { base: previous, head: fullPending.out }
  }
  const ancestry = git(['rev-list', '--ancestry-path', `${pending}..${landing}`])
  if (!ancestry.ok) return `git rev-list --ancestry-path ${span} failed`
  const descendants = new Set(ancestry.out.split('\n').filter(Boolean))
  const head = line.filter(c => descendants.has(c)).at(-1)
  if (!head)
    return `no first-parent commit of ${landing.slice(0, 12)} contains ${pending.slice(0, 12)}`
  const base = git(['rev-parse', '--verify', `${head}^1`])
  const second = git(['rev-parse', '--verify', '--quiet', `${head}^2`])
  if (!base.ok || !second.ok)
    return `landing commit ${head.slice(0, 12)} is not a merge of the pending branch`
  return { base: base.out, head }
}

/**
 * Why one ID must not dispatch, from its review state machine (post-merge-review-state.mts): an attempt in flight
 * (whatever range a later fast-forward landing computes), an approval, or an open P0 awaiting its fix-forward. A
 * range's own settlement (`settledVerdict`) is checked once the range is known. A legacy rejection without a
 * settlement row re-runs once its P0s close; that run files its findings under content ids and settles it.
 */
function dispatchBlock(
  state: ReviewState | undefined,
  findings: ReturnType<typeof foldLedger>['findings'],
): 'in_flight' | 'approved' | 'awaiting_fix' | null {
  if (!state) return null
  if (state.attempt.kind === 'started') return 'in_flight'
  if (state.attempt.kind === 'settled' && state.attempt.verdict === 'approved') return 'approved'
  if (findings.some(f => f.reviewId === state.reviewId && isOpenP0(f))) return 'awaiting_fix'
  return null
}

export interface DispatchOptions {
  readonly repoDir: string
  /** Orchestrator state root (lock + coord-backlog). The ledger lives at the `gate` location. */
  readonly stateDir: string
  readonly landingSha: string
  readonly dryRun: boolean
  readonly env?: NodeJS.ProcessEnv
  readonly say?: Say
  /** Review child spawner (default node `spawn`) and the probe of its own `kovo-pmr-` scope (default: from `env`). */
  readonly spawnChild?: typeof spawn
  readonly scopeProbe?: ScopeProbe
}

/** Dispatch one async review per open, landed, undispatched `Post-review: pending` ID (see the module doc). */
export async function dispatchKernelPostReviews(
  o: DispatchOptions,
): Promise<KernelPostReviewOutcome[]> {
  const env = o.env ?? process.env
  const say = o.say ?? (l => void process.stderr.write(`${l}\n`))
  let scan: { violations: string[]; open: Array<{ reviewId: string; commit: string }> }
  try {
    const checker = (await import(
      pathToFileURL(join(SCRIPTS_DIR, 'check-kernel-review.ts')).href
    )) as {
      scanPostReviews: (opts: { rootDir: string }) => typeof scan
    }
    scan = checker.scanPostReviews({ rootDir: o.repoDir })
  } catch (err) {
    return [
      { kind: 'error', id: null, detail: `post-review scan threw: ${(err as Error).message}` },
    ]
  }
  if (scan.violations.length)
    return [{ kind: 'error', id: null, detail: scan.violations.join(' | ') }]
  if (scan.open.length === 0) return []
  const lock = join(o.stateDir, LOCK_FILE)
  const token = `${process.pid}:${Date.now()}`
  if (!o.dryRun) {
    mkdirSync(o.stateDir, { recursive: true })
    while (!createLockFile(lock, token)) {
      const cur = readLockFile(lock)
      if (cur === null) continue
      const holder = Number.parseInt(cur.text.split(':')[0] ?? '', 10)
      if (holder > 0 && pidSignalable(holder)) return [{ kind: 'busy' }]
      removeLockIf(lock, c => c.text === cur.text)
    }
  }
  try {
    const git = gitIn(o.repoDir)
    const ledger = ledgerPath(resolveStateDir(env))
    const { records } = readLedger(ledger)
    const states = foldReviewStates(records)
    const { findings } = foldLedger(records)
    const out: KernelPostReviewOutcome[] = []
    // A reviewer auth outage sends ONE probe review (an in-flight review already is one); its verdict reopens the fan-out.
    const outage = readReviewerHealth(resolveStateDir(env), 'model').status === 'auth_outage'
    // Resolved once, before the first review_started row (kernel-post-review-preflight.mts).
    let reviewer: ReviewerPreflight | undefined
    let probing =
      outage &&
      [...states.values()].some(
        r => r.reviewId.startsWith('kernel-') && r.attempt.kind === 'started',
      )
    // `records` is this pass's snapshot: an id dispatched earlier in the pass (one id on several commits) is in flight.
    const claimed = new Set<string>()
    for (const { reviewId: id, commit } of scan.open) {
      if (!git(['merge-base', '--is-ancestor', commit, o.landingSha]).ok) {
        out.push({ kind: 'not_landed', id })
        continue
      }
      const state = claimed.has(id)
        ? 'in_flight'
        : dispatchBlock(states.get(ledgerReviewId(id)), findings)
      if (state) {
        out.push({ kind: state, id })
        continue
      }
      if (probing) {
        out.push({ kind: 'deferred_auth_outage', id })
        continue
      }
      const range = landingRange(git, commit, o.landingSha)
      if (typeof range === 'string') {
        out.push({ kind: 'error', id, detail: range })
        continue
      }
      const prior = settledVerdict(states.get(ledgerReviewId(id)), range)
      if (prior) {
        out.push({ kind: prior, id })
        continue
      }
      if (!o.dryRun) {
        reviewer ??= kernelReviewerPreflight(env, o.repoDir)
        if (reviewer.kind === 'fault') {
          out.push({ kind: 'preflight_fault', fault: reviewer.fault, detail: reviewer.detail })
          say(
            `[kernel-post-merge-review] R305_POST_MERGE_PREFLIGHT_FAULT fault=${reviewer.fault} ${reviewer.detail}`,
          )
          break
        }
      }
      // R305-GEMINI-SPILLOVER: Opus, Neon on a non-coordinator AgY node during an Opus outage, or wait (no row).
      const route = o.dryRun ? ({ kind: 'opus' } as const) : dispatchReviewRoute(env, id, say)
      if (route.kind === 'wait') {
        out.push({ kind: 'deferred_reviewer_route', id, reason: route.reason })
        continue
      }
      probing = outage
      claimed.add(id)
      out.push({ kind: 'dispatched', id, ...range })
      if (o.dryRun || reviewer?.kind !== 'ready') continue
      const rid = ledgerReviewId(id)
      const fields = { reviewId: rid, ...range, landed: [commit], ts: nowIso() }
      const started = { kind: 'review_started' as const, ...fields, backstopSec: BACKSTOP_SEC }
      appendLedger(ledger, [{ ...started, reviewer: route }])
      const log = reviewLogPath(resolveStateDir(env), rid)
      const args = [SELF, 'run', '--review-id', id, '--pending-sha', commit, '--base', range.base]
      args.push('--head', range.head, '--repo-dir', o.repoDir, '--state-dir', o.stateDir)
      args.push(
        '--reviewer',
        route.kind,
        ...(route.kind === 'neon' ? ['--reviewer-node', route.node] : []),
      )
      // A spawn / scope failure is reviewer infra: a replayable `transport_failed` row (the next landing re-dispatches),
      // never a throw out of the orchestrator nor a dangling `review_started`.
      const spawnError = (f: ReviewSpawnFailure) => {
        const row = { kind: 'review_error' as const, ...fields, ts: nowIso(), reason: f.reason }
        const rows = [{ ...row, errorClass: f.errorClass, gateFailures: [] }]
        // Settles only the attempt it started: an async spawn `error` may come after a newer attempt started.
        const what = `class=${f.errorClass} ${f.reason}`
        const log = { say, tag: '[kernel-post-merge-review] R305_POST_MERGE_ERROR_DROPPED', what }
        if (commitTerminalRows(ledger, { reviewId: rid, startedAt: fields.ts }, rows, log))
          say(`[kernel-post-merge-review] R305_POST_MERGE_ERROR id=${id} ${what}`)
      }
      const r = spawnScopedReviewChild(rid, args, {
        cwd: o.repoDir,
        env: reviewer.env,
        logPath: log,
        detached: true,
        spawnChild: o.spawnChild ?? spawn,
        scopeProbe: o.scopeProbe ?? defaultScopeProbe(env),
        say,
        onSpawnError: spawnError,
      })
      if (r.kind === 'spawn_failed') {
        spawnError(r)
        out[out.length - 1] = { kind: 'error', id, detail: r.reason }
        continue
      }
      const child = r.child
      say(
        `[kernel-post-merge-review] R305_POST_MERGE_DISPATCHED id=${id} range=${range.base.slice(0, 12)}..${range.head.slice(0, 12)} pid=${child.pid} cli=${reviewer.cli} ${formatKernelReviewRoute(route)}`,
      )
    }
    return out
  } finally {
    if (!o.dryRun) removeLockIf(lock, c => c.text === token)
  }
}

// ── Child ────────────────────────────────────────────────────────────────────────────────────────────────────────

interface ChildOptions {
  readonly id: string
  readonly pendingSha: string
  readonly base: string
  readonly head: string
  readonly repoDir: string
  readonly stateDir: string
  readonly env: NodeJS.ProcessEnv
  readonly say: Say
  /** Where the pre-round fuzz runs (never this host). */
  readonly pool: VerifierPool
  /** The previous errored attempt's approval-gate failures (its state machine `priorGateFailures`). */
  readonly priorGateFailures: readonly string[]
  /** The dispatcher's R305-GEMINI-SPILLOVER reviewer route (kernel-review-route.mts). */
  readonly route: KernelReviewerRoute
}
type ErrorClass = Exclude<ReviewErrorClass, 'review_orphaned'>
type ReviewResult =
  | { readonly kind: 'approved'; readonly branch: string }
  | {
      readonly kind: 'rejected'
      /** P0 findings the host repro gate did not mark unverified (redblue-log `settleLoopVerdict`). */
      readonly blocking: readonly RedblueFinding[]
      readonly advisories: readonly RedblueFinding[]
    }
  /** Final-round P1-only verdict: settled once, P1 backlog, no fix-forward (redblue-log `settleLoopVerdict`). */
  | { readonly kind: 'advisory'; readonly advisories: readonly RedblueFinding[] }
  | {
      readonly kind: 'error'
      readonly reason: string
      readonly errorClass: ErrorClass
      /** This attempt's independent approval-gate failures (redblue `approval_gates`), for the next attempt. */
      readonly gateFailures: readonly string[]
    }

/** One redblue run (one round) over `M^1..M` in `wt`, logging to `logDir`; its reviewer session is pool-placed. */
function runRedblue(o: ChildOptions, wt: string, logDir: string) {
  const argv = [
    '--worktree',
    wt,
    '--base',
    o.base,
    '--bypass-id',
    `${o.id}-fp`,
    '--review-id',
    o.id,
  ]
  const model = o.route.kind === 'neon' ? KERNEL_REVIEW_NEON_MODEL : KERNEL_REVIEW_MODEL
  argv.push('--reviewer-model', model, '--max-rounds', '1', '--max-fuzz-fixes', '0')
  if (o.route.kind === 'neon') argv.push('--reviewer-node', o.route.node)
  if (o.route.kind === 'cyber') argv.push('--reviewer-route', 'cyber')
  // The reviewer audits M^1..M at M; the approval preflight gates the closer as it lands (M..HEAD recut onto main).
  argv.push('--fuzz-attested', o.head, '--recut-from', o.head)
  argv.push('--dispatch-timeout-ms', String(DISPATCH_TIMEOUT_MS))
  argv.push('--step-timeout-ms', String(STEP_TIMEOUT_MS), '--log-dir', logDir)
  if (o.priorGateFailures.length)
    argv.push('--prior-gate-failures', JSON.stringify(o.priorGateFailures))
  return runPooledRedblue({ argv, env: o.env, pool: o.pool, say: o.say })
}

/** One review: pool fuzz at M, then a worktree at M and a one-round redblue loop over `M^1..M`, classified. */
async function reviewOnce(o: ChildOptions): Promise<ReviewResult> {
  const stamp = Math.floor(Date.now() / 1000)
  const rbLib = (await import(
    pathToFileURL(join(SCRIPTS_DIR, 'kernel-redblue-loop.mjs')).href
  )) as RedblueLib
  const suite = rbLib.DEFAULT_FUZZ_TEST
  const fuzz = await runPoolFuzz({
    repoDir: o.repoDir,
    sha: o.head,
    suite,
    jobName: `r305-fuzz-${o.head.slice(0, 12)}`,
    timeoutMs: STEP_TIMEOUT_MS,
    pool: o.pool,
  })
  const where = fuzz.node ?? 'no node'
  if (fuzz.verdict.kind === 'inconclusive') {
    const fault = `${fuzz.verdict.fault}: ${fuzz.verdict.detail}`
    o.say(`[kernel-post-merge-review] R305_POST_MERGE_FUZZ_INFRA id=${o.id} node=${where} ${fault}`)
    return {
      kind: 'error',
      reason: `pool fuzz infra fault on ${where} (${fault})`,
      errorClass: 'review_failed',
      gateFailures: [],
    }
  }
  if (fuzz.verdict.value.length) {
    const cases = fuzz.verdict.value.join('; ')
    const summary = `kernel FP property fuzzer is red at landed commit ${o.head.slice(0, 12)} on ${where}: ${cases}`
    // A host-run property fuzz case red at M is a host-attested FP regression: blocking, never downgraded.
    const fuzzFinding: RedblueFinding = {
      ...{
        index: 1,
        file: suite,
        line: null,
        invariant: null,
        probeClass: null,
        summary,
        reproTest: suite,
      },
      classification: 'blocking_fp_regression',
      severity: 'P0',
      provenance: {
        kind: 'repro_verified',
        reproPath: suite,
        detail: `host pool fuzz red on ${where}`,
      },
    }
    return { kind: 'rejected', blocking: [fuzzFinding], advisories: [] }
  }
  const branch = `agents/r305-close-${o.id}-${stamp}`
  const wt = join(reviewWorktreeRoot(o.env), `${o.id}-${stamp}`)
  const created = spawnSync(
    'bash',
    [join(SCRIPTS_DIR, 'wt-new.sh'), '--no-tsc-seed', branch, wt, o.head],
    {
      cwd: o.repoDir,
      env: o.env,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 64 << 20,
    },
  )
  const wtExit = exitOf(created, 'wt-new.sh')
  if (wtExit !== 0)
    return {
      kind: 'error',
      reason: `wt-new.sh exit=${wtExit}: ${String(created.stderr).trim().slice(-300)}`,
      errorClass: 'review_failed',
      gateFailures: [],
    }
  const logDir = join(resolveStateDir(o.env), 'merge-logs', `r305-post-merge-${o.id}-${stamp}`)
  const run = await runRedblue(o, wt, logDir)
  const { status, exit: rbExit } = run
  // The loop is done with `wt`: drop it and every settled review's worktree (the closer branch stays).
  pruneSettledReviewWorktrees({ repoDir: o.repoDir, own: wt, env: o.env, say: o.say })
  const end = classifyReviewerSessionEnd(run)
  if (end.kind === 'fault' && end.transport) {
    const reason = `pool reviewer session: ${end.detail} (log ${logDir})`
    return { kind: 'error', reason, errorClass: 'transport_failed', gateFailures: [] }
  }
  // A typed outage or a safety stop: recorded for the route (the next dispatch escalates or waits), replayable,
  // never settled. A safety-stopped session's VERDICT text is never read: the review re-runs on the next tier.
  if (end.kind === 'quota_outage' || end.kind === 'safety_stop') {
    const at = Date.now()
    const note = recordReviewerSessionEnd({
      stateDir: resolveStateDir(o.env),
      reviewId: o.id,
      route: o.route,
      end,
      now: at,
    })
    o.say(
      `[kernel-post-merge-review] R305_POST_MERGE_REVIEWER_${end.kind.toUpperCase()} id=${o.id} ${note} ${end.detail}`,
    )
    const what = end.kind === 'safety_stop' ? 'reviewer safety stop' : 'reviewer outage'
    const reason = `${what}: ${end.detail}; ${note} (log ${logDir})`
    return { kind: 'error', reason, errorClass: 'transport_failed', gateFailures: [] }
  }
  if (end.kind === 'verdict' && end.status === 'approved') {
    // The closer lands from fresh main (its own additive pin diff), never from the stale landing commit M.
    const recut = recutCloserOnMain(o, branch, o.head)
    if (recut.kind === 'failed') {
      const reason = `closer ${branch} recut onto main: ${recut.detail}`
      return { kind: 'error', reason, errorClass: 'review_failed', gateFailures: [] }
    }
    o.say(
      `[kernel-post-merge-review] R305_POST_MERGE_CLOSER_RECUT id=${o.id} main=${recut.main.slice(0, 12)} tip=${recut.tip.slice(0, 12)} commits=${recut.commits}`,
    )
    return { kind: 'approved', branch }
  }
  const settlement =
    end.kind === 'verdict' && end.status === 'exhausted'
      ? settleLoopVerdict(readLoopVerdict(rbLib, logDir))
      : { kind: 'none' as const }
  if (settlement.kind !== 'none') return settlement
  const { authMissing, gateFailures } = readRedblueAttemptLog(logDir)
  return {
    kind: 'error',
    reason: `${authMissing ? 'auth-missing: ' : ''}redblue status=${status ?? 'none'} exit=${rbExit} (log ${logDir})`,
    errorClass: authMissing ? 'auth_missing' : 'review_failed',
    gateFailures,
  }
}

/**
 * Run one review attempt and ledger its ONE terminal row through the serialized writer (approved -> enqueue;
 * rejected -> open P0s + coord-backlog row; a range settled meanwhile -> `review_skipped`). Any infra throw prints
 * `KERNEL_POST_REVIEW_INFRA` and ledgers the attempt `errored`.
 */
async function runKernelPostMergeReview(
  o: Omit<ChildOptions, 'priorGateFailures'>,
): Promise<number> {
  const stateDir = resolveStateDir(o.env)
  const ledger = ledgerPath(stateDir)
  const rid = ledgerReviewId(o.id)
  const range = { reviewId: rid, base: o.base, head: o.head, landed: [o.pendingSha] }
  // This child's attempt: the review_started row its launcher appended (none: a manual run).
  const mine = foldReviewStates(readLedger(ledger).records).get(rid)?.attempt
  const started = mine?.kind === 'started' ? mine : null
  const attempt = { reviewId: rid, startedAt: started?.startedAt ?? null }
  const say = (tag: string, rest: string) =>
    o.say(`[kernel-post-merge-review] ${tag} id=${o.id} ${rest}`)
  const skipRow = (): LedgerRecord => ({
    kind: 'review_skipped',
    ...range,
    reason: 'range_settled',
    ts: nowIso(),
  })
  const errorRow = (
    reason: string,
    errorClass: ErrorClass,
    gateFailures: readonly string[],
  ): LedgerRecord => ({
    ...{ kind: 'review_error', ...range, ts: nowIso(), tier: kernelReviewerTier(o.route) },
    ...{ reason, errorClass, gateFailures },
  })
  const error = (
    reason: string,
    errorClass: ErrorClass,
    gateFailures: readonly string[],
  ): number => {
    const row = errorRow(reason, errorClass, gateFailures)
    // Health before the terminal row (mirrors the verdict path): a reader that sees this auth_missing row must
    // already see the outage, or a dispatcher in that window fans out doomed reviewers. The reviewer's logged-out
    // state is a fact even when a concurrent settle drops the row.
    if (errorClass === 'auth_missing') {
      const outage = { kind: 'model', reviewId: rid, error: reason, now: row.ts } as const
      recordReviewerAuthOutage(stateDir, outage, o.say)
    }
    const c = commitTerminal(ledger, attempt, () => ({ rows: [row], value: null }))
    if (c.kind !== 'committed') {
      say('R305_POST_MERGE_ERROR_DROPPED', `${uncommittedNote(c)}: ${reason}`)
      return 1
    }
    const gates = gateFailures.length ? ` gateFailures=${gateFailures.length}` : ''
    say('R305_POST_MERGE_ERROR', `class=${errorClass}${gates} ${reason}`)
    return 1
  }
  const skipped = (prior: 'findings_filed' | 'approved', when: string): number => {
    say('R305_POST_MERGE_SETTLED', `prior=${prior} ${when}`)
    return 0
  }
  // One settle per (reviewId, base, head): a settled range never reaches a reviewer again, whoever launched this child.
  const early = commitTerminal(ledger, attempt, state => {
    const prior = settledVerdict(state, range)
    return { rows: prior ? [skipRow()] : [], value: prior }
  })
  if (early.kind !== 'committed') {
    say('R305_POST_MERGE_SETTLED', `${uncommittedNote(early)} (no review run)`)
    return 0
  }
  if (early.value) return skipped(early.value, '(no review run)')
  try {
    const result = await reviewOnce({ ...o, priorGateFailures: started?.priorGateFailures ?? [] })
    if (result.kind === 'error') return error(result.reason, result.errorClass, result.gateFailures)
    // A verdict proves the reviewer is authenticated: an outage it ends drains the backlog it held back.
    const healthy = { kind: 'model', reviewId: rid, now: nowIso() } as const
    if (recordReviewerHealthy(stateDir, healthy, o.say) === 'recovered') await drainAfterRecovery(o)
    // A verdict ends its tier's outage (an hourly probe that got through) and drops the review's safety stops.
    const verdict = {
      kind: 'verdict',
      status: result.kind === 'approved' ? 'approved' : 'exhausted',
    } as const
    const note = recordReviewerSessionEnd({
      stateDir,
      reviewId: o.id,
      route: o.route,
      end: verdict,
      now: Date.now(),
    })
    if (note.includes('_outage_cleared'))
      say('R305_POST_MERGE_OPUS_RECOVERED', `${note} (the R305-GEMINI-SPILLOVER outage is over)`)
    const late = `(settled by a concurrent run: ${result.kind} verdict not filed)`
    const c = commitTerminal<KernelSettled>(ledger, attempt, (state, records) => {
      const prior = settledVerdict(state, range)
      if (prior) return { rows: [skipRow()], value: { kind: 'skipped', prior } }
      if (result.kind === 'approved') return approveKernelReview(o, range, result.branch)
      if (result.kind === 'advisory') return advisoryKernelReview(o, range, result.advisories)
      return rejectKernelReview(o, range, result.blocking, result.advisories, records)
    })
    if (c.kind !== 'committed') {
      say('R305_POST_MERGE_SETTLED', `${uncommittedNote(c)} ${late}`)
      return 0
    }
    const v = c.value
    if (v.kind === 'skipped') return skipped(v.prior, late)
    if (v.kind === 'enqueue_failed') {
      say('R305_POST_MERGE_ERROR', `class=review_failed ${v.reason}`)
      return 1
    }
    if (v.kind === 'approved') {
      say(
        'R305_POST_MERGE_APPROVED',
        `closer=${result.kind === 'approved' ? result.branch : '-'} (enqueued)`,
      )
      return 0
    }
    if (v.kind === 'advisory') {
      say(
        'R305_POST_MERGE_ADVISORY',
        `p1=${v.p1} backlog=${advisoryBacklogLine(v.backlog)} (settled; no fix-forward)`,
      )
      return 0
    }
    say(
      'R305_POST_MERGE_REJECTED',
      `p0=${v.p0} refound=${v.refound} backlog=${v.backlog} p1Backlog=${advisoryBacklogLine(v.p1Backlog)}`,
    )
    return 1
  } catch (err) {
    // Infra (a throw reached no verdict): the one alarm token, and an `errored` attempt the next landing re-runs.
    const reason = `child threw: ${(err as Error).message}`
    say('KERNEL_POST_REVIEW_INFRA', reason)
    return error(reason, 'review_failed', [])
  }
}

/** Re-dispatch every open pending ID once the reviewer recovers (the landing that would retry may never come). */
async function drainAfterRecovery(o: Omit<ChildOptions, 'priorGateFailures'>): Promise<void> {
  const head = gitIn(o.repoDir)(['rev-parse', '--verify', 'HEAD^{commit}'])
  if (!head.ok) {
    o.say(
      `[kernel-post-merge-review] R305_POST_MERGE_DRAIN_ERROR id=${o.id} cannot resolve ${o.repoDir} HEAD`,
    )
    return
  }
  const drained = await dispatchKernelPostReviews({
    repoDir: o.repoDir,
    stateDir: o.stateDir,
    landingSha: head.out,
    dryRun: false,
    env: o.env,
    say: o.say,
  })
  const dispatched = drained.filter(d => d.kind === 'dispatched').length
  o.say(
    `[kernel-post-merge-review] R305_POST_MERGE_DRAIN id=${o.id} dispatched=${dispatched} outcomes=${JSON.stringify(drained)}`,
  )
}

async function main(argv: readonly string[]): Promise<number> {
  const [cmd, ...rest] = argv
  if (cmd !== 'run') {
    process.stderr.write(
      'usage: kernel-post-merge-review.mts run --review-id <id> --pending-sha <sha> --base <sha> --head <sha> --repo-dir <dir> --state-dir <dir>\n',
    )
    return 2
  }
  const { values: v } = parseArgs({
    args: [...rest],
    options: Object.fromEntries(
      [
        'review-id',
        'pending-sha',
        'base',
        'head',
        'repo-dir',
        'state-dir',
        'reviewer',
        'reviewer-node',
      ].map(k => [k, { type: 'string' as const }]),
    ),
    strict: true,
  })
  const need = (k: string): string => {
    const value = v[k]
    if (typeof value !== 'string' || !value) throw new Error(`--${k} is required`)
    return value
  }
  const repoDir = resolve(need('repo-dir'))
  const say: Say = l => void process.stderr.write(`${l}\n`)
  // A manual run without --reviewer is the Opus route; neon needs its AgY node.
  if (v.reviewer !== undefined && !['opus', 'cyber', 'neon'].includes(String(v.reviewer)))
    throw new Error(`--reviewer must be opus, cyber or neon, got ${JSON.stringify(v.reviewer)}`)
  const route: KernelReviewerRoute =
    v.reviewer === 'neon'
      ? { kind: 'neon', node: need('reviewer-node') }
      : v.reviewer === 'cyber'
        ? { kind: 'cyber' }
        : { kind: 'opus' }
  return runKernelPostMergeReview({
    id: need('review-id'),
    pendingSha: need('pending-sha'),
    base: need('base'),
    head: need('head'),
    repoDir,
    stateDir: resolve(need('state-dir')),
    env: process.env,
    say,
    pool: schedulerPool(repoDir, process.env.KOVO_R305_POOL_SCHEDULER_BIN),
    route,
  })
}

if (process.argv[1] && resolve(process.argv[1]) === SELF) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      // An infra throw the child could not even ledger: its start is ledgered `review_orphaned` past its backstop.
      process.stderr.write(
        `[kernel-post-merge-review] KERNEL_POST_REVIEW_INFRA fatal: ${(err as Error).stack ?? err}\n`,
      )
      process.exitCode = 2
    },
  )
}
