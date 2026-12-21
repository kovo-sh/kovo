/**
 * The one replay child command of an errored post-merge review (`check-post-merge-review.mts --replay-errors` and
 * post-merge-review-auto-replay.mts), per review lane:
 *   - `range`: an 8-Rule `rv-<base>-<head>` review re-runs `post-merge-review.mts run` over its range;
 *   - `kernel`: an R3-05 `kernel-<id>` review re-runs the kernel lane's own child (kernel-post-merge-review.mts `run`,
 *     the argv `dispatchKernelPostReviews` spawns) with the pending sha of its ledger rows (`landed[0]`) and their
 *     base / head, in the standing consumer unit's env (kernel-post-review-preflight.mts) on the R305-OPUS-ONLY route
 *     (kernel-review-route.mts: Opus, then Opus Cyber, else wait). It never runs the range review (no `rv-` row);
 *   - `deferred`: a kernel review that cannot start now (no pending sha, reviewer preflight fault, route `wait`): not
 *     claimed, not spawned, it stays errored (R3-05 fail-closed: a replay fault never closes a kernel review).
 * Also: `reviewerRouteConfig`, the up-front presence check of a reviewer route in the replaying process's env (a
 * login shell without the daemon's reviewer env must refuse, never ledger an `auth_missing` outage), and
 * `noOutcomeError`, the typed fault of a replay child that exited without ledgering an outcome.
 */
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { claudeAuthWarning } from './dispatch-claude-auth.mts'
import { cyberEnvPresent, cyberEnvFile } from './dispatch-cyber-env.mts'
import {
  BACKSTOP_SEC as KERNEL_BACKSTOP_SEC,
  KERNEL_POST_REVIEW_SCRIPT,
  kernelPostReviewId,
  reviewChildArgv,
} from './kernel-post-merge-review-child-argv.mts'
import { kernelReviewerPreflight } from './kernel-post-review-preflight.mts'
import { type KernelReviewerRoute, dispatchReviewRoute } from './kernel-review-route.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import { type ChildExit, childVerdict, foldInfraVerdict } from './merge-infra-verdict.mts'
import { LOCAL_REVIEW_ENV } from './opus-diff-review-remote.mts'
import { loadPoolConfig, poolConfigPath } from './pool-registry.mts'
import {
  type FoldedReview,
  type ReviewErrorClass,
  type ReviewStartedRecord,
  replayStartedRecord,
  reviewLogPath,
} from './post-merge-review-ledger.mts'

const RANGE_CHILD = join(dirname(fileURLToPath(import.meta.url)), 'post-merge-review.mts')
const FULL_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/

/** What the replay of one errored review spawns (or why it cannot start now). */
export type ReplayChildCommand =
  | {
      readonly kind: 'range'
      readonly argv: readonly string[]
      readonly log: string
      readonly env: NodeJS.ProcessEnv
      readonly backstopSec: number
      readonly reviewer: null
    }
  | {
      readonly kind: 'kernel'
      readonly argv: readonly string[]
      readonly log: string
      readonly env: NodeJS.ProcessEnv
      readonly backstopSec: number
      readonly reviewer: KernelReviewerRoute
    }
  | { readonly kind: 'deferred'; readonly reason: string }

export type SpawnableReplay = Exclude<ReplayChildCommand, { kind: 'deferred' }>

/** The plan fields a replay command reads (check-post-merge-review.mts `ReplayPlan`). */
export interface ReplayCommandPlan {
  readonly review: FoldedReview
  readonly branches: ReadonlyArray<{ readonly name: string; readonly sha: string }>
}

/**
 * The replay child command of `p` (see the module doc). `rangeBackstopSec` is the 8-Rule review's orphan backstop
 * (post-merge-review.mts REVIEW_BACKSTOP_SEC); a kernel replay ledgers the kernel child's own backstop.
 */
export function replayChildCommand(
  t: { readonly root: string; readonly stateDir: string },
  p: ReplayCommandPlan,
  env: NodeJS.ProcessEnv,
  o: { readonly rangeBackstopSec: number; readonly say: (line: string) => void },
): ReplayChildCommand {
  const { reviewId, base, head, landed } = p.review
  const log = reviewLogPath(t.stateDir, reviewId)
  const id = kernelPostReviewId(reviewId)
  if (id === null) {
    const reviewQueue = env.KOVO_REVIEW_QUEUE_FILE || join(t.stateDir, 'review-queue.json')
    const argv = [
      ...[RANGE_CHILD, 'run', '--repo', t.root],
      ...['--base', base, '--head', head, '--state-dir', t.stateDir, '--queue-file', reviewQueue],
      ...p.branches.flatMap(b => ['--branch', `${b.name}=${b.sha}`]),
    ]
    return { kind: 'range', argv, log, env, backstopSec: o.rangeBackstopSec, reviewer: null }
  }
  const pendingSha = landed[0] ?? ''
  if (!FULL_SHA_RE.test(pendingSha) || !FULL_SHA_RE.test(base) || !FULL_SHA_RE.test(head))
    return {
      kind: 'deferred',
      reason:
        `kernel replay ${reviewId}: ledger row lacks a full pending/base/head sha ` +
        `(landed[0]=${JSON.stringify(pendingSha)} base=${base} head=${head})`,
    }
  const reviewer = kernelReviewerPreflight(env, t.root)
  if (reviewer.kind === 'fault')
    return {
      kind: 'deferred',
      reason: `kernel reviewer preflight=${reviewer.fault}: ${reviewer.detail}`,
    }
  const route = dispatchReviewRoute(env, id, o.say)
  if (route.kind === 'wait')
    return { kind: 'deferred', reason: `kernel route wait: ${route.reason}` }
  const child = {
    id,
    pendingSha,
    base,
    head,
    repoDir: t.root,
    stateDir: resolveKovoStateDir(env),
    route,
  }
  const argv = [KERNEL_POST_REVIEW_SCRIPT, ...reviewChildArgv(child)]
  // The kernel child reads and writes its ledger at the `gate` location of its env (resolveStateDir), never its argv
  // `--state-dir` (the dispatch-lock root): pin it to the replay's explicit state dir, which holds the claim this
  // replay ledgers (kovo-state-dir.mts: an explicit `--state-dir` is passed on, never re-derived).
  return {
    kind: 'kernel',
    argv,
    log,
    env: { ...reviewer.env, KOVO_GATE_STATE_DIR: t.stateDir },
    backstopSec: KERNEL_BACKSTOP_SEC,
    reviewer: route,
  }
}

/** The replay claim row of a spawnable command: its lane's backstop, and the kernel route it runs on. */
export function replayClaimRecord(
  review: FoldedReview,
  cmd: SpawnableReplay,
  ts: string,
): ReviewStartedRecord {
  return { ...replayStartedRecord(review, cmd.backstopSec, ts), reviewer: cmd.reviewer }
}

/** A reviewer route visible to the replaying process (presence only: no credential is ever read or printed). */
export type ReviewerRouteConfig =
  | { readonly kind: 'configured'; readonly via: 'remote' | 'local' | 'proxy' }
  | { readonly kind: 'none'; readonly detail: string }

/**
 * Does the replaying env configure any reviewer route (opus-diff-review-remote.mts `planReviewRoutes` order)? A
 * remote headless node in an explicit pool registry (KOVO_COMPUTE_POOL / compute-pool.json; the built-in default
 * pool is not configuration), a local Claude credential (env presence / credentials file existence), or the proxy
 * custody file (stat only). `KOVO_OPUS_REVIEW_LOCAL=1` narrows it to the local route.
 */
export function reviewerRouteConfig(env: NodeJS.ProcessEnv): ReviewerRouteConfig {
  const localOnly = env[LOCAL_REVIEW_ENV] === '1'
  const auth = claudeAuthWarning(env)
  if (localOnly)
    return auth === null
      ? { kind: 'configured', via: 'local' }
      : { kind: 'none', detail: `${LOCAL_REVIEW_ENV}=1 and no local Claude credential` }
  const notes: string[] = []
  const registry = env.KOVO_COMPUTE_POOL?.trim() ? 'KOVO_COMPUTE_POOL' : poolConfigPath(env)
  if (registry === 'KOVO_COMPUTE_POOL' || existsSync(registry)) {
    try {
      if (loadPoolConfig({ env, warn: () => {} }).some(n => !n.local && !n.interactive))
        return { kind: 'configured', via: 'remote' }
      notes.push(`remote: ${registry} lists no headless node`)
    } catch (err) {
      notes.push(`remote: ${registry} unreadable (${(err as Error).message})`)
    }
  } else notes.push(`remote: no pool registry (KOVO_COMPUTE_POOL unset, no ${registry})`)
  if (auth === null) return { kind: 'configured', via: 'local' }
  notes.push('local: no Claude credential')
  if (cyberEnvPresent(env)) return { kind: 'configured', via: 'proxy' }
  notes.push(`proxy: no custody file ${cyberEnvFile(env)}`)
  return { kind: 'none', detail: notes.join('; ') }
}

/**
 * The error row fields of a replay child that ledgered no outcome for `reviewId`; every case is a replayable
 * `transport_failed` fault, never a review outcome. Exit 0 without an outcome is the typed `REPLAY_CHILD_NO_OUTCOME`
 * fault (the child ran but never wrote this id's row: a wrong lane). A non-zero exit without an outcome is a crash
 * before the review ran (runPostMergeReview always ledgers its own outcome, so only an uncaught throw / import failure
 * exit 1 or the range child's top-level catch exit 2 ends with no row). A spawn failure / signal / timeout is transport.
 */
export function noOutcomeError(
  reviewId: string,
  exit: ChildExit,
): { readonly reason: string; readonly errorClass: ReviewErrorClass } {
  return foldInfraVerdict<number, { reason: string; errorClass: ReviewErrorClass }>(
    childVerdict(exit, 'replay child', code => (code === 0 ? code : null)),
    {
      conclusive: () => ({
        reason: `REPLAY_CHILD_NO_OUTCOME id=${reviewId}: replay child exit 0 without an outcome for ${reviewId}`,
        errorClass: 'transport_failed',
      }),
      inconclusive: (_fault, detail) => ({
        reason: `${detail}: crashed before ledgering an outcome for ${reviewId}`,
        errorClass: 'transport_failed',
      }),
    },
  )
}
