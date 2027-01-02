/**
 * The one replay child command of an errored post-merge review (`check-post-merge-review.mts --replay-errors` and
 * post-merge-review-auto-replay.mts): an 8-Rule `rv-<base>-<head>` review re-runs `post-merge-review.mts run` over its
 * range. An old `kernel-<id>` review (kernel changes were once reviewed after landing) is `retired`: nothing runs it any
 * more, so it is never claimed, stays errored and keeps blocking a release (fail closed).
 * Also: `reviewerRouteConfig`, the up-front presence check of a reviewer route in the replaying process's env (a
 * login shell without the daemon's reviewer env must refuse, never ledger an `auth_missing` outage), and
 * `noOutcomeError`, the typed fault of a replay child that exited without ledgering an outcome.
 */
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { claudeAuthWarning } from './dispatch-claude-auth.mts'
import { cyberEnvPresent, cyberEnvFile } from './dispatch-cyber-env.mts'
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
/** Old after-landing kernel review ids. */
const KERNEL_REVIEW_ID_PREFIX = 'kernel-'

/** What the replay of one errored review spawns (or why it cannot start now). */
export type ReplayChildCommand =
  | {
      readonly kind: 'range'
      readonly argv: readonly string[]
      readonly log: string
      readonly env: NodeJS.ProcessEnv
      readonly backstopSec: number
    }
  | { readonly kind: 'retired'; readonly reason: string }

export type SpawnableReplay = Exclude<ReplayChildCommand, { kind: 'retired' }>

/** The plan fields a replay command reads (check-post-merge-review.mts `ReplayPlan`). */
export interface ReplayCommandPlan {
  readonly review: FoldedReview
  readonly branches: ReadonlyArray<{ readonly name: string; readonly sha: string }>
}

/**
 * The replay child command of `p` (see the module doc). `rangeBackstopSec` is the review's orphan backstop
 * (post-merge-review.mts REVIEW_BACKSTOP_SEC).
 */
export function replayChildCommand(
  t: { readonly root: string; readonly stateDir: string },
  p: ReplayCommandPlan,
  env: NodeJS.ProcessEnv,
  o: { readonly rangeBackstopSec: number },
): ReplayChildCommand {
  const { reviewId, base, head } = p.review
  if (reviewId.startsWith(KERNEL_REVIEW_ID_PREFIX))
    return {
      kind: 'retired',
      reason: `kernel changes are reviewed before landing now; nothing re-runs ${reviewId}, it stays open`,
    }
  const reviewQueue = env.KOVO_REVIEW_QUEUE_FILE || join(t.stateDir, 'review-queue.json')
  const argv = [
    ...[RANGE_CHILD, 'run', '--repo', t.root],
    ...['--base', base, '--head', head, '--state-dir', t.stateDir, '--queue-file', reviewQueue],
    ...p.branches.flatMap(b => ['--branch', `${b.name}=${b.sha}`]),
  ]
  const log = reviewLogPath(t.stateDir, reviewId)
  return { kind: 'range', argv, log, env, backstopSec: o.rangeBackstopSec }
}

/** The replay claim row of a spawnable command. */
export function replayClaimRecord(
  review: FoldedReview,
  cmd: SpawnableReplay,
  ts: string,
): ReviewStartedRecord {
  return replayStartedRecord(review, cmd.backstopSec, ts)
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
