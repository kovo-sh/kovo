/**
 * The R3-05 kernel post-review child contract (kernel-post-merge-review.mts `run`): its script path, argv builder and
 * strict parser, and the attempt's wall-clock ceilings + orphan backstop. Kept light (no review / pool imports) so
 * every launcher of the child — the landing dispatcher (`dispatchKernelPostReviews`) and the errored-review replay
 * (post-merge-review-replay-child.mts) — builds the exact same argv and ledgers the same backstop.
 */
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import type { KernelReviewerRoute } from './kernel-review-route.mts'

/** The child script every launcher spawns (`node <this> run ...`). */
export const KERNEL_POST_REVIEW_SCRIPT = fileURLToPath(
  new URL('./kernel-post-merge-review.mts', import.meta.url),
)
// kovo-cap: physical:R305_POST_MERGE_REVIEWER_WALL_CLOCK (one Opus reviewer session; review loop --dispatch-timeout-ms)
export const DISPATCH_TIMEOUT_MS = 2 * 60 * 60_000
// kovo-cap: physical:R305_POST_MERGE_STEP_WALL_CLOCK (fuzz / range gate / preflight; review loop --step-timeout-ms)
export const STEP_TIMEOUT_MS = 30 * 60_000
/** The child's orphan backstop: the reviewer session + its fuzz, two gates, preflight, setup and enqueue slack. */
export const BACKSTOP_SEC = Math.ceil((DISPATCH_TIMEOUT_MS + 4 * STEP_TIMEOUT_MS) / 1000)

const KERNEL_REVIEW_ID_PREFIX = 'kernel-'
/** The ledger review id of pending post-review `id`. */
export const ledgerReviewId = (id: string): string => `${KERNEL_REVIEW_ID_PREFIX}${id}`
/** The pending post-review id of a kernel ledger review id, or null for any other (8-Rule `rv-`) review id. */
export const kernelPostReviewId = (reviewId: string): string | null =>
  reviewId.startsWith(KERNEL_REVIEW_ID_PREFIX) && reviewId.length > KERNEL_REVIEW_ID_PREFIX.length
    ? reviewId.slice(KERNEL_REVIEW_ID_PREFIX.length)
    : null

/** The dispatcher -> child contract: every flag the dispatcher passes (`reviewChildArgv`), `main` parses back. */
export interface ReviewChildArgs {
  readonly id: string
  readonly pendingSha: string
  readonly base: string
  readonly head: string
  readonly repoDir: string
  readonly stateDir: string
  readonly route: KernelReviewerRoute
}
export const CHILD_USAGE =
  'usage: kernel-post-merge-review.mts run --review-id <id> --pending-sha <sha> --base <sha> --head <sha> --repo-dir <dir> --state-dir <dir> [--reviewer opus|cyber]'
const CHILD_FLAGS = [
  'review-id',
  'pending-sha',
  'base',
  'head',
  'repo-dir',
  'state-dir',
  'reviewer',
] as const

/** The child argv (after the script path) the dispatcher spawns; `parseReviewChildArgv` is its one inverse. */
export function reviewChildArgv(a: ReviewChildArgs): string[] {
  const args = ['run', '--review-id', a.id, '--pending-sha', a.pendingSha, '--base', a.base]
  args.push('--head', a.head, '--repo-dir', a.repoDir, '--state-dir', a.stateDir)
  args.push('--reviewer', a.route.kind)
  return args
}

/** Strict parse of the child argv; throws on an unknown flag, a missing value or an unknown route. */
export function parseReviewChildArgv(rest: readonly string[]): ReviewChildArgs {
  const options = Object.fromEntries(CHILD_FLAGS.map(k => [k, { type: 'string' as const }]))
  const { values: v } = parseArgs({ args: [...rest], options, strict: true })
  const need = (k: (typeof CHILD_FLAGS)[number]): string => {
    const value = v[k]
    if (typeof value !== 'string' || !value) throw new Error(`--${k} is required`)
    return value
  }
  // A manual run without --reviewer is the Opus route.
  const reviewer = v.reviewer ?? 'opus'
  if (reviewer !== 'opus' && reviewer !== 'cyber')
    throw new Error(`--reviewer must be opus or cyber, got ${JSON.stringify(reviewer)}`)
  return {
    id: need('review-id'),
    pendingSha: need('pending-sha'),
    base: need('base'),
    head: need('head'),
    repoDir: resolve(need('repo-dir')),
    stateDir: resolve(need('state-dir')),
    route: { kind: reviewer },
  }
}
