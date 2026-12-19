/**
 * Reviewer preflight of the async R3-05 kernel post-review (kernel-post-merge-review.mts `dispatchKernelPostReviews`).
 *
 * The dispatcher runs inside whatever process landed the batch: a `merge-queue-daemon --once` consumer woken by
 * `merge-train-queue.mjs enqueue` / a `kovo-dispatch` auto-enqueue inherits its caller's PATH, and a plain non-login
 * ssh shell has no `~/.local/bin` (PATH incident 2026-12-16: every review died in 6 s with "Failed to find executable
 * claude", ledgered as handoff 42 / review_error, tripping REVIEW_BLIND). So the review child's env is the standing
 * consumer unit's (reviewer-spawn.mts `consumerUnitEnv`: PATH from `kovo-merge-queue-daemon.service`), never the
 * caller's. Before any `review_started` row, the reviewer CLI dispatch-worker will exec (`KOVO_DISPATCH_CLAUDE_BIN`,
 * default `claude`) must resolve on that PATH. A miss is a typed infra fault, not a review attempt: nothing is
 * ledgered and the next landing re-runs the preflight (no retry loop here).
 */
import { consumerUnitEnv, resolveSpawnCommand } from './reviewer-spawn.mts'

/** `env_unresolved`: the consumer unit is not loaded / sets no PATH. `cli_missing`: the CLI is not on that PATH. */
export type ReviewerPreflight =
  | { readonly kind: 'ready'; readonly env: NodeJS.ProcessEnv; readonly cli: string }
  | {
      readonly kind: 'fault'
      readonly fault: 'env_unresolved' | 'cli_missing'
      readonly detail: string
    }

/** The review child's env (unit PATH) with its reviewer CLI resolved on it, or the typed preflight fault. */
export function kernelReviewerPreflight(base: NodeJS.ProcessEnv, cwd: string): ReviewerPreflight {
  const host = consumerUnitEnv(base)
  if (host.kind === 'unresolved')
    return { kind: 'fault', fault: 'env_unresolved', detail: host.reason }
  const cmd = host.env.KOVO_DISPATCH_CLAUDE_BIN?.trim() || 'claude'
  const cli = resolveSpawnCommand(cmd, host.env, cwd)
  if (!cli.ok) return { kind: 'fault', fault: 'cli_missing', detail: `reviewer CLI: ${cli.reason}` }
  return { kind: 'ready', env: host.env, cli: cli.path }
}
