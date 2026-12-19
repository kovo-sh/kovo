/**
 * Session launch specs of `scripts/kernel-redblue-loop.mjs` (`DECISION: R305-GEMINI-SPILLOVER`).
 *   - Reviewer, any other `--reviewer-model` (default `claude-opus-5-5`): a fresh dispatch-worker session on the regular Opus
 *     standard route (host login) in implement mode with the reviewer-only args. Opus Cyber (the proxy custody route)
 *     is never picked automatically.
 *   - Reviewer, `--reviewer-route cyber`: the same session on Opus Cyber (dispatch-worker `--model opus-cyber`, which
 *     pins its model from the node's cyber custody file). Only the post-merge route ladder asks for it, after this
 *     review's standard-route session safety-stopped (kernel-review-route.mts).
 *   - Reviewer, `--reviewer-model gemini-4-neon-high --reviewer-node <node>`: the AgY review CLI the pre-merge
 *     spillover uses (`node scripts/lib/dispatch-agy.mts review --model neon --expected-model gemini-4-neon-high`),
 *     pinned to that one non-coordinator AgY node (kernel-review-route.mts picked it). It never runs unplaced on the
 *     dispatcher host: the loop's own runner refuses an `agy_node` placement, and only the post-merge lane's pool
 *     placement (kernel-post-review-pool-session.mts) can honor it.
 *   - Author (fix): unchanged, always the regular Opus dispatch-worker session.
 * Codex never reviews. `KOVO_REDBLUE_DISPATCH_BIN` (tests) replaces whichever program a session runs.
 */
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { OPUS_CYBER_MODEL } from './dispatch-cyber-env.mts'
import { KERNEL_REVIEW_NEON_MODEL } from './kernel-review-spillover-fallback.mts'
import { R305_PROMPT_CACHE_TTL } from './r305-review-receipt.mts'

const REPO_ROOT = dirname(dirname(dirname(fileURLToPath(import.meta.url))))
const DISPATCH_WORKER = 'scripts/dispatch-worker.mjs'
const DISPATCH_AGY = 'scripts/lib/dispatch-agy.mts'
/** Reviewer-only dispatch-worker args: a bare brief and the 1h prompt-cache TTL. */
const REVIEW_ARGS: readonly string[] = [
  '--no-preamble',
  '--prompt-cache-ttl',
  R305_PROMPT_CACHE_TTL,
]
const OPUS_FLAGS: readonly string[] = ['--tier', 'standard', '--mode', 'implement']

/** Where a session may run: wherever the caller places it, or exactly one AgY node. */
export type SessionPlacement =
  | { readonly kind: 'pool' }
  | { readonly kind: 'agy_node'; readonly node: string }

/** One redblue session: the repo-relative program, its flags before `--worktree`, its tail after `--log`. */
export interface SessionLaunch {
  readonly route: 'opus' | 'cyber' | 'neon'
  readonly program: string
  readonly flags: readonly string[]
  readonly tail: readonly string[]
  readonly placement: SessionPlacement
}

export const AUTHOR_LAUNCH: SessionLaunch = Object.freeze<SessionLaunch>({
  route: 'opus',
  program: DISPATCH_WORKER,
  flags: OPUS_FLAGS,
  tail: [],
  placement: { kind: 'pool' },
})

/** The reviewer launch for `--reviewer-model` / `--reviewer-node`, or the usage error (a string). */
export function reviewerLaunch(o: {
  readonly reviewerModel: string
  readonly reviewerNode: string | undefined
  readonly reviewerRoute: string | undefined
}): SessionLaunch | string {
  if (o.reviewerRoute !== undefined) {
    if (o.reviewerRoute !== 'cyber')
      return `--reviewer-route must be cyber, got "${o.reviewerRoute}"`
    if (o.reviewerModel === KERNEL_REVIEW_NEON_MODEL || o.reviewerNode !== undefined)
      return '--reviewer-route cyber is an Opus reviewer: no Neon --reviewer-model or --reviewer-node'
    return {
      route: 'cyber',
      program: DISPATCH_WORKER,
      flags: [...OPUS_FLAGS, '--model', OPUS_CYBER_MODEL],
      tail: REVIEW_ARGS,
      placement: { kind: 'pool' },
    }
  }
  if (o.reviewerModel === KERNEL_REVIEW_NEON_MODEL) {
    if (!o.reviewerNode)
      return `--reviewer-model ${KERNEL_REVIEW_NEON_MODEL} needs --reviewer-node <non-coordinator AgY node>`
    if (o.reviewerNode === 'local')
      return '--reviewer-node local is the coordinator: a Neon reviewer runs on a remote AgY node only'
    return {
      route: 'neon',
      program: DISPATCH_AGY,
      flags: ['review', '--model', 'neon', '--expected-model', KERNEL_REVIEW_NEON_MODEL],
      tail: [],
      placement: { kind: 'agy_node', node: o.reviewerNode },
    }
  }
  if (o.reviewerNode !== undefined)
    return `--reviewer-node is only for --reviewer-model ${KERNEL_REVIEW_NEON_MODEL}`
  return {
    route: 'opus',
    program: DISPATCH_WORKER,
    flags: OPUS_FLAGS,
    tail: REVIEW_ARGS,
    placement: { kind: 'pool' },
  }
}

/** The local command of a launch: the `KOVO_REDBLUE_DISPATCH_BIN` stand-in, else the launch's program under node. */
export function resolveDispatchCommand(
  env: NodeJS.ProcessEnv,
  launch: SessionLaunch,
): { command: string; prefix: string[] } {
  const bin = env.KOVO_REDBLUE_DISPATCH_BIN?.trim() || join(REPO_ROOT, launch.program)
  return /\.(?:m?js|ts|mts)$/.test(bin)
    ? { command: process.execPath, prefix: [bin] }
    : { command: bin, prefix: [] }
}
