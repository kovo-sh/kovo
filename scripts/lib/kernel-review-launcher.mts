/**
 * Session launch specs of `scripts/kernel-review-loop.mjs` (`DECISION: R305-OPUS-ONLY`: every session is an Opus
 * dispatch-worker session; no Gemini reviewer exists).
 *   - Reviewer (default): a fresh dispatch-worker session on the regular Opus standard route (host login) in implement
 *     mode with the reviewer-only args. Opus Cyber (the proxy custody route) is never picked automatically.
 *   - Reviewer, `--reviewer-route cyber`: the same session on Opus Cyber (dispatch-worker `--model opus-cyber-56`, the
 *     tier that pins the reviewer model from the node's cyber custody file). Only the post-merge route ladder asks for it, after this
 *     review's standard-route session safety-stopped or hit an Opus outage (kernel-review-route.mts). It fails closed
 *     (`proxyModelRefusal`, `proxy-model-mismatch`) when the custody file pins any model but the attributed reviewer
 *     model: a review never runs on another model under this reviewer's `Reviewed-by:` trailer. A missing custody
 *     file is not a refusal: the node's dispatch-worker refuses `cyber-env-missing`, a recorded Cyber outage.
 *     That host check reads only this host's custody file; a pool node uses its own, so every reviewer launch also
 *     passes `--expected-model <reviewer model>` and the node's dispatch-worker refuses `proxy-model-mismatch` when
 *     its custody file pins another model (kernel-post-review-pool-session.mts records it as a Cyber outage).
 *   - `--reviewer-model` names the `Reviewed-by:` model, so it must be the Opus reviewer ID the session runs
 *     (`KERNEL_REVIEW_MODEL`): a trailer naming any other model would attest a reviewer that never ran.
 *   - Author (fix): unchanged, always the regular Opus dispatch-worker session.
 * Codex never reviews. `KOVO_REDBLUE_DISPATCH_BIN` (tests) replaces whichever program a session runs.
 */
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  OPUS_CYBER_MODEL,
  PROXY_MODEL_MISMATCH_REASON,
  cyberTierPinning,
  loadCyberEnv,
  workerModelPinArgv,
} from './dispatch-cyber-env.mts'
import { KERNEL_REVIEW_MODEL } from './kernel-review-spillover-fallback.mts'
import { R305_PROMPT_CACHE_TTL } from './r305-review-receipt.mts'
import { sanitizeText } from './kernel-review-verdict.mts'

const REPO_ROOT = dirname(dirname(dirname(fileURLToPath(import.meta.url))))
const DISPATCH_WORKER = 'scripts/dispatch-worker.mjs'
/** Reviewer-only dispatch-worker args: a bare brief and the 1h prompt-cache TTL. */
const REVIEW_ARGS: readonly string[] = [
  '--no-preamble',
  '--prompt-cache-ttl',
  R305_PROMPT_CACHE_TTL,
]
const OPUS_FLAGS: readonly string[] = ['--tier', 'standard', '--mode', 'implement']

/** One kernel review session: the repo-relative program, its flags before `--worktree`, its tail after `--log`. */
export interface SessionLaunch {
  readonly route: 'opus' | 'cyber'
  readonly program: string
  readonly flags: readonly string[]
  readonly tail: readonly string[]
}

export const AUTHOR_LAUNCH: SessionLaunch = Object.freeze<SessionLaunch>({
  route: 'opus',
  program: DISPATCH_WORKER,
  flags: OPUS_FLAGS,
  tail: [],
})

/** The reviewer launch for `--reviewer-model` / `--reviewer-route`, or the usage error (a string). */
export function reviewerLaunch(o: {
  readonly reviewerModel: string
  readonly reviewerRoute: string | undefined
}): SessionLaunch | string {
  if (o.reviewerModel !== KERNEL_REVIEW_MODEL)
    return `--reviewer-model must be the Opus reviewer ${KERNEL_REVIEW_MODEL} (every kernel reviewer session is Opus), got "${o.reviewerModel}"`
  // The reviewer model rides the session command: the node's dispatch-worker pins it (Opus: its frame check; Cyber:
  // a custody pin naming another model refuses `proxy-model-mismatch` on the node, a typed Cyber outage).
  if (o.reviewerRoute === undefined)
    return {
      route: 'opus',
      program: DISPATCH_WORKER,
      flags: [...OPUS_FLAGS, ...workerModelPinArgv(o.reviewerModel)],
      tail: REVIEW_ARGS,
    }
  if (o.reviewerRoute !== 'cyber') return `--reviewer-route must be cyber, got "${o.reviewerRoute}"`
  return {
    route: 'cyber',
    program: DISPATCH_WORKER,
    flags: [...OPUS_FLAGS, ...workerModelPinArgv(o.reviewerModel, OPUS_CYBER_MODEL)],
    tail: REVIEW_ARGS,
  }
}

/**
 * The `proxy-model-mismatch` refusal of a Cyber launch whose custody file pins a model other than `reviewerModel`,
 * else null (an Opus launch, a matching pin, or no complete custody file here). Read at dispatch time, never by the
 * pure argv parser.
 */
export function proxyModelRefusal(
  launch: SessionLaunch,
  reviewerModel: string,
  env: NodeJS.ProcessEnv,
): string | null {
  if (launch.route !== 'cyber') return null
  const custody = loadCyberEnv(cyberTierPinning(OPUS_CYBER_MODEL, reviewerModel), env)
  if (!custody.ok || custody.model === reviewerModel) return null
  return `${PROXY_MODEL_MISMATCH_REASON}: proxy pins ${sanitizeText(custody.model, 80)}, reviewer model is ${reviewerModel}`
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
