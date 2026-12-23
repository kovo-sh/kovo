/**
 * The canonical `kovo-dispatch` model set (routing ladder + off-ladder tiers), shared by the dispatcher's own
 * `--model` / DAG `"model"` validation and by wave-ledger launch plans, so a plan never approves a model the
 * dispatcher would reject.
 *
 * Claude aliases (kovo-dispatch.mjs MODEL_MAP: opus, opus-56, fable and the Tier-1.5 cyber twins), every codex / agy
 * local-CLI alias or passthrough id (dispatch-agy.mts isLocalCliModel), and the Tier-5 opencode fallback.
 */
import { isLocalCliModel } from './dispatch-agy.mts'
import { CYBER_MODELS } from './dispatch-cyber-env.mts'
import { OPENCODE_TIER, OPUS56_MODEL } from './kovo-dispatch-escalation.mts'

/**
 * Claude-backed aliases: the only models that may touch kernel files (R3-05) or take a Claude `--effort`. `opus-56`
 * takes an effort but never a kernel / review lane (opus56LaneProblem refuses it in validateDispatchJobs and in
 * wave-launch-job plans alike: OPUS56_LANE_REFUSED).
 */
export const CLAUDE_DISPATCH_MODELS: readonly string[] = Object.freeze([
  'opus',
  OPUS56_MODEL,
  'fable',
  ...CYBER_MODELS,
])

export const isClaudeDispatchModel = (model: unknown): boolean =>
  typeof model === 'string' && CLAUDE_DISPATCH_MODELS.includes(model)

/** True iff `kovo-dispatch` accepts `model` as a job model. */
export function isDispatchModel(model: unknown): model is string {
  return isClaudeDispatchModel(model) || isLocalCliModel(model) || model === OPENCODE_TIER
}
