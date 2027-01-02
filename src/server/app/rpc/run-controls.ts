/** RPC read handlers for run labels and re-run presets (`src/actions-run-controls.ts`). */
import { RunIntakeRefusedError, retiredModeRefusal } from '../../orchestration/execution-grants.ts'
import type { ActionContext } from '../action-context.ts'

function listProjectRunLabels({ runs }: ActionContext, data: { projectId: string }) {
  return runs().listProjectRunLabels(data.projectId)
}

/**
 * What a new run copies from a stored one. Not its approval policy: the column may hold a value that an older Kovo wrote and
 * `newRun` no longer takes, so the new run gets today's. A run of a mode that was more careful than any left is refused.
 */
function getRunRerunPreset({ runs }: ActionContext, data: { runId: string }) {
  const run = runs().run(data.runId)
  const retired = retiredModeRefusal(run)
  if (retired !== null) throw new RunIntakeRefusedError('mode_retired', retired)
  return {
    projectId: run.projectId,
    goal: run.goal,
    capabilityTier: run.capabilityTier,
    approvedPersonaIds: run.capabilityTier >= 2 ? run.approvedPersonaIds : [],
    budgetUsd: run.budgetUsd,
    budgetRequests: run.budgetRequests,
    maxRpsPerOrigin: run.maxRpsPerOrigin,
  }
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const runControlsRpc = Object.freeze({
  listProjectRunLabels,
  getRunRerunPreset,
})
