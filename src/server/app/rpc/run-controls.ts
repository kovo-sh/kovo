/** RPC read handlers for run labels and re-run presets (`src/actions-run-controls.ts`). */
import type { ActionContext } from '../action-context.ts'

function listProjectRunLabels({ runs }: ActionContext, data: { projectId: string }) {
  return runs().listProjectRunLabels(data.projectId)
}

function getRunRerunPreset({ runs }: ActionContext, data: { runId: string }) {
  const run = runs().run(data.runId)
  return {
    projectId: run.projectId,
    goal: run.goal,
    capabilityTier: run.capabilityTier,
    approvalPolicy: run.approvalPolicy,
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
