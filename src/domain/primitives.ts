/** Shared input primitives (ids, text bounds) and run budget/concurrency defaults and ceilings. */
import { z } from 'zod'

export const id = /* @__PURE__ */ z.uuid()
export const shortText = /* @__PURE__ */ z.string().trim().min(1).max(160)
export const runLabelText = /* @__PURE__ */ z.string().trim().max(160).nullable()
export const goalText = /* @__PURE__ */ z.string().trim().min(1).max(8000)
export const maxScopeHosts = 500
export const maxProjectSeeds = 100
export const maxDnsExportBytes = 4 * 1024 * 1024
export const maxSpecBytes = 2 * 1024 * 1024

export const defaultWorkerMaxTurns = 150
export const maxWorkerMaxTurns = 300
export const defaultRunMaxTurns = 2000
/**
 * Named run spend caps (OpenRouter USD). The one source of truth: the dashboard chips and the run
 * default derive from it, and `packages/cli/src/runs.mjs` mirrors it (pinned equal by a test).
 */
export const budgetPresets = Object.freeze({ quick: 10, standard: 25, deep: 50 } as const)
export type BudgetPresetName = keyof typeof budgetPresets
export const defaultBudgetUsd: number = budgetPresets.standard
export const minBudgetUsd = 0.1
export const maxBudgetUsd = 500
export const defaultBudgetRequests = 0
export const defaultPublicBudgetRequests = 0
export const defaultLabBudgetRequests = 0
// Ceilings, not defaults. Authorized lab runs need generous request/rate caps so the budget is
// never the binding constraint (the wall clock, USD cap and completion still end the run).
export const maxBudgetRequests = 250_000
export const defaultMaxRpsPerOrigin = 10
export const maxRpsPerOriginCeiling = 200
export const defaultWorkerConcurrency = 6
export const maxWorkerConcurrency = 32
