/**
 * Canonical LLM-port error types (pure `core/ports`, zero upward imports). Engines and host spines classify a spent
 * LLM budget with `instanceof LlmBudgetExceededError`, never by matching an adapter-specific `err.name` string.
 */
export class LlmBudgetExceededError extends Error {
  readonly spendUsd: number
  readonly budgetUsd: number
  constructor(spendUsd: number, budgetUsd: number) {
    super(`LLM budget exhausted (spend=$${spendUsd.toFixed(4)} >= budget=$${budgetUsd.toFixed(4)})`)
    this.name = 'LlmBudgetExceededError'
    this.spendUsd = spendUsd
    this.budgetUsd = budgetUsd
  }
}
