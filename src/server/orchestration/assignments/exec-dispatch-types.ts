/**
 * Type-only contracts for the exec dispatch scheduler (split out of `exec-dispatch.ts`, which
 * re-exports every public name here). No runtime code lives in this module.
 */
export interface PhaseRequestBudgets {
  /** Requests the deterministic floor (Phase A) may spend. */
  floor: number
  /** Requests agentic investigation (Phase B) may spend. Never borrowed from Phase A. */
  agent: number
}
