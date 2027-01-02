/**
 * Host bookkeeping over ONE finished kernel round (route ledger, served specs, coverage spill, shared archives). Each
 * step is a projection of an outcome the kernel already returned, so a failing step (`ENOSPC`, an unwritable
 * plane) is counted and named, and never replaces the outcome: a round reported as a host error (`kovo-run` exit 3,
 * documented retryable) would make the worker re-send live traffic the target already served.
 */
import type { ExploreScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { errorSummary } from './run-artifacts.ts'

export class RoundProjections {
  private readonly failures: string[] = []
  private readonly counter: (name: string) => void
  private readonly round: 'explore' | 'prove'

  /** `counter` records `<round>.projection_failed.<step>`. */
  constructor(round: 'explore' | 'prove', counter: (name: string) => void) {
    this.round = round
    this.counter = counter
  }

  /** Run one step; its result, or `fallback` when it throws. */
  run<T>(step: string, fallback: T, project: () => T): T {
    try {
      return project()
    } catch (err) {
      this.fail(step, err)
      return fallback
    }
  }

  /** Run one step that finishes off the event loop; a rejection counts as its failure. */
  async settle(step: string, project: () => Promise<void>): Promise<void> {
    try {
      await project()
    } catch (err) {
      this.fail(step, err)
    }
  }

  /** The outcome with one host note naming every failed step (unchanged when none failed). */
  annotate(outcome: ExploreScriptOutcome): ExploreScriptOutcome {
    if (this.failures.length === 0) return outcome
    const detail = `the round finished and its exchanges are complete; host bookkeeping failed: ${this.failures.join('; ')}`
    return { ...outcome, notes: [...outcome.notes, { label: 'host.projection_failed', detail }] }
  }

  private fail(step: string, err: unknown): void {
    this.counter(`${this.round}.projection_failed.${step}`)
    this.failures.push(`${step}: ${errorSummary(err)}`)
  }
}
