/**
 * The two abort signals of one run, told apart by the compiler. Phase 1 (the scan) aborts on the run's own signal, which
 * a deadline stop has already fired by the time Phase 2 (the post-loop review) opens. A Phase-2 seam that took it would
 * refuse every hop, so those seams take a `Phase2AbortSignal`, which neither a Phase-1 nor a raw signal is assignable to.
 *
 * The brand is type-only: a constructor returns the very signal it was given (same identity, same abort state).
 */
declare const RUN_PHASE: unique symbol

/** The run graph's own signal: aborted by a deadline stop, an operator stop or a superseding session. */
export type Phase1AbortSignal = AbortSignal & { readonly [RUN_PHASE]: 'phase1' }

/** A signal the post-loop review answers to: its mandate, its registered wall or its adjudicator's egress. */
export type Phase2AbortSignal = AbortSignal & { readonly [RUN_PHASE]: 'phase2' }

/** Name `signal` as the run's Phase-1 signal (only the run graph's composition root does). */
export const brandPhase1AbortSignal = (signal: AbortSignal): Phase1AbortSignal =>
  signal as Phase1AbortSignal

/** Name `signal` as one Phase 2 answers to. Every call site states why it is still live once Phase 1 has stopped. */
export const brandPhase2AbortSignal = (signal: AbortSignal): Phase2AbortSignal =>
  signal as Phase2AbortSignal
