/** Whether the run's first lab copy (the initial snapshot and its standby) is being prepared right now: a raw host fact. */
export type LabCopyState =
  | { readonly kind: 'preparing'; readonly elapsedSec: number }
  /** Ready, given up, or never started (a run without a lab): nothing is being prepared. */
  | { readonly kind: 'idle' }

/** Reads the run's {@link LabCopyState} live. */
export interface LabCopyPort {
  state(): LabCopyState
}
