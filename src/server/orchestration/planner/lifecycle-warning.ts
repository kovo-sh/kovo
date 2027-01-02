/** The warning that a step of the planner failed without ending the run. It imports types only, so that a type contract can name it. */
import type { HiddenText } from '../../core/redact/hidden-text.ts'
import type { Store } from '../../store.ts'

/** Stores the warning (never a silent catch). `reason` is shown in its message and its detail. */
export function noteLifecycleWarning(
  storage: Store,
  runId: string,
  hook: string,
  reason: HiddenText,
): void {
  try {
    storage.event(
      runId,
      'planner.lifecycle_warning',
      `Planner lifecycle hook "${hook}" failed: ${reason}`,
      { hook, error: reason },
    )
  } catch {
    /* run may already be deleted */
  }
}
