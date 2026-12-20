/**
 * The run's `kovo.targetLogs` seam binding (`seam.v9TargetLogs`): the sanitized target log reader the live session
 * opens over the shared LabRunner (`sessionTargetLogs`, prod and the in-process arena cell alike) or a cell injects
 * (`InProcessExecutionSeamOptions.targetLogs`). A seam that declares none binds the typed `unavailable`
 * (`no_lab_target`, counted), so every explore read answers `available: false`, never raw text or an empty success.
 */
import type { ProveLogsPort } from '../../verify/coding-prove/prove-logs.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'

declare module '../index.ts' {
  interface V9Option7ExecutionSeam {
    /** The run's target log reader (`kovo.targetLogs`); absent => `unavailable` (`no_lab_target`). */
    readonly v9TargetLogs?: ProveLogsPort
  }
}

/** The prove host's `targetLogs` port of `seam` (an undeclared binding is counted `kernel.target_logs_undeclared`). */
export function seamLogsPort(
  seam: V9Option7ExecutionSeam,
  bump: (name: string) => void,
): ProveLogsPort {
  if (seam.v9TargetLogs !== undefined) return seam.v9TargetLogs
  bump('kernel.target_logs_undeclared')
  return { kind: 'unavailable', reason: 'no_lab_target' }
}
