/** Provider-error classification for the exec scheduler (split out of `exec-dispatch.ts`, which re-exports it). */
import { classifyProviderFailure } from '../../runtime/llm/provider.ts'

/** Classify an uncaught worker error into `model_failure` vs `infra_failed` via the single typed provider classifier. */
export function classifyWorkerErrorToStepStatus(error: unknown): 'model_failure' | 'infra_failed' {
  return classifyProviderFailure(error) !== null ? 'model_failure' : 'infra_failed'
}
