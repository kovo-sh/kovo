/**
 * `worker_threads` entrypoint of the `--prove` TypeScript preflight (`layer: verify`): checks one proof script per task
 * with `checkProofTypeScript`, keeping the compiler, the declarations and the previous program warm between tasks.
 * Spawned, reused and unref'd by the `UntrustedComputePool` of `prove-ts-preflight.ts`.
 */
import { serveComputeWorkerTasks } from '../../core/ports/runtime-discovery.ts'
import { checkProofTypeScript, type TsPreflightTask } from './prove-ts-check.ts'

serveComputeWorkerTasks(async (_kind, payload) => {
  const { source, form, personas } = payload as TsPreflightTask
  return checkProofTypeScript(source, form, personas)
})
