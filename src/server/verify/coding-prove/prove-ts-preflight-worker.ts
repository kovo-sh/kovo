/**
 * `worker_threads` entrypoint of the `--prove` TypeScript preflight (`layer: verify`): checks one proof script per task
 * with `checkProofTypeScript`, keeping the compiler, the declarations and the previous program warm between tasks.
 * It takes the SDK declarations as `workerData` and must not import the SDK or sandbox modules: loading that graph again
 * costs a cold thread more than the check itself. Spawned, reused and unref'd by the `UntrustedComputePool` of `prove-ts-preflight.ts`.
 */
import { workerData } from 'node:worker_threads'
import { serveComputeWorkerTasks } from '../../core/ports/runtime-discovery.ts'
import {
  checkProofTypeScript,
  type ProveTypeSurface,
  type TsPreflightTask,
} from './prove-ts-check.ts'

const surface = workerData as ProveTypeSurface

serveComputeWorkerTasks(async (_kind, payload) => {
  const { source, form, personas } = payload as TsPreflightTask
  return checkProofTypeScript(source, form, personas, surface)
})
