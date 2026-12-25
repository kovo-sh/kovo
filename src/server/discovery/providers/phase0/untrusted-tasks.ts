/**
 * Typed sandboxed discovery tasks (H-33..H-39, R4-H-16).
 *
 * Untrusted declared documents (OpenAPI / route-map references) are parsed off the host event
 * loop inside the runtime `UntrustedComputePool`, reached through the core `ComputePoolPort`. Discovery task kinds are served by the discovery-layer
 * worker entry (`untrusted-task-worker-entry.ts`).
 */
import {
  runComputeTask,
  type ComputeTaskRoute,
  type UntrustedTaskOptions,
} from '../../../core/ports/runtime-discovery.ts'

const DISCOVERY_TASK_WORKER_ENTRY =
  'src/server/discovery/providers/phase0/untrusted-task-worker-entry.ts'

const SURFACE_PARSE_ROUTE: ComputeTaskRoute = Object.freeze({
  lane: 'thread',
  workerEntry: DISCOVERY_TASK_WORKER_ENTRY,
  // The pool's standard body budget is below `DECLARED_SPEC_MAX_FILE_BYTES`, the ceiling the worker entry enforces.
  payloadBudget: 'graph',
})

/** Parse untrusted JSON or YAML-like text (OpenAPI / route-map) inside the bounded worker pool. */
export function parseJsonOrYamlInWorker(
  rawBody: string,
  opts: UntrustedTaskOptions & { maxBytes?: number } = {},
): Promise<unknown> {
  const { maxBytes, ...taskOpts } = opts
  return runComputeTask<unknown>(
    'parse_json_or_yaml',
    { text: rawBody, ...(maxBytes !== undefined ? { maxBytes } : {}) },
    taskOpts,
    SURFACE_PARSE_ROUTE,
  )
}
