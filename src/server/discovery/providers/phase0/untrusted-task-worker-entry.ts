/**
 * Discovery-layer worker entry for sandboxed untrusted document-parsing tasks
 * (H-33..H-39, R4-H-16). Spawned by the runtime `UntrustedComputePool` (thread lane)
 * through the core `ComputePoolPort`; see `untrusted-tasks.ts` for the typed host wrappers.
 *
 * Runs inside a V8 isolate bounded by `resourceLimits` and terminated on wall-clock timeout. Never
 * reads host `process.env` or executes dynamic code. Heavy analyzers load lazily per task kind.
 */
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../../../core/budgets/run-safety-budgets-repo-topology.ts'
import { serveComputeWorkerTasks } from '../../../core/ports/runtime-discovery.ts'
import { parseJsonOrYaml } from './surface-parsers.ts'

interface ParseDocumentPayload {
  text: string
  maxBytes?: number
}

/** Caller-requested byte ceiling, clamped to the task's hard ceiling. */
function admitTextBytes(
  text: string,
  requested: number | undefined,
  ceiling: number,
  label: string,
): void {
  const maxBytes =
    typeof requested === 'number' && Number.isFinite(requested) && requested > 0
      ? Math.min(requested, ceiling)
      : ceiling
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`${label} exceeds maximum size of ${maxBytes} bytes`)
  }
}

async function executeDiscoveryTask(kind: string, payload: unknown): Promise<unknown> {
  switch (kind) {
    case 'parse_json_or_yaml': {
      const req = (payload ?? {}) as ParseDocumentPayload
      if (typeof req.text !== 'string') {
        throw new Error('Document input text must be a string')
      }
      admitTextBytes(req.text, req.maxBytes, DECLARED_SPEC_MAX_FILE_BYTES, 'Document input')
      return parseJsonOrYaml(req.text)
    }
    default:
      throw new Error(`Unsupported discovery compute task kind: ${String(kind)}`)
  }
}

serveComputeWorkerTasks(executeDiscoveryTask)
