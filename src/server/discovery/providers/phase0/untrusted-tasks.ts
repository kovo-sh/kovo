/**
 * Typed sandboxed discovery tasks (H-33..H-39, R4-H-16).
 *
 * Untrusted target bytes (HTML pages, OpenAPI/route-map documents) are parsed off the host event
 * loop inside the runtime `UntrustedComputePool`, reached through the core `ComputePoolPort`. Discovery task kinds are served by the discovery-layer
 * worker entry (`untrusted-task-worker-entry.ts`).
 */
import {
  runComputeTask,
  type ComputeTaskRoute,
  type UntrustedTaskOptions,
} from '../../../core/ports/runtime-discovery.ts'
import type { ExtractedHtmlSurface } from './surface-parsers.ts'

const DISCOVERY_TASK_WORKER_ENTRY =
  'src/server/discovery/providers/phase0/untrusted-task-worker-entry.ts'

const SURFACE_PARSE_ROUTE: ComputeTaskRoute = Object.freeze({
  lane: 'thread',
  workerEntry: DISCOVERY_TASK_WORKER_ENTRY,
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

/** Extract links, scripts, forms, and inputs from untrusted HTML inside the bounded worker pool. */
export function extractHtmlLinksAndScriptsInWorker(
  html: string,
  origin: string,
  opts: UntrustedTaskOptions & { maxBytes?: number } = {},
): Promise<ExtractedHtmlSurface> {
  const { maxBytes, ...taskOpts } = opts
  return runComputeTask<ExtractedHtmlSurface>(
    'extract_html',
    { html, origin, ...(maxBytes !== undefined ? { maxBytes } : {}) },
    taskOpts,
    SURFACE_PARSE_ROUTE,
  )
}
