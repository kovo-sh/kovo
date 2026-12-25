/**
 * Bounded `worker_threads` pool for untrusted parsing and repo-ingestion tasks (H-33..H-39).
 *
 * Isolates host Node event loop and V8 heap from pathological target repositories, Compose files,
 * and regex/AST inputs:
 *   - Strict V8 `resourceLimits` (`maxOldGenerationSizeMb`, `maxYoungGenerationSizeMb`, `stackSizeMb`)
 *   - Hard wall-clock `timeoutMs` calling `worker.terminate()` on overrun
 *   - Bounded concurrency and bounded queue depth (fail-closed backpressure)
 *   - Idle workers are `unref()`'d so they never pin process shutdown
 */
import { resolveAppAsset } from '../app-paths.ts'
import type { ParsedComposeDocument } from '../../compose-parse.ts'
import {
  registerComputePoolPort,
  type ComputeTaskRoute,
} from '../../core/ports/runtime-discovery.ts'
import {
  DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES,
  MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
  type ParseComposeInWorkerOptions,
  type UntrustedTaskKind,
  type UntrustedTaskOptions,
} from './untrusted-compute-pool-contract.ts'
import { UntrustedComputePool } from './untrusted-compute-pool-core.ts'

export type {
  ParseComposeInWorkerOptions,
  UntrustedComputePoolOptions,
  UntrustedTaskKind,
  UntrustedTaskOptions,
  WorkerTaskRequest,
  WorkerTaskResponse,
} from './untrusted-compute-pool-contract.ts'
export {
  DEFAULT_UNTRUSTED_MAX_CONCURRENCY,
  DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES,
  DEFAULT_UNTRUSTED_MAX_QUEUE_SIZE,
  DEFAULT_UNTRUSTED_TASK_TIMEOUT_MS,
  DEFAULT_WORKER_RESOURCE_LIMITS,
  MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
  UntrustedComputeAbortedError,
  UntrustedComputePayloadTooLargeError,
  UntrustedComputeQueueFullError,
  UntrustedComputeTimeoutError,
  UntrustedComputeWorkerError,
} from './untrusted-compute-pool-contract.ts'
export { UntrustedComputePool } from './untrusted-compute-pool-core.ts'

let sharedPool: UntrustedComputePool | undefined
/** Pools serving another layer's worker entry, keyed by entry (bounded by code constants). */
const routedPools = new Map<string, UntrustedComputePool>()

export function getSharedUntrustedComputePool(): UntrustedComputePool {
  if (!sharedPool || sharedPool.stats().closed) {
    sharedPool = new UntrustedComputePool()
  }
  return sharedPool
}

export async function closeSharedUntrustedComputePool(): Promise<void> {
  const pools = [sharedPool, ...routedPools.values()]
  sharedPool = undefined
  routedPools.clear()
  await Promise.allSettled(pools.flatMap(pool => (pool ? [pool.close()] : [])))
}

export function runUntrustedTask<TResult = unknown>(
  kind: UntrustedTaskKind | string,
  payload: unknown,
  opts?: UntrustedTaskOptions,
): Promise<TResult> {
  return getSharedUntrustedComputePool().run<TResult>(kind, payload, opts)
}

/**
 * Worker entries of other layers (the discovery task entry) must be app-root-relative
 * `src/server/**\/*-worker-entry.ts` modules; anything else fails closed before a worker spawns.
 */
function admitRoutedWorkerEntry(workerEntry: string): string {
  if (!workerEntry.startsWith('src/server/') || !workerEntry.endsWith('-worker-entry.ts') || workerEntry.includes('..')) {
    throw new Error(`Refusing untrusted compute worker entry outside src/server/**/*-worker-entry.ts: ${workerEntry}`)
  }
  return resolveAppAsset(workerEntry, import.meta.url)
}

function poolForRoute(route: ComputeTaskRoute): UntrustedComputePool {
  const { workerEntry } = route
  if (workerEntry === undefined) return getSharedUntrustedComputePool()
  const existing = routedPools.get(workerEntry)
  if (existing && !existing.stats().closed) return existing
  const pool = new UntrustedComputePool({ workerEntry: admitRoutedWorkerEntry(workerEntry) })
  routedPools.set(workerEntry, pool)
  return pool
}

/** Per-call body ceiling: the caller's own, else the route's standard / graph budget. */
function routePayloadBytes(route: ComputeTaskRoute, requested: number | undefined): number {
  return requested
    ?? (route.payloadBudget === 'graph' ? MAX_UNTRUSTED_PAYLOAD_BYTES_CAP : DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES)
}

registerComputePoolPort({
  run: async <TResult>(kind: string, payload: unknown, opts: UntrustedTaskOptions, route: ComputeTaskRoute) =>
    poolForRoute(route).run<TResult>(kind, payload, {
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      maxPayloadBytes: routePayloadBytes(route, opts.maxPayloadBytes),
    }),
})

/**
 * Parse a Docker Compose YAML document inside an isolated, memory- and wall-clock-bounded
 * `worker_threads` pool (`H-38`). Never forwards `process.env` into the worker.
 */
export function parseComposeInWorker(
  yamlText: string,
  opts: ParseComposeInWorkerOptions = {},
): Promise<ParsedComposeDocument> {
  const safeEnv: Record<string, string | undefined> = {}
  if (opts.env && opts.env !== process.env) {
    for (const [key, val] of Object.entries(opts.env)) {
      if (val === undefined || typeof val === 'string') {
        safeEnv[key] = val
      }
    }
  }
  return runUntrustedTask<ParsedComposeDocument>(
    'parse_compose',
    {
      yamlText,
      options: {
        env: safeEnv,
        ...(opts.maxServices !== undefined ? { maxServices: opts.maxServices } : {}),
        ...(opts.maxBytes !== undefined ? { maxBytes: opts.maxBytes } : {}),
      },
    },
    {
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      ...(opts.maxBytes !== undefined ? { maxPayloadBytes: opts.maxBytes + 4096 } : {}),
    },
  )
}
