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
import { cpus } from 'node:os'
import { resolveAppAsset } from '../app-paths.ts'
import {
  resolveHostComputePoolConcurrency,
  type HostComputePoolConcurrency,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import { POLYGLOT_PARSE_BUDGETS } from '../../core/budgets/run-safety-budgets-whitebox.ts'
import type { ParsedComposeDocument } from '../../compose-parse.ts'
import {
  registerComputePoolPort,
  type ComputeTaskRoute,
  type ComputeWorkerTeardownReason,
  type ComputeWorkerTeardownReport,
  type RoutedComputeTaskRoute,
} from '../../core/ports/runtime-discovery.ts'
import {
  DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES,
  MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
  type ParseComposeInWorkerOptions,
  type UntrustedComputePoolOptions,
  type UntrustedTaskKind,
  type UntrustedTaskOptions,
} from './untrusted-compute-pool-contract.ts'
import { UntrustedComputePool } from './untrusted-compute-pool-core.ts'

export type {
  ParseComposeInWorkerOptions,
  UntrustedComputeIsolation,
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
let sharedProcessPool: UntrustedComputePool | undefined
/** Pools serving another layer's worker entry, keyed by `<lane>:<entry>` (bounded by code constants). */
const routedPools = new Map<string, UntrustedComputePool>()

const DEFAULT_POST_GRAPH_TASK_TIMEOUT_MS = 10_000

/**
 * C26 W0: host-compute lane width, resolved once per process from `HOST_COMPUTE_POOL_CONCURRENCY_CAP` (one isolate per
 * core up to the registered cap / `KOVO_HOST_COMPUTE_CONCURRENCY`). Exported as structured clamp telemetry.
 */
export const HOST_COMPUTE_POOL_CONCURRENCY: HostComputePoolConcurrency = Object.freeze(
  resolveHostComputePoolConcurrency(cpus().length),
)
let hostComputeClampReported = false

/** Host-compute lane limits shared by every routed `host-compute` worker entry (`R4-H-16`, 10s deadline). */
const HOST_COMPUTE_POOL_OPTIONS: Readonly<UntrustedComputePoolOptions> = Object.freeze({
  isolation: 'thread',
  maxConcurrency: HOST_COMPUTE_POOL_CONCURRENCY.maxConcurrency,
  defaultTimeoutMs: DEFAULT_POST_GRAPH_TASK_TIMEOUT_MS,
  maxPayloadBytes: MAX_UNTRUSTED_PAYLOAD_BYTES_CAP,
  resourceLimits: {
    maxOldGenerationSizeMb: 128,
    maxYoungGenerationSizeMb: 32,
    stackSizeMb: 4,
  },
})

/**
 * WebAssembly grammar lane: host-compute heap limits, with the registered `POLYGLOT_PARSE_BUDGETS` call deadline and
 * batch payload ceiling. Wasm linear memory is outside `resourceLimits`; callers recycle via the port's `teardown`.
 */
const WASM_PARSE_POOL_OPTIONS: Readonly<UntrustedComputePoolOptions> = Object.freeze({
  ...HOST_COMPUTE_POOL_OPTIONS,
  defaultTimeoutMs: POLYGLOT_PARSE_BUDGETS.callTimeoutMs,
  maxPayloadBytes: POLYGLOT_PARSE_BUDGETS.maxBatchBytes,
})

export function getSharedUntrustedComputePool(): UntrustedComputePool {
  if (!sharedPool || sharedPool.stats().closed) {
    sharedPool = new UntrustedComputePool({ isolation: 'thread' })
  }
  return sharedPool
}

function reportHostComputeClamp(): void {
  const lane = HOST_COMPUTE_POOL_CONCURRENCY
  if (!lane.clamped || hostComputeClampReported) return
  hostComputeClampReported = true
  const clampDetail = JSON.stringify({
    cores: lane.cores,
    cap: lane.cap,
    maxConcurrency: lane.maxConcurrency,
    source: lane.source,
  })
  console.warn(`[untrusted-compute-pool] host_compute_concurrency_clamped ${clampDetail}`)
}

/**
 * Shared pooled disposable child-process pool (`child_process.fork` + IPC) used for tasks that may
 * invoke native parsers so even a native SIGSEGV/OOM is isolated
 * from the Kovo host process (`R2-H-23`).
 */
export function getSharedUntrustedProcessPool(): UntrustedComputePool {
  if (!sharedProcessPool || sharedProcessPool.stats().closed) {
    sharedProcessPool = new UntrustedComputePool({ isolation: 'process' })
  }
  return sharedProcessPool
}

export async function closeSharedUntrustedComputePool(): Promise<void> {
  const pools = [sharedPool, sharedProcessPool, ...routedPools.values()]
  sharedPool = undefined
  sharedProcessPool = undefined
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

const routedPoolKey = (route: RoutedComputeTaskRoute): string => `${route.lane}:${route.workerEntry}`

function createRoutedPool(route: RoutedComputeTaskRoute): UntrustedComputePool {
  const workerEntry = admitRoutedWorkerEntry(route.workerEntry)
  switch (route.lane) {
    case 'thread':
    case 'process':
      return new UntrustedComputePool({ isolation: route.lane, workerEntry })
    case 'host-compute':
      reportHostComputeClamp()
      return new UntrustedComputePool({ ...HOST_COMPUTE_POOL_OPTIONS, workerEntry })
    case 'wasm-parse':
      reportHostComputeClamp()
      return new UntrustedComputePool({ ...WASM_PARSE_POOL_OPTIONS, workerEntry })
    default:
      return assertNeverLane(route)
  }
}

function assertNeverLane(route: never): never {
  throw new Error(`Unhandled untrusted compute lane: ${JSON.stringify(route)}`)
}

function poolForRoute(route: ComputeTaskRoute): UntrustedComputePool {
  const { workerEntry } = route
  if (workerEntry === undefined) {
    return route.lane === 'process' ? getSharedUntrustedProcessPool() : getSharedUntrustedComputePool()
  }
  const routed = { ...route, workerEntry }
  const key = routedPoolKey(routed)
  const existing = routedPools.get(key)
  if (existing && !existing.stats().closed) return existing
  const pool = createRoutedPool(routed)
  routedPools.set(key, pool)
  return pool
}

/** Per-call payload ceiling: the wasm lane never admits more than its registered batch ceiling. */
function routePayloadBytes(route: ComputeTaskRoute, requested: number | undefined): number {
  if (route.lane === 'wasm-parse') {
    return Math.min(requested ?? POLYGLOT_PARSE_BUDGETS.maxBatchBytes, POLYGLOT_PARSE_BUDGETS.maxBatchBytes)
  }
  return requested
    ?? (route.payloadBudget === 'graph' ? MAX_UNTRUSTED_PAYLOAD_BYTES_CAP : DEFAULT_UNTRUSTED_MAX_PAYLOAD_BYTES)
}

/**
 * Terminate the isolates serving one routed worker entry (the next `run` respawns through admission). Wasm
 * recycles emit `compute_worker_teardown` telemetry with the registered budget id, limit and observed bytes.
 */
async function teardownRoutedPool(
  route: RoutedComputeTaskRoute,
  reason: ComputeWorkerTeardownReason,
): Promise<ComputeWorkerTeardownReport> {
  admitRoutedWorkerEntry(route.workerEntry)
  const key = routedPoolKey(route)
  const pool = routedPools.get(key)
  routedPools.delete(key)
  const stats = pool?.stats()
  await pool?.close()
  const report: ComputeWorkerTeardownReport = {
    lane: route.lane,
    workerEntry: route.workerEntry,
    reason,
    workersTerminated: stats && !stats.closed ? stats.totalWorkers : 0,
    queuedTasksRejected: stats && !stats.closed ? stats.queuedCount : 0,
  }
  if (reason.kind === 'wasm_memory_recycle') {
    console.warn(`[untrusted-compute-pool] compute_worker_teardown ${JSON.stringify(report)}`)
  }
  return report
}

registerComputePoolPort({
  run: async <TResult>(kind: string, payload: unknown, opts: UntrustedTaskOptions, route: ComputeTaskRoute) =>
    poolForRoute(route).run<TResult>(kind, payload, {
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      maxPayloadBytes: routePayloadBytes(route, opts.maxPayloadBytes),
    }),
  teardown: teardownRoutedPool,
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
