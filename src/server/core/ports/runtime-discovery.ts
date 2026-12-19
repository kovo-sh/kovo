/**
 * Runtime <-> discovery seam for bounded untrusted compute (H-33..H-39, R4-H-16).
 *
 * The sandboxed `UntrustedComputePool` lives in `runtime/sandbox/`, while the parsers and graph
 * builders it isolates (ProgramGraph, invariant synthesis, static framework routes, HTML/OpenAPI
 * surface parsing) live in `discovery/`. Neither layer may import the other, so:
 *
 * - discovery owns its task handlers in a discovery-layer worker entry and submits tasks through
 *   the {@link ComputePoolPort} that `runtime/sandbox/untrusted-compute-pool.ts` registers when it
 *   loads (the composition root always loads it before a run starts);
 * - both worker entries share one wire loop ({@link serveComputeWorkerTasks});
 * - the task option shape and the abort error are shared pure types owned here.
 *
 * There is deliberately no in-process fallback: running untrusted parsing on the host thread would
 * silently drop the isolation guarantee, so an unregistered port fails fast.
 */
import { isMainThread, parentPort } from 'node:worker_threads'
import { defineLatePort } from './late-port.ts'

export interface UntrustedTaskOptions {
  timeoutMs?: number
  signal?: AbortSignal
  maxPayloadBytes?: number
}

export class UntrustedComputeAbortedError extends Error {
  constructor(message = 'Untrusted compute task was aborted.') {
    super(message)
    this.name = 'UntrustedComputeAbortedError'
  }
}

/**
 * Pool lane a task runs on:
 * - `thread`: bounded `worker_threads` isolate with the default parser limits;
 * - `process`: disposable `child_process.fork` worker (native parsers);
 * - `host-compute`: post-ProgramGraph scanners (larger heap, 10s default deadline). The runtime serves no
 *   host-compute task kinds itself, so a host-compute route always names its worker entry.
 * - `wasm-parse`: WebAssembly grammar parsing; host-compute heap limits with the deadline and payload ceiling of the
 *   registered `POLYGLOT_PARSE_BUDGETS`. WebAssembly linear memory is outside V8 `resourceLimits`, so the caller
 *   tears the lane down ({@link ComputeWorkerLane.teardown}) once it crosses `wasmRecycleBytes`.
 */
export type ComputeTaskLane = 'thread' | 'process' | 'host-compute' | 'wasm-parse'

interface ComputeTaskRouteBase {
  /** `graph` admits repository-sized payloads up to the pool hard cap; default is the standard budget. */
  readonly payloadBudget?: 'standard' | 'graph'
}

export type ComputeTaskRoute =
  | (ComputeTaskRouteBase & {
      readonly lane: 'thread' | 'process'
      /** App-root-relative worker entry serving the task kind; omitted = the runtime entry of the lane. */
      readonly workerEntry?: string
    })
  | (ComputeTaskRouteBase & {
      readonly lane: 'host-compute' | 'wasm-parse'
      /** App-root-relative worker entry serving the task kind (required: the runtime serves none of these kinds). */
      readonly workerEntry: string
    })

/** A route that names its app-root-relative worker entry: the only routes whose isolates a caller may tear down. */
export type RoutedComputeTaskRoute = ComputeTaskRoute & { readonly workerEntry: string }

/** Why a routed lane's isolates are torn down; carried verbatim into the teardown report (recycle telemetry). */
export type ComputeWorkerTeardownReason =
  | {
      readonly kind: 'wasm_memory_recycle'
      /** Registered budget id (`src/server/run-safety-budgets.ts`), e.g. `POLYGLOT_PARSE_BUDGETS.wasmRecycleBytes`. */
      readonly budgetId: string
      readonly limitBytes: number
      readonly observedBytes: number
    }
  | { readonly kind: 'phase_complete' }

export interface ComputeWorkerTeardownReport {
  readonly lane: ComputeTaskLane
  readonly workerEntry: string
  readonly reason: ComputeWorkerTeardownReason
  /** Isolates terminated (0 when no pool was serving the route). */
  readonly workersTerminated: number
  /** Queued tasks rejected by the teardown (in-flight tasks reject when their isolate terminates). */
  readonly queuedTasksRejected: number
}

export interface ComputePoolPort {
  run<TResult>(
    kind: string,
    payload: unknown,
    opts: UntrustedTaskOptions,
    route: ComputeTaskRoute,
  ): Promise<TResult>
  /** Terminate the isolates serving `route`; the next `run` on it respawns through the same admission. */
  teardown(
    route: RoutedComputeTaskRoute,
    reason: ComputeWorkerTeardownReason,
  ): Promise<ComputeWorkerTeardownReport>
}

const computePool = defineLatePort<ComputePoolPort>(
  'The untrusted compute pool',
  'runtime/sandbox/untrusted-compute-pool.ts',
  message => new UntrustedComputeAbortedError(message),
)

let computePoolRegistered = false

/** Installed by `runtime/sandbox/untrusted-compute-pool.ts` at load time. */
export function registerComputePoolPort(port: ComputePoolPort): void {
  computePool.register(port)
  computePoolRegistered = true
}

/**
 * Synchronous registration probe for callers that block their own thread (the polyglot SAB bridge): they cannot
 * observe an unregistered-port rejection before their wait ends, so they check before submitting.
 */
export function isComputePoolRegistered(): boolean {
  return computePoolRegistered
}

/**
 * One routed worker entry's view of the pool: `run` spawns the entry's isolates on demand (admitted
 * against the app-root-relative `src/server/**\/*-worker-entry.ts` contract) and `teardown`
 * terminates them. The runtime's own shared lanes (no `workerEntry`) serve every caller, so they
 * expose no per-caller teardown.
 */
export interface ComputeWorkerLane {
  readonly route: RoutedComputeTaskRoute
  run<TResult>(kind: string, payload: unknown, opts: UntrustedTaskOptions): Promise<TResult>
  teardown(reason: ComputeWorkerTeardownReason): Promise<ComputeWorkerTeardownReport>
}

/**
 * Bind a routed worker entry to the registered sandboxed pool. With no pool registered every call
 * fails closed as an abort, so the caller's abort-propagation path surfaces the misconfiguration
 * instead of degrading it into an empty parse result.
 */
export function openComputeWorkerLane(route: RoutedComputeTaskRoute): ComputeWorkerLane {
  return {
    route,
    run: async <TResult>(kind: string, payload: unknown, opts: UntrustedTaskOptions) =>
      computePool.get().run<TResult>(kind, payload, opts, route),
    teardown: async reason => computePool.get().teardown(route, reason),
  }
}

/** One-shot submit on `route`; routed worker entries go through {@link openComputeWorkerLane}. */
export async function runComputeTask<TResult>(
  kind: string,
  payload: unknown,
  opts: UntrustedTaskOptions,
  route: ComputeTaskRoute,
): Promise<TResult> {
  const { workerEntry } = route
  if (workerEntry === undefined) return computePool.get().run<TResult>(kind, payload, opts, route)
  return openComputeWorkerLane({ ...route, workerEntry }).run<TResult>(kind, payload, opts)
}

export interface ComputeWorkerTaskRequest {
  id: string
  kind: string
  payload: unknown
}

export interface ComputeWorkerTaskResponse {
  id: string
  ok: boolean
  result?: unknown
  error?: {
    name: string
    message: string
    lineNumber?: number
    code?: string
  }
}

export type ComputeWorkerTaskError = NonNullable<ComputeWorkerTaskResponse['error']>

/** Default worker-side error serializer (name + message only; never stacks). */
export function serializeComputeWorkerError(err: unknown): ComputeWorkerTaskError {
  if (err instanceof Error) {
    return { name: err.name || 'Error', message: err.message }
  }
  return { name: 'Error', message: String(err) }
}

async function answerComputeTask(
  msg: ComputeWorkerTaskRequest,
  execute: (kind: string, payload: unknown) => Promise<unknown>,
  serializeError: (err: unknown) => ComputeWorkerTaskError,
): Promise<ComputeWorkerTaskResponse> {
  try {
    return { id: msg.id, ok: true, result: await execute(msg.kind, msg.payload) }
  } catch (err) {
    return { id: msg.id, ok: false, error: serializeError(err) }
  }
}

/**
 * Worker-side task loop shared by every untrusted-compute worker entry. Serves `worker_threads`
 * messages when running as a worker isolate and, with `ipc: true`, disposable `child_process.fork`
 * IPC messages (`R2-H-23`) when running as a forked child. No-op on the host main thread.
 */
export function serveComputeWorkerTasks(
  execute: (kind: string, payload: unknown) => Promise<unknown>,
  options: { serializeError?: (err: unknown) => ComputeWorkerTaskError; ipc?: boolean } = {},
): void {
  const serializeError = options.serializeError ?? serializeComputeWorkerError
  if (!isMainThread && parentPort) {
    const port = parentPort
    port.on('message', (msg: ComputeWorkerTaskRequest) => {
      void answerComputeTask(msg, execute, serializeError).then(response =>
        port.postMessage(response),
      )
    })
    return
  }
  if (options.ipc && isMainThread && typeof process.send === 'function') {
    process.on('message', (raw: unknown) => {
      const msg = raw as ComputeWorkerTaskRequest | null | undefined
      if (!msg || typeof msg.id !== 'string' || typeof msg.kind !== 'string') return
      void answerComputeTask(msg, execute, serializeError).then(response => {
        if (process.connected) process.send?.(response)
      })
    })
  }
}
