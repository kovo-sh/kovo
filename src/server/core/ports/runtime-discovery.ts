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
import { brandAcrossModuleCopies } from '../js/module-copy-brand.ts'

export interface UntrustedTaskOptions {
  timeoutMs?: number
  signal?: AbortSignal
  maxPayloadBytes?: number
}

export class UntrustedComputeAbortedError extends Error {
  static {
    brandAcrossModuleCopies(this, 'UntrustedComputeAbortedError')
  }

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
 */
export type ComputeTaskLane = 'thread' | 'process' | 'host-compute'

interface ComputeTaskRouteBase {
  /** `graph` admits repository-sized bodies up to the pool hard cap; default is the standard budget. */
  readonly payloadBudget?: 'standard' | 'graph'
}

export type ComputeTaskRoute =
  | (ComputeTaskRouteBase & {
      readonly lane: 'thread' | 'process'
      /** App-root-relative worker entry serving the task kind; omitted = the runtime entry of the lane. */
      readonly workerEntry?: string
    })
  | (ComputeTaskRouteBase & {
      readonly lane: 'host-compute'
      /** App-root-relative worker entry serving the task kind (required: the runtime serves none of these kinds). */
      readonly workerEntry: string
    })

/** A route that names its app-root-relative worker entry (served by its own admitted pool). */
export type RoutedComputeTaskRoute = ComputeTaskRoute & { readonly workerEntry: string }

export interface ComputePoolPort {
  run<TResult>(
    kind: string,
    payload: unknown,
    opts: UntrustedTaskOptions,
    route: ComputeTaskRoute,
  ): Promise<TResult>
}

const computePool = defineLatePort<ComputePoolPort>(
  'The untrusted compute pool',
  'runtime/sandbox/untrusted-compute-pool.ts',
  message => new UntrustedComputeAbortedError(message),
)

/** Installed by `runtime/sandbox/untrusted-compute-pool.ts` at load time. */
export function registerComputePoolPort(port: ComputePoolPort): void {
  computePool.register(port)
}

/** Submit one task on `route` to the registered sandboxed pool (an unregistered pool fails closed as an abort). */
export async function runComputeTask<TResult>(
  kind: string,
  payload: unknown,
  opts: UntrustedTaskOptions,
  route: ComputeTaskRoute,
): Promise<TResult> {
  return computePool.get().run<TResult>(kind, payload, opts, route)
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
