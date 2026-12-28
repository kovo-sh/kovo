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
  timeoutMs?: number | undefined
  signal: AbortSignal | undefined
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

/** Where a task runs: a bounded `worker_threads` isolate with the default parser limits. */
export interface ComputeTaskRoute {
  readonly lane: 'thread'
  /** App-root-relative worker entry serving the task kind; omitted = the runtime's own parser entry. */
  readonly workerEntry?: string
  /** `graph` admits repository-sized bodies up to the pool hard cap; default is the standard budget. */
  readonly payloadBudget?: 'standard' | 'graph'
}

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

export interface ComputeWorkerTaskError {
  name: string
  message: string
  lineNumber?: number
  code?: string
}

/** One worker answer: `ok` decides whether it carries the task's result or its serialized error. */
export type ComputeWorkerTaskResponse =
  | { id: string; ok: true; result: unknown }
  | { id: string; ok: false; error: ComputeWorkerTaskError }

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
 * Worker-side task loop shared by every untrusted-compute worker entry: serves `worker_threads` messages when
 * running as a worker isolate. No-op on the host main thread.
 */
export function serveComputeWorkerTasks(
  execute: (kind: string, payload: unknown) => Promise<unknown>,
  options: { serializeError?: (err: unknown) => ComputeWorkerTaskError } = {},
): void {
  const serializeError = options.serializeError ?? serializeComputeWorkerError
  if (isMainThread || !parentPort) return
  const port = parentPort
  port.on('message', (msg: ComputeWorkerTaskRequest) => {
    void answerComputeTask(msg, execute, serializeError).then(response =>
      port.postMessage(response),
    )
  })
}
