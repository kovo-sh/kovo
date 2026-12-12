/**
 * Synchronous client bridge to the pool-admitted polyglot grammar worker (C61 Wave 1c).
 *
 * Residual Heuristic (Debt): `SyntaxLowerFn` (`./index.ts`) is synchronous, so this bridge blocks the calling thread
 * on `Atomics.wait` over a SharedArrayBuffer channel instead of awaiting the worker. Retire it once the syntax-index
 * callers become async and can await `ComputeWorkerLane.run` directly (ticket C61-W2-POLYGLOT-CLIENT-WIRING).
 *
 * Spawn: the worker is spawned lazily through the registered untrusted-compute pool (`wasm-parse` lane, admitted by the
 * app-root-relative `*-worker-entry.ts` contract) on the first file whose extension maps to a grammar; every other
 * file lowers to `unsupported_language` without spawning. One attach task hands the worker the channel; requests then
 * flow over shared memory only, so the pool slot goes idle (and `unref`'d) once the attach ack lands and an idle worker
 * never pins process exit. A per-call pool task could not work here: the blocked thread never processes its ack.
 *
 * Bounds: each wait is clamped to `min(POLYGLOT_PARSE_BUDGETS.callTimeoutMs, remaining run deadline)`; the worker
 * writes `done` / `fault` inside `try/finally`, so a faulting parse wakes the wait at once. A fault, timeout, leaked
 * tree, or `arrayBuffers > wasmRecycleBytes` tears the lane down; the next call respawns through the same admission.
 *
 * Standalone lane: discovery may not load the runtime pool itself (layer DAG), and a blocked thread can never observe
 * the pool port's async unregistered rejection, so the client probes registration synchronously. With no pool
 * registered (a standalone CLI or test process) it spawns the same worker entry itself as a `worker_threads` isolate
 * under the pool lane's V8 heap limits, a stripped `env`, and an immediate `unref()` (an idle worker never pins exit);
 * the SAB wait bounds, the `arrayBuffers` recycle ceiling, and the fault path are shared with the pool lane.
 *
 * Attach faults: any other attach rejection (or an isolate that dies before attaching) lands asynchronously, so the
 * first call ends on its wait bound; every later call of the phase then fails fast as `parse_fault` carrying the exact
 * rejection message instead of blocking a full call deadline per file. `closePolyglotParseClient` clears it.
 */
import { extname } from 'node:path'
import { deserialize, serialize } from 'node:v8'
import { Worker } from 'node:worker_threads'

import { POLYGLOT_PARSE_BUDGETS } from '../../core/budgets/run-safety-budgets-whitebox.ts'
import {
  isComputePoolRegistered,
  openComputeWorkerLane,
  type ComputeWorkerTaskRequest,
  type ComputeWorkerTaskResponse,
  type ComputeWorkerTeardownReason,
  type RoutedComputeTaskRoute,
} from '../../core/ports/runtime-discovery.ts'
import type { SyntaxLowerFn } from './index.ts'
import type { SyntaxCacheKey, SyntaxFile, SyntaxLang, SyntaxSourceRef } from './polyglot-ir.ts'

/** App-root-relative worker entry the pool admits for the `wasm-parse` lane. */
export const POLYGLOT_PARSE_WORKER_ENTRY =
  'src/server/discovery/syntax/polyglot-parse-worker-entry.ts'

/** Shared-memory channel layout: an `Int32Array` header (`state`, `length`) followed by one v8-serialized payload. */
export const POLYGLOT_CHANNEL = Object.freeze({
  attachTask: 'polyglot_parse_attach',
  stateIndex: 0,
  lengthIndex: 1,
  headerBytes: 8,
  idle: 0,
  request: 1,
  done: 2,
  fault: 3,
})

/** Initial data-region allocation; the region grows on demand up to `POLYGLOT_PARSE_BUDGETS.maxBatchBytes`. */
const INITIAL_CHANNEL_DATA_BYTES = 64 * 1024

export interface PolyglotParseWireRequest {
  readonly lang: SyntaxLang
  readonly rel: string
  readonly key: SyntaxCacheKey
  readonly text: string
}

/** Worker health carried by every reply: live native trees after the call and the isolate's `arrayBuffers`. */
interface WorkerHealth {
  readonly liveTrees: number
  readonly arrayBuffers: number
}

export type PolyglotParseWireReply =
  | (WorkerHealth & { readonly outcome: 'done'; readonly file: SyntaxFile })
  | (WorkerHealth & { readonly outcome: 'fault'; readonly message: string })

export type ChannelWrite =
  | { readonly written: true; readonly bytes: number }
  /** Over `POLYGLOT_PARSE_BUDGETS.maxBatchBytes`: nothing was written. */
  | { readonly written: false; readonly bytes: number }

/** Serialize `value` into the channel data region (growing it as needed); the length word is stored last. */
export function writeChannelPayload(channel: SharedArrayBuffer, value: unknown): ChannelWrite {
  const control = new Int32Array(channel, 0, 2)
  Atomics.store(control, POLYGLOT_CHANNEL.lengthIndex, 0)
  const bytes = serialize(value)
  if (bytes.byteLength > POLYGLOT_PARSE_BUDGETS.maxBatchBytes)
    return { written: false, bytes: bytes.byteLength }
  const needed = POLYGLOT_CHANNEL.headerBytes + bytes.byteLength
  if (channel.byteLength < needed) channel.grow(needed)
  new Uint8Array(channel, POLYGLOT_CHANNEL.headerBytes, bytes.byteLength).set(bytes)
  Atomics.store(control, POLYGLOT_CHANNEL.lengthIndex, bytes.byteLength)
  return { written: true, bytes: bytes.byteLength }
}

/** Deserialize the channel payload, or `null` when the writer stored none. */
export function readChannelPayload(channel: SharedArrayBuffer): unknown {
  const length = Atomics.load(new Int32Array(channel, 0, 2), POLYGLOT_CHANNEL.lengthIndex)
  if (length === 0) return null
  // Copy out of shared memory first: the deserializer must not read bytes another thread may rewrite.
  return deserialize(new Uint8Array(channel, POLYGLOT_CHANNEL.headerBytes, length).slice())
}

export function createPolyglotChannel(): SharedArrayBuffer {
  return new SharedArrayBuffer(POLYGLOT_CHANNEL.headerBytes + INITIAL_CHANNEL_DATA_BYTES, {
    maxByteLength: POLYGLOT_CHANNEL.headerBytes + POLYGLOT_PARSE_BUDGETS.maxBatchBytes,
  })
}

const LANG_BY_EXT: ReadonlyMap<string, SyntaxLang> = new Map([
  ['.go', 'go'],
  ['.py', 'python'],
  ['.rb', 'ruby'],
  ['.java', 'java'],
  ['.php', 'php'],
  ['.cs', 'csharp'],
])

const ROUTE: RoutedComputeTaskRoute = {
  lane: 'wasm-parse',
  workerEntry: POLYGLOT_PARSE_WORKER_ENTRY,
}
const lane = openComputeWorkerLane(ROUTE)

/**
 * V8 heap limits of the standalone isolate: the runtime pool's `wasm-parse` lane values (host-compute heap limits).
 * WebAssembly linear memory sits outside them and is bounded by `POLYGLOT_PARSE_BUDGETS.wasmRecycleBytes`.
 */
// kovo-cap: physical:POLYGLOT_PARSE_HEAP_OOM_GUARD — V8 heap / stack of one standalone grammar isolate.
const STANDALONE_RESOURCE_LIMITS = Object.freeze({
  maxOldGenerationSizeMb: 128,
  maxYoungGenerationSizeMb: 32,
  stackSizeMb: 4,
})

/** Who owns the session's isolate: the registered runtime pool, or this client (no pool registered). */
type SessionLane =
  | { readonly kind: 'pool' }
  | { readonly kind: 'standalone'; readonly worker: Worker }

interface Session {
  readonly lane: SessionLane
  readonly channel: SharedArrayBuffer
  readonly control: Int32Array
  /** Client phase that spawned the session: a rejection after `closePolyglotParseClient` never faults the next phase. */
  readonly phase: number
  /** Set before this client tears the lane down, so the attach task's expected rejection stays quiet. */
  retired: boolean
}

let session: Session | null = null
let phase = 0
/** Exact rejection of an attach task whose worker never attached in this phase; later calls fail fast with it. */
let attachFault: string | null = null

export interface PolyglotParseClientStats {
  /** Worker sessions spawned through the pool (0 on runs without a polyglot file). */
  readonly spawns: number
  readonly calls: number
  readonly faults: number
  readonly recycles: number
  /** Health reported by the most recent reply (`liveTrees` must be 0 after every parse or fault). */
  readonly lastLiveTrees: number
  readonly lastArrayBuffers: number
}

const counters = {
  spawns: 0,
  calls: 0,
  faults: 0,
  recycles: 0,
  lastLiveTrees: 0,
  lastArrayBuffers: 0,
}

export function polyglotParseClientStats(): PolyglotParseClientStats {
  return { ...counters }
}

const errorText = (err: unknown): string =>
  err instanceof Error ? `${err.name}: ${err.message}` : String(err)

/**
 * Spawn the worker entry as this client's own bounded isolate and post the attach task over the shared compute-task
 * wire (`serveComputeWorkerTasks`). Unref'd at once: requests flow over shared memory, so no listener needs the loop.
 */
function spawnStandaloneWorker(channel: SharedArrayBuffer): {
  readonly worker: Worker
  readonly attached: Promise<unknown>
} {
  const worker = new Worker(new URL('./polyglot-parse-worker-entry.ts', import.meta.url), {
    resourceLimits: STANDALONE_RESOURCE_LIMITS,
    execArgv: [],
    // Strip host process.env so the untrusted grammar isolate never sees host secrets.
    env: {},
  })
  worker.unref()
  const attached = new Promise<unknown>((resolve, reject) => {
    worker.once('message', (reply: ComputeWorkerTaskResponse) =>
      reply.ok
        ? resolve(reply.result)
        : reject(new Error(`${reply.error?.name}: ${reply.error?.message}`)),
    )
    worker.once('exit', code =>
      reject(new Error(`polyglot parse worker exited with code ${code} before attaching`)),
    )
  })
  // An isolate crash (heap limit, uncaught fault) must never become an unhandled host `error` event.
  worker.on('error', (err: unknown) =>
    console.warn(
      `[polyglot-client] polyglot_parse_worker_error ${JSON.stringify({ message: errorText(err) })}`,
    ),
  )
  // A dead isolate is never reused: the next call respawns instead of waiting out a call deadline.
  worker.on('exit', () => {
    if (session?.lane.kind === 'standalone' && session.lane.worker === worker) session = null
  })
  const request: ComputeWorkerTaskRequest = {
    id: 'polyglot-attach',
    kind: POLYGLOT_CHANNEL.attachTask,
    payload: { channel },
  }
  worker.postMessage(request)
  return { worker, attached }
}

function spawnSession(): Session {
  const channel = createPolyglotChannel()
  let attached: Promise<unknown>
  let sessionLane: SessionLane
  if (isComputePoolRegistered()) {
    // `lane.run` spawns the worker and posts the attach task synchronously; the ack only releases the pool slot.
    attached = lane.run<unknown>(POLYGLOT_CHANNEL.attachTask, { channel }, {})
    sessionLane = { kind: 'pool' }
  } else {
    const standalone = spawnStandaloneWorker(channel)
    attached = standalone.attached
    sessionLane = { kind: 'standalone', worker: standalone.worker }
  }
  const next: Session = {
    lane: sessionLane,
    channel,
    control: new Int32Array(channel, 0, 2),
    phase,
    retired: false,
  }
  counters.spawns++
  attached.then(
    () => undefined,
    (err: unknown) => {
      if (session === next) session = null
      // A retired session's rejection is this client's own teardown, never an attach fault of the phase.
      if (next.retired) return
      next.retired = true
      const message = errorText(err)
      if (next.phase === phase) attachFault = message
      console.warn(
        `[polyglot-client] polyglot_parse_worker_detached ${JSON.stringify({ message })}`,
      )
    },
  )
  return next
}

/** Terminate the isolate(s) behind `current` (the pool route when it owns them; the client's own worker otherwise). */
async function teardownLane(
  current: Session | null,
  reason: ComputeWorkerTeardownReason,
): Promise<void> {
  if (current?.lane.kind === 'standalone') {
    await current.lane.worker.terminate()
    return
  }
  if (isComputePoolRegistered()) await lane.teardown(reason)
}

function retire(
  current: Session,
  reason: ComputeWorkerTeardownReason,
  detail: Record<string, unknown>,
): void {
  current.retired = true
  if (session === current) session = null
  counters.recycles++
  if (reason.kind !== 'wasm_memory_recycle') {
    console.warn(`[polyglot-client] polyglot_parse_worker_recycle ${JSON.stringify(detail)}`)
  }
  teardownLane(current, reason).then(
    () => undefined,
    (err: unknown) =>
      console.warn(`[polyglot-client] polyglot_parse_teardown_failed ${String(err)}`),
  )
}

function parseFault(
  source: SyntaxSourceRef,
  key: SyntaxCacheKey,
  lang: SyntaxLang,
  message: string,
): SyntaxFile {
  counters.faults++
  return { kind: 'unparsed', reason: 'parse_fault', rel: source.rel, lang, key, message }
}

/** Block until the worker leaves `request` or `waitMs` elapses; returns the final channel state. */
function awaitReply(control: Int32Array, waitMs: number): number {
  const until = Date.now() + waitMs
  for (;;) {
    const state = Atomics.load(control, POLYGLOT_CHANNEL.stateIndex)
    const left = until - Date.now()
    if (state !== POLYGLOT_CHANNEL.request || left <= 0) return state
    Atomics.wait(control, POLYGLOT_CHANNEL.stateIndex, POLYGLOT_CHANNEL.request, left)
  }
}

function settleReply(
  current: Session,
  source: SyntaxSourceRef,
  key: SyntaxCacheKey,
  lang: SyntaxLang,
): SyntaxFile {
  const state = Atomics.load(current.control, POLYGLOT_CHANNEL.stateIndex)
  const reply = readChannelPayload(current.channel) as PolyglotParseWireReply | null
  Atomics.store(current.control, POLYGLOT_CHANNEL.stateIndex, POLYGLOT_CHANNEL.idle)
  if (reply !== null) {
    counters.lastLiveTrees = reply.liveTrees
    counters.lastArrayBuffers = reply.arrayBuffers
  }
  if (state !== POLYGLOT_CHANNEL.done || reply === null || reply.outcome !== 'done') {
    const message =
      reply?.outcome === 'fault'
        ? reply.message
        : `polyglot parse worker faulted without a reply (channel state ${state})`
    retire(current, { kind: 'phase_complete' }, { cause: 'worker_fault', rel: source.rel, message })
    return parseFault(source, key, lang, message)
  }
  if (reply.liveTrees !== 0) {
    retire(
      current,
      { kind: 'phase_complete' },
      { cause: 'live_tree_leak', rel: source.rel, liveTrees: reply.liveTrees },
    )
  } else if (reply.arrayBuffers > POLYGLOT_PARSE_BUDGETS.wasmRecycleBytes) {
    retire(
      current,
      {
        kind: 'wasm_memory_recycle',
        budgetId: 'POLYGLOT_PARSE_BUDGETS.wasmRecycleBytes',
        limitBytes: POLYGLOT_PARSE_BUDGETS.wasmRecycleBytes,
        observedBytes: reply.arrayBuffers,
      },
      {},
    )
  }
  return reply.file
}

function lowerInWorker(
  source: SyntaxSourceRef,
  key: SyntaxCacheKey,
  lang: SyntaxLang,
  deadlineAtMs: number,
): SyntaxFile {
  if (key.byteLength > POLYGLOT_PARSE_BUDGETS.maxFileBytes) {
    return {
      kind: 'unparsed',
      reason: 'budget_exceeded',
      rel: source.rel,
      lang,
      budgetId: 'POLYGLOT_PARSE_BUDGETS.maxFileBytes',
      limit: POLYGLOT_PARSE_BUDGETS.maxFileBytes,
      observed: key.byteLength,
    }
  }
  if (attachFault !== null) {
    return parseFault(source, key, lang, `polyglot parse worker never attached: ${attachFault}`)
  }
  const remainingMs = deadlineAtMs - Date.now()
  if (remainingMs <= 0)
    return parseFault(source, key, lang, 'run deadline exhausted before the polyglot parse call')
  const current = session ?? (session = spawnSession())
  counters.calls++
  const request: PolyglotParseWireRequest = { lang, rel: source.rel, key, text: source.text }
  const write = writeChannelPayload(current.channel, request)
  if (!write.written) {
    return {
      kind: 'unparsed',
      reason: 'budget_exceeded',
      rel: source.rel,
      lang,
      budgetId: 'POLYGLOT_PARSE_BUDGETS.maxBatchBytes',
      limit: POLYGLOT_PARSE_BUDGETS.maxBatchBytes,
      observed: write.bytes,
    }
  }
  Atomics.store(current.control, POLYGLOT_CHANNEL.stateIndex, POLYGLOT_CHANNEL.request)
  Atomics.notify(current.control, POLYGLOT_CHANNEL.stateIndex)
  const waitMs = Math.min(POLYGLOT_PARSE_BUDGETS.callTimeoutMs, remainingMs)
  const started = Date.now()
  if (awaitReply(current.control, waitMs) !== POLYGLOT_CHANNEL.request)
    return settleReply(current, source, key, lang)
  const elapsedMs = Date.now() - started
  retire(
    current,
    { kind: 'phase_complete' },
    { cause: 'call_timeout', rel: source.rel, waitMs, elapsedMs },
  )
  if (waitMs < POLYGLOT_PARSE_BUDGETS.callTimeoutMs) {
    return parseFault(
      source,
      key,
      lang,
      `run deadline reached after ${elapsedMs} ms waiting on the polyglot parse worker`,
    )
  }
  return {
    kind: 'unparsed',
    reason: 'budget_exceeded',
    rel: source.rel,
    lang,
    budgetId: 'POLYGLOT_PARSE_BUDGETS.callTimeoutMs',
    limit: POLYGLOT_PARSE_BUDGETS.callTimeoutMs,
    observed: elapsedMs,
  }
}

/** The run's operator wall-clock budget: absolute `Date.now()` epoch milliseconds the run must finish by. */
export interface PolyglotLowerBudget {
  readonly deadlineAtMs: number
}

/**
 * `SyntaxLowerFn` for `createPolyglotSyntaxIndex`: grammar-backed extensions parse + lower inside the sandboxed
 * worker; any other extension is `unsupported_language` and never spawns a worker.
 */
export function createPolyglotLowerFn(budget: PolyglotLowerBudget): SyntaxLowerFn {
  return (source, key) => {
    const ext = extname(source.rel)
    const lang = LANG_BY_EXT.get(ext.toLowerCase())
    if (lang === undefined)
      return { kind: 'unparsed', reason: 'unsupported_language', rel: source.rel, ext }
    return lowerInWorker(source, key, lang, budget.deadlineAtMs)
  }
}

/** Terminate the worker at phase end (a no-op report when none was spawned). */
export async function closePolyglotParseClient(): Promise<void> {
  const current = session
  session = null
  phase++
  attachFault = null
  if (current !== null) current.retired = true
  await teardownLane(current, { kind: 'phase_complete' })
}
