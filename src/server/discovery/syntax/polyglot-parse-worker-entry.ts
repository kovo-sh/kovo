/**
 * Discovery-layer worker entry for the `wasm-parse` untrusted-compute lane (C61 Wave 1c): parses one source file with
 * the pinned `@vscode/tree-sitter-wasm` grammar and lowers it through `./lower.ts`. Spawned only by the runtime pool
 * (admitted by the `*-worker-entry.ts` contract) and driven by `./polyglot-client.ts` over a SharedArrayBuffer channel.
 *
 * Invariants: every native tree is deleted in `finally` (`liveTrees` returns to 0 after each parse or fault and is
 * reported in every reply), and every request ends with `done` or `fault` stored + notified inside `try/finally`, so
 * the blocked client wakes at once on any fault (an in-flight request also faults on worker `exit`). The grammar
 * runtime initializes lazily on the first request (no top-level `await`); it never reads host `process.env`.
 *
 * Attach: the attach task stores `POLYGLOT_CHANNEL.attached` in the channel's attach word before it acks, so the client
 * can tell a worker that attached (whose pool attach task may still time out while the host thread is blocked) from
 * one that never did. Bounds: each parse is cancelled at `POLYGLOT_LOWER_BUDGETS.parseTimeoutMs` (well inside the
 * client's call deadline); every reply carries the WebAssembly linear memory size (`wasmMemoryBytes`).
 */
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'

import * as treeSitterModule from '@vscode/tree-sitter-wasm'

import { POLYGLOT_PARSE_BUDGETS } from '../../core/budgets/run-safety-budgets-whitebox.ts'
import { serveComputeWorkerTasks } from '../../core/ports/runtime-discovery.ts'
import { POLYGLOT_LOWER_BUDGETS } from '../../run-safety-budgets.ts'
import { lowerSyntaxTree, type PolyglotSyntaxSpec } from './lower.ts'
import {
  POLYGLOT_CHANNEL,
  readChannelPayload,
  writeChannelPayload,
  type PolyglotParseWireReply,
  type PolyglotParseWireRequest,
  type WasmMemoryReading,
} from './polyglot-client.ts'
import type { SyntaxFile, SyntaxLang } from './polyglot-ir.ts'
import { CSHARP_SYNTAX_SPEC } from './specs/csharp.ts'
import { GO_SYNTAX_SPEC } from './specs/go.ts'
import { JAVA_SYNTAX_SPEC } from './specs/java.ts'
import { phpParseSource, PHP_SYNTAX_SPEC, type PhpParseSource } from './specs/php.ts'
import { PYTHON_SYNTAX_SPEC } from './specs/python.ts'
import { RUBY_SYNTAX_SPEC } from './specs/ruby.ts'
import { RUST_SYNTAX_SPEC } from './specs/rust.ts'

type TreeSitter = typeof treeSitterModule
type TreeSitterParser = InstanceType<TreeSitter['Parser']>

const isTreeSitter = (value: unknown): value is TreeSitter =>
  typeof value === 'object' && value !== null && 'Parser' in value && 'Language' in value

/** The package ships a CommonJS UMD bundle, so Node exposes its exports object as the ESM default export. */
function treeSitterRuntime(): TreeSitter {
  const exported: unknown =
    'default' in treeSitterModule ? treeSitterModule.default : treeSitterModule
  if (!isTreeSitter(exported))
    throw new TypeError('@vscode/tree-sitter-wasm exports no Parser / Language runtime')
  return exported
}

const GRAMMARS: Readonly<Record<SyntaxLang, PolyglotSyntaxSpec & { readonly grammar: string }>> = {
  go: GO_SYNTAX_SPEC,
  python: PYTHON_SYNTAX_SPEC,
  ruby: RUBY_SYNTAX_SPEC,
  java: JAVA_SYNTAX_SPEC,
  php: PHP_SYNTAX_SPEC,
  csharp: CSHARP_SYNTAX_SPEC,
  rust: RUST_SYNTAX_SPEC,
}

const require = createRequire(import.meta.url)
const wasmPath = (name: string): string =>
  require.resolve(`@vscode/tree-sitter-wasm/wasm/${name}.wasm`)

/**
 * The grammar runtime's emscripten `Module`: `Parser.init` adopts this very object and its `updateMemoryViews` rebinds
 * `HEAP8` to the linear memory buffer at init and after every `memory.grow`, so `HEAP8.buffer.byteLength` is the
 * isolate's WebAssembly linear memory (grammars load as side modules into the same memory).
 */
const runtimeModule: { HEAP8?: Int8Array; locateFile: () => string } = {
  locateFile: () => wasmPath('tree-sitter'),
}

let runtimeReady: Promise<void> | null = null
/** One parser per grammar (bounded by `SyntaxLang`); a failed load stays cached, so the client recycles the worker. */
const parsers = new Map<SyntaxLang, Promise<TreeSitterParser>>()
let liveTrees = 0
let attached = false
/** Channel of the request being served, faulted by the `exit` hook if the isolate dies mid-request. */
let inFlight: Int32Array | null = null

function parserFor(lang: SyntaxLang): Promise<TreeSitterParser> {
  const cached = parsers.get(lang)
  if (cached !== undefined) return cached
  const loading = (async () => {
    const treeSitter = treeSitterRuntime()
    await (runtimeReady ??= treeSitter.Parser.init(runtimeModule))
    const language = await treeSitter.Language.load(
      readFileSync(wasmPath(`tree-sitter-${GRAMMARS[lang].grammar}`)),
    )
    const parser = new treeSitter.Parser()
    parser.setLanguage(language)
    return parser
  })()
  parsers.set(lang, loading)
  return loading
}

function admitRequest(raw: unknown): PolyglotParseWireRequest {
  const req = raw as Partial<PolyglotParseWireRequest> | null
  if (
    req === null ||
    typeof req !== 'object' ||
    typeof req.text !== 'string' ||
    typeof req.rel !== 'string'
  ) {
    throw new TypeError('malformed polyglot parse request')
  }
  if (typeof req.lang !== 'string' || !Object.hasOwn(GRAMMARS, req.lang)) {
    throw new TypeError(`no grammar spec for syntax language ${JSON.stringify(req.lang)}`)
  }
  return req as PolyglotParseWireRequest
}

/** A lowered file plus the subtrees its snapshot clipped at `POLYGLOT_LOWER_BUDGETS.maxSyntaxDepth`. */
interface ServedFile {
  readonly file: SyntaxFile
  readonly clippedSubtrees: number
}

async function lowerRequest(req: PolyglotParseWireRequest): Promise<ServedFile> {
  const spec = GRAMMARS[req.lang]
  const parser = await parserFor(req.lang)
  const parsed: PhpParseSource =
    req.lang === 'php' ? phpParseSource(req.text) : { kind: 'tagged', text: req.text }
  const started = Date.now()
  const cancelAt = started + POLYGLOT_LOWER_BUDGETS.parseTimeoutMs
  // `progressCallback` returning `true` cancels the parse (`parse` then returns `null`).
  const tree = parser.parse(parsed.text, null, { progressCallback: () => Date.now() >= cancelAt })
  if (tree === null) {
    const elapsedMs = Date.now() - started
    if (elapsedMs < POLYGLOT_LOWER_BUDGETS.parseTimeoutMs)
      throw new Error(`${spec.grammar} parser returned no tree`)
    const file: SyntaxFile = {
      kind: 'unparsed',
      reason: 'budget_exceeded',
      rel: req.rel,
      lang: req.lang,
      budgetId: 'POLYGLOT_LOWER_BUDGETS.parseTimeoutMs',
      limit: POLYGLOT_LOWER_BUDGETS.parseTimeoutMs,
      observed: elapsedMs,
    }
    return { file, clippedSubtrees: 0 }
  }
  liveTrees++
  try {
    const cursor = tree.walk()
    try {
      return lowerSyntaxTree(cursor, { spec, rel: req.rel, key: req.key, parsed })
    } finally {
      cursor.delete()
    }
  } finally {
    tree.delete()
    liveTrees--
  }
}

/**
 * Linear memory once the grammar runtime is up; before that (a request that faulted ahead of `Parser.init`) no linear
 * memory exists yet and the isolate's `arrayBuffers` is reported instead, labelled as such.
 */
function wasmMemory(): WasmMemoryReading {
  const heap = runtimeModule.HEAP8
  return heap === undefined
    ? { source: 'process_array_buffers', bytes: process.memoryUsage().arrayBuffers }
    : { source: 'wasm_linear_memory', bytes: heap.buffer.byteLength }
}

const health = () => ({ liveTrees, wasmMemory: wasmMemory() })

/** Write the reply and ALWAYS store + notify `done` / `fault` (a reply that cannot be written leaves a bare fault). */
function publish(
  channel: SharedArrayBuffer,
  control: Int32Array,
  reply: PolyglotParseWireReply,
  req: PolyglotParseWireRequest | null,
): void {
  let state: number = POLYGLOT_CHANNEL.fault
  try {
    let out = writeChannelPayload(channel, reply)
    if (!out.written && reply.outcome === 'done' && req !== null) {
      const file: SyntaxFile = {
        kind: 'unparsed',
        reason: 'budget_exceeded',
        rel: req.rel,
        lang: req.lang,
        budgetId: 'POLYGLOT_PARSE_BUDGETS.maxBatchBytes',
        limit: POLYGLOT_PARSE_BUDGETS.maxBatchBytes,
        observed: out.bytes,
      }
      out = writeChannelPayload(channel, { ...reply, file, clippedSubtrees: 0 })
    }
    if (out.written)
      state = reply.outcome === 'done' ? POLYGLOT_CHANNEL.done : POLYGLOT_CHANNEL.fault
  } finally {
    Atomics.store(control, POLYGLOT_CHANNEL.stateIndex, state)
    Atomics.notify(control, POLYGLOT_CHANNEL.stateIndex)
  }
}

async function serveRequest(channel: SharedArrayBuffer, control: Int32Array): Promise<void> {
  inFlight = control
  let req: PolyglotParseWireRequest | null = null
  let reply: PolyglotParseWireReply = {
    outcome: 'fault',
    message: 'polyglot parse request ended without a reply',
    ...health(),
  }
  try {
    req = admitRequest(readChannelPayload(channel))
    const served = await lowerRequest(req)
    reply = { outcome: 'done', ...served, ...health() }
  } catch (err) {
    const message = err instanceof Error ? `${err.name}: ${err.message}` : String(err)
    reply = { outcome: 'fault', message, ...health() }
  } finally {
    inFlight = null
    publish(channel, control, reply, req)
  }
}

async function serveChannel(channel: SharedArrayBuffer, control: Int32Array): Promise<void> {
  for (;;) {
    const state = Atomics.load(control, POLYGLOT_CHANNEL.stateIndex)
    if (state === POLYGLOT_CHANNEL.request) {
      await serveRequest(channel, control)
      continue
    }
    const waiting = Atomics.waitAsync(control, POLYGLOT_CHANNEL.stateIndex, state)
    if (waiting.async) await waiting.value
  }
}

process.on('exit', () => {
  if (inFlight === null) return
  Atomics.store(inFlight, POLYGLOT_CHANNEL.lengthIndex, 0)
  Atomics.store(inFlight, POLYGLOT_CHANNEL.stateIndex, POLYGLOT_CHANNEL.fault)
  Atomics.notify(inFlight, POLYGLOT_CHANNEL.stateIndex)
})

serveComputeWorkerTasks(async (kind, payload) => {
  if (kind !== POLYGLOT_CHANNEL.attachTask)
    throw new Error(`unknown polyglot parse worker task: ${kind}`)
  const channel = (payload as { readonly channel?: unknown } | null)?.channel
  if (!(channel instanceof SharedArrayBuffer))
    throw new TypeError('polyglot parse attach needs a SharedArrayBuffer channel')
  if (attached) throw new Error('polyglot parse worker is already attached to a channel')
  attached = true
  const control = new Int32Array(channel, 0, POLYGLOT_CHANNEL.controlWords)
  // Published before the ack: the client trusts this word, not the pool task, for "this worker attached".
  Atomics.store(control, POLYGLOT_CHANNEL.attachIndex, POLYGLOT_CHANNEL.attached)
  serveChannel(channel, control).catch((err: unknown) => {
    console.error(
      `[polyglot-parse-worker] channel loop failed: ${err instanceof Error ? err.message : String(err)}`,
    )
    process.exit(1)
  })
  return { attached: true }
})
