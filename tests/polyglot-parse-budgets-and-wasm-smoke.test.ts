/**
 * Polyglot parse packaging + budgets + wasm lane contract.
 *
 * (a) the pinned `@vscode/tree-sitter-wasm` runtime loads every grammar the polyglot syntax IR covers and frees
 *     native trees/parsers; (b) `POLYGLOT_PARSE_BUDGETS` is registered on the run-safety-budgets facade with positive
 *     finite physical ceilings; (c) the runtime-discovery worker lane spawns through the registered untrusted-compute
 *     pool and tears down cleanly (report counts, respawn on the next call, wasm lane payload ceiling).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { after, test } from 'node:test'

import {
  openComputeWorkerLane,
  type RoutedComputeTaskRoute,
} from '../src/server/core/ports/runtime-discovery.ts'
import { POLYGLOT_PARSE_BUDGETS } from '../src/server/run-safety-budgets.ts'
import {
  closeSharedUntrustedComputePool,
  UntrustedComputePayloadTooLargeError,
} from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'

after(closeSharedUntrustedComputePool)

const require = createRequire(import.meta.url)
const GRAMMAR_SAMPLES = {
  go: ['package main\nfunc main() {}\n', 'source_file'],
  python: ['def f(x):\n    return x\n', 'module'],
  ruby: ['def f(x)\n  x\nend\n', 'program'],
  java: ['class A { void f() {} }\n', 'program'],
  php: ['<?php function f($x) { return $x; }\n', 'program'],
  'c-sharp': ['class A { void F() {} }\n', 'compilation_unit'],
} as const
// Loaded via createRequire (not a static import) so typecheck does not depend on a refreshed node_modules tree; the
// version pin lives in package.json + package-lock.json and is asserted below once the package is installed.
const TREE_SITTER_PKG = '@vscode/tree-sitter-wasm'
// The pinned grammar package is a hard dependency: a missing install fails the suite, never skips it.
try {
  require.resolve(`${TREE_SITTER_PKG}/package.json`)
} catch (err) {
  throw new Error(`${TREE_SITTER_PKG} is not installed in node_modules: run npm ci (${(err as Error).message})`)
}
interface TreeSitterTree {
  rootNode: { type: string; hasError: boolean }
  delete(): void
}
interface TreeSitterModule {
  Parser: {
    init(opts: { locateFile: () => string }): Promise<void>
    new (): {
      setLanguage(language: unknown): void
      parse(source: string): TreeSitterTree | null
      delete(): void
    }
  }
  Language: { load(wasm: Uint8Array): Promise<unknown> }
}
const WORKER_ENTRY = 'src/server/discovery/providers/phase0/untrusted-task-worker-entry.ts'

test(
  'pinned tree-sitter wasm runtime loads every polyglot grammar and frees trees',
  async () => {
    const pkg = JSON.parse(readFileSync(require.resolve(`${TREE_SITTER_PKG}/package.json`), 'utf8'))
    assert.equal(pkg.version, '0.3.1')
    const loaded = (await import(TREE_SITTER_PKG)) as { default: TreeSitterModule }
    const { Parser, Language } = loaded.default
    const runtimeWasm = require.resolve(`${TREE_SITTER_PKG}/wasm/tree-sitter.wasm`)
    await Parser.init({ locateFile: () => runtimeWasm })
    for (const [grammar, [source, rootType]] of Object.entries(GRAMMAR_SAMPLES)) {
      const wasm = readFileSync(
        require.resolve(`${TREE_SITTER_PKG}/wasm/tree-sitter-${grammar}.wasm`),
      )
      const language = await Language.load(wasm)
      const parser = new Parser()
      parser.setLanguage(language)
      const tree = parser.parse(source)
      assert.ok(tree, `${grammar}: parse returned no tree`)
      assert.equal(tree.rootNode.type, rootType, grammar)
      assert.equal(tree.rootNode.hasError, false, grammar)
      tree.delete()
      parser.delete()
    }
  },
)

test('POLYGLOT_PARSE_BUDGETS registers positive finite physical ceilings', () => {
  assert.ok(Object.isFrozen(POLYGLOT_PARSE_BUDGETS))
  assert.deepEqual(Object.keys(POLYGLOT_PARSE_BUDGETS).sort(), [
    'callTimeoutMs',
    'maxBatchBytes',
    'maxFileBytes',
    'wasmRecycleBytes',
  ])
  for (const [key, value] of Object.entries(POLYGLOT_PARSE_BUDGETS)) {
    assert.ok(Number.isSafeInteger(value) && value > 0, `${key}=${value}`)
  }
  assert.ok(POLYGLOT_PARSE_BUDGETS.maxFileBytes <= POLYGLOT_PARSE_BUDGETS.maxBatchBytes)
})

test('wasm-parse lane spawns through the registered pool, tears down, and respawns', async () => {
  const route: RoutedComputeTaskRoute = { lane: 'wasm-parse', workerEntry: WORKER_ENTRY }
  const lane = openComputeWorkerLane(route)
  const parsed = await lane.run<unknown>('parse_json_or_yaml', { text: '{"a":1}' }, {})
  assert.deepEqual(parsed, { a: 1 })

  await assert.rejects(
    lane.run(
      'parse_json_or_yaml',
      { text: 'x'.repeat(POLYGLOT_PARSE_BUDGETS.maxBatchBytes + 1) },
      {
        maxPayloadBytes: POLYGLOT_PARSE_BUDGETS.maxBatchBytes * 2,
      },
    ),
    (err: unknown) =>
      err instanceof UntrustedComputePayloadTooLargeError &&
      err.maxBytes === POLYGLOT_PARSE_BUDGETS.maxBatchBytes,
  )

  const reason = {
    kind: 'wasm_memory_recycle',
    budgetId: 'POLYGLOT_PARSE_BUDGETS.wasmRecycleBytes',
    limitBytes: POLYGLOT_PARSE_BUDGETS.wasmRecycleBytes,
    observedBytes: POLYGLOT_PARSE_BUDGETS.wasmRecycleBytes + 1,
  } as const
  const recycled = await lane.teardown(reason)
  assert.deepEqual(recycled, {
    lane: 'wasm-parse',
    workerEntry: WORKER_ENTRY,
    reason,
    workersTerminated: 1,
    queuedTasksRejected: 0,
  })
  const idle = await lane.teardown({ kind: 'phase_complete' })
  assert.equal(idle.workersTerminated, 0)

  assert.deepEqual(await lane.run<unknown>('parse_json_or_yaml', { text: '[2]' }, {}), [2])
  const done = await lane.teardown({ kind: 'phase_complete' })
  assert.equal(done.workersTerminated, 1)
})

test('lane teardown refuses worker entries outside the app-root worker-entry contract', async () => {
  const lane = openComputeWorkerLane({
    lane: 'wasm-parse',
    workerEntry: '../outside-worker-entry.ts',
  })
  await assert.rejects(
    lane.teardown({ kind: 'phase_complete' }),
    /Refusing untrusted compute worker entry/,
  )
})
