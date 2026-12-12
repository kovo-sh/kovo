/**
 * C61 Wave 1c: pool-admitted polyglot parse worker + synchronous client bridge.
 *
 * (a) a TS-only batch never spawns a worker; (b) all six grammars parse + lower through the worker bridge with
 * `liveTrees === 0`, syntax errors included; (c) a faulting request wakes the blocked `Atomics.wait` at once via the
 * channel `fault` state (no call-deadline stall) and the worker keeps serving; (d) a process that parsed through the
 * bridge and never closed it still exits promptly (idle worker is unref'd); (e) replies carry the real WebAssembly
 * linear memory, which grows with a large parse, and the CST node cap holds end to end; (f) a pool attach timer that
 * fires after the worker attached (host thread blocked past the attach deadline) releases the session without
 * faulting the phase, and the next call respawns; (g) consecutive faulted calls open the phase breaker (later calls fail
 * fast, no spawn) and `closePolyglotParseClient` resets it.
 */
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { openComputeWorkerLane } from '../src/server/core/ports/runtime-discovery.ts'
import { syntaxCacheKey } from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotChannel,
  createPolyglotLowerFn,
  POLYGLOT_CHANNEL,
  POLYGLOT_PARSE_WORKER_ENTRY,
  polyglotParseClientStats,
  readChannelPayload,
  wasmMemoryRecycle,
  writeChannelPayload,
  type PolyglotParseWireReply,
} from '../src/server/discovery/syntax/polyglot-client.ts'
import type { SyntaxFile } from '../src/server/discovery/syntax/polyglot-ir.ts'
import { POLYGLOT_LOWER_BUDGETS, POLYGLOT_PARSE_BUDGETS } from '../src/server/run-safety-budgets.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

after(async () => {
  await closePolyglotParseClient()
  await closeSharedUntrustedComputePool()
})

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lowerOf = (
  text: string,
  rel: string,
  lower = createPolyglotLowerFn({ deadlineAtMs: Date.now() + 30_000 }),
): SyntaxFile =>
  lower({ rel, realpath: `/repo/${rel}`, text }, syntaxCacheKey(`/repo/${rel}`, text))

const SAMPLES = [
  ['svc/main.go', 'go', 'package main\nfunc main() { run() }\n', 'package main\nfunc main( {\n'],
  ['app/views.py', 'python', 'def f(x):\n    return x\n', 'def f(x:\n    return\n'],
  ['app/models/user.rb', 'ruby', 'def f(x)\n  x\nend\n', 'def f(x\n  x +\n'],
  ['src/A.java', 'java', 'class A { void f() { g(); } }\n', 'class A { void f( { }\n'],
  [
    'web/index.php',
    'php',
    '<?php function f($x) { return $x; }\n',
    '<?php function f($x { return\n',
  ],
  ['Api/A.cs', 'csharp', 'class A { void F() { G(); } }\n', 'class A { void F( { }\n'],
] as const

test('(a) a TS-only batch lowers to unsupported_language with zero worker spawns', () => {
  const before = polyglotParseClientStats()
  for (const rel of ['src/a.ts', 'src/b.tsx', 'lib/c.mjs', 'README.md', 'Makefile']) {
    const file = lowerOf('export const x = 1\n', rel)
    assert.equal(file.kind, 'unparsed')
    assert.equal(file.kind === 'unparsed' && file.reason, 'unsupported_language', rel)
  }
  const late = lowerOf(
    'package main\n',
    'svc/late.go',
    createPolyglotLowerFn({ deadlineAtMs: Date.now() - 1 }),
  )
  assert.equal(late.kind === 'unparsed' && late.reason, 'parse_fault')
  const huge = lowerOf('x'.repeat(POLYGLOT_PARSE_BUDGETS.maxFileBytes + 1), 'big.py')
  assert.equal(
    huge.kind === 'unparsed' && huge.reason === 'budget_exceeded' && huge.budgetId,
    'POLYGLOT_PARSE_BUDGETS.maxFileBytes',
  )
  const afterBatch = polyglotParseClientStats()
  assert.equal(afterBatch.spawns, before.spawns)
  assert.equal(afterBatch.calls, before.calls)
})

test('(b) all six grammars parse through the worker bridge with liveTrees === 0, syntax errors included', () => {
  const before = polyglotParseClientStats()
  for (const [rel, lang, valid, broken] of SAMPLES) {
    const ok = lowerOf(valid, rel)
    assert.equal(ok.kind, 'parsed', `${lang}: ${JSON.stringify(ok)}`)
    assert.equal(ok.kind === 'parsed' && ok.lang, lang)
    assert.equal(ok.kind === 'parsed' && ok.errorSpans.length, 0, lang)
    assert.equal(polyglotParseClientStats().lastLiveTrees, 0, lang)
    const bad = lowerOf(broken, rel)
    assert.equal(bad.kind, 'parsed', `${lang} (broken): ${JSON.stringify(bad)}`)
    assert.ok(
      bad.kind === 'parsed' && bad.errorSpans.length > 0,
      `${lang}: syntax error recorded as errorSpans`,
    )
    assert.equal(polyglotParseClientStats().lastLiveTrees, 0, `${lang} (broken)`)
  }
  const stats = polyglotParseClientStats()
  assert.ok(stats.spawns - before.spawns <= 1, 'one worker session serves the whole batch')
  assert.equal(stats.calls - before.calls, SAMPLES.length * 2)
  assert.equal(stats.faults, before.faults)
})

test('(c) a faulting request wakes Atomics.wait immediately via the channel fault state', async () => {
  await closePolyglotParseClient()
  const lane = openComputeWorkerLane({
    lane: 'wasm-parse',
    workerEntry: POLYGLOT_PARSE_WORKER_ENTRY,
  })
  const channel = createPolyglotChannel()
  const control = new Int32Array(channel, 0, 2)
  const attach = lane.run<unknown>(POLYGLOT_CHANNEL.attachTask, { channel }, {})
  const roundTrip = (): {
    state: number
    reply: PolyglotParseWireReply | null
    elapsedMs: number
  } => {
    const started = Date.now()
    Atomics.store(control, POLYGLOT_CHANNEL.stateIndex, POLYGLOT_CHANNEL.request)
    Atomics.notify(control, POLYGLOT_CHANNEL.stateIndex)
    Atomics.wait(
      control,
      POLYGLOT_CHANNEL.stateIndex,
      POLYGLOT_CHANNEL.request,
      POLYGLOT_PARSE_BUDGETS.callTimeoutMs,
    )
    const state = Atomics.load(control, POLYGLOT_CHANNEL.stateIndex)
    const reply = readChannelPayload(channel) as PolyglotParseWireReply | null
    Atomics.store(control, POLYGLOT_CHANNEL.stateIndex, POLYGLOT_CHANNEL.idle)
    return { state, reply, elapsedMs: Date.now() - started }
  }
  const key = syntaxCacheKey('/repo/x.go', 'package x\n')
  try {
    writeChannelPayload(channel, {
      lang: 'cobol',
      rel: 'x.cbl',
      key,
      text: 'IDENTIFICATION DIVISION.',
    })
    const unknownLang = roundTrip()
    assert.equal(unknownLang.state, POLYGLOT_CHANNEL.fault)
    assert.ok(
      unknownLang.elapsedMs < POLYGLOT_PARSE_BUDGETS.callTimeoutMs / 4,
      `woke after ${unknownLang.elapsedMs} ms`,
    )
    assert.equal(unknownLang.reply?.outcome, 'fault')
    assert.match(
      unknownLang.reply?.outcome === 'fault' ? unknownLang.reply.message : '',
      /no grammar spec/,
    )
    assert.equal(unknownLang.reply?.liveTrees, 0)

    // Undecodable request bytes: the worker's deserialize throws inside the request try/finally.
    new Uint8Array(channel, POLYGLOT_CHANNEL.headerBytes, 4).set([0xff, 0x0f, 0x63, 0x00])
    Atomics.store(control, POLYGLOT_CHANNEL.lengthIndex, 4)
    const garbage = roundTrip()
    assert.equal(garbage.state, POLYGLOT_CHANNEL.fault)
    assert.ok(
      garbage.elapsedMs < POLYGLOT_PARSE_BUDGETS.callTimeoutMs / 4,
      `woke after ${garbage.elapsedMs} ms`,
    )

    writeChannelPayload(channel, { lang: 'go', rel: 'x.go', key, text: 'package x\n' })
    const healthy = roundTrip()
    assert.equal(healthy.state, POLYGLOT_CHANNEL.done, 'the worker keeps serving after a fault')
    assert.equal(healthy.reply?.outcome === 'done' && healthy.reply.file.kind, 'parsed')
    assert.equal(healthy.reply?.liveTrees, 0)
    assert.deepEqual(await attach, { attached: true })
  } finally {
    const report = await lane.teardown({ kind: 'phase_complete' })
    assert.equal(report.workersTerminated, 1)
  }
  assert.equal(
    lowerOf('package main\n', 'svc/again.go').kind,
    'parsed',
    'the client respawns after a teardown',
  )
})

test('(d) a process that parsed through the bridge and never closed it exits promptly', async t => {
  const url = (rel: string) => JSON.stringify(pathToFileURL(join(repoRoot, rel)).href)
  const script = [
    `await import(${url('src/server/runtime/sandbox/untrusted-compute-pool.ts')})`,
    `const { createPolyglotLowerFn, polyglotParseClientStats } = await import(${url('src/server/discovery/syntax/polyglot-client.ts')})`,
    `const { syntaxCacheKey } = await import(${url('src/server/discovery/syntax/index.ts')})`,
    `const text = 'package main\\nfunc main() {}\\n'`,
    `const file = createPolyglotLowerFn({ deadlineAtMs: Date.now() + 10000 })({ rel: 'm.go', realpath: '/m.go', text }, syntaxCacheKey('/m.go', text))`,
    `console.log(JSON.stringify({ kind: file.kind, spawns: polyglotParseClientStats().spawns }))`,
  ].join('\n')
  const started = Date.now()
  const child = await spawnAsync(
    t,
    process.execPath,
    ['--disable-proto=delete', '--input-type=module', '-e', script],
    {
      cwd: repoRoot,
      timeout: 4_000,
    },
  )
  const { stdout } = child
  assert.equal(
    child.status,
    0,
    `child status ${child.status} (signal ${child.signal}) after ${Date.now() - started} ms: ${child.stderr}`,
  )
  assert.deepEqual(JSON.parse(stdout.trim().split('\n').at(-1) ?? '{}'), {
    kind: 'parsed',
    spawns: 1,
  })
})

/** The grammar runtime's initial linear memory (emscripten `INITIAL_MEMORY` of the pinned build). */
const INITIAL_WASM_MEMORY_BYTES = 32 * 1024 * 1024

test('(e) replies carry real wasm linear memory that grows with a large parse; the CST node cap holds', () => {
  assert.equal(lowerOf('package main\n', 'svc/small.go').kind, 'parsed')
  const small = polyglotParseClientStats().lastWasmMemory
  assert.equal(small?.source, 'wasm_linear_memory')
  assert.ok(
    (small?.bytes ?? 0) >= INITIAL_WASM_MEMORY_BYTES,
    `linear memory, not arrayBuffers: ${small?.bytes}`,
  )
  // ~600 KB of dense statements: past the CST node cap, and enough parser state to grow linear memory.
  const text = `package main\nfunc f() {\n${'x := a.b(c, d[e], "s") + g(h)\n'.repeat(20_000)}}\n`
  assert.ok(text.length < POLYGLOT_PARSE_BUDGETS.maxFileBytes)
  const big = lowerOf(text, 'svc/big.go')
  assert.equal(
    big.kind === 'unparsed' && big.reason === 'budget_exceeded' && big.budgetId,
    'POLYGLOT_LOWER_BUDGETS.maxCstNodes',
    JSON.stringify(big).slice(0, 300),
  )
  const grown = polyglotParseClientStats()
  assert.equal(grown.lastLiveTrees, 0)
  assert.equal(grown.lastWasmMemory?.source, 'wasm_linear_memory')
  assert.ok(
    (grown.lastWasmMemory?.bytes ?? 0) > (small?.bytes ?? 0),
    `grew ${small?.bytes} -> ${grown.lastWasmMemory?.bytes}`,
  )
  // The recycle verdict reads the same linear-memory reading: below the ceiling none, past it a recycle reason.
  assert.equal(grown.lastWasmMemory && wasmMemoryRecycle(grown.lastWasmMemory), null)
  const limit = POLYGLOT_PARSE_BUDGETS.wasmRecycleBytes
  assert.equal(wasmMemoryRecycle({ source: 'wasm_linear_memory', bytes: limit }), null)
  assert.deepEqual(wasmMemoryRecycle({ source: 'wasm_linear_memory', bytes: limit + 1 }), {
    kind: 'wasm_memory_recycle',
    budgetId: 'POLYGLOT_PARSE_BUDGETS.wasmRecycleBytes',
    limitBytes: limit,
    observedBytes: limit + 1,
  })
})

/** Run `body` in a child process that installs its own compute pool port (the line `register(...)` gets `pool`). */
async function runWithPoolPort(
  t: TestContext,
  body: readonly string[],
): Promise<{ readonly out: Record<string, unknown>; readonly stderr: string }> {
  const url = (rel: string) => JSON.stringify(pathToFileURL(join(repoRoot, rel)).href)
  const entry = JSON.stringify(join(repoRoot, POLYGLOT_PARSE_WORKER_ENTRY))
  const script = [
    `const { registerComputePoolPort } = await import(${url('src/server/core/ports/runtime-discovery.ts')})`,
    `const { UntrustedComputePool } = await import(${url('src/server/runtime/sandbox/untrusted-compute-pool-core.ts')})`,
    `const client = await import(${url('src/server/discovery/syntax/polyglot-client.ts')})`,
    `const { syntaxCacheKey } = await import(${url('src/server/discovery/syntax/index.ts')})`,
    // A real thread pool over the real worker entry, with the attach deadline the test chooses.
    `const realPort = timeoutMs => { let pool = null; const get = () => (pool ??= new UntrustedComputePool({ isolation: 'thread', workerEntry: ${entry}, defaultTimeoutMs: timeoutMs })); return {`,
    `  run: (kind, payload) => get().run(kind, payload, {}),`,
    `  teardown: async (route, reason) => { const p = pool; pool = null; await p?.close(); return { lane: route.lane, workerEntry: route.workerEntry, reason, workersTerminated: p ? 1 : 0, queuedTasksRejected: 0 } } } }`,
    `const lower = (rel, text, ms = 30000) => client.createPolyglotLowerFn({ deadlineAtMs: Date.now() + ms })({ rel, realpath: '/' + rel, text }, syntaxCacheKey('/' + rel, text))`,
    `const tick = ms => new Promise(r => setTimeout(r, ms))`,
    ...body,
  ].join('\n')
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const child = await spawnAsync(
    t,
    process.execPath,
    ['--disable-proto=delete', '--input-type=module', '-e', script],
    { cwd: repoRoot, env, timeout: 60_000 },
  )
  assert.equal(child.status, 0, `child status ${child.status}: ${child.stderr}`)
  return {
    out: JSON.parse(child.stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>,
    stderr: child.stderr,
  }
}

test('(f) a pool attach timer firing after the worker attached never faults the phase; the next call respawns', async t => {
  const { out, stderr } = await runWithPoolPort(t, [
    `registerComputePoolPort(realPort(150))`,
    `const first = lower('a.go', 'package a\\n')`,
    // The host thread stays blocked past the 150 ms attach deadline before the attach ack can be processed, exactly
    // like a long synchronous phase: the pool's timer fires first and terminates the attached worker.
    `const until = Date.now() + 600; while (Date.now() < until) {}`,
    `await tick(200)`,
    `const second = lower('b.go', 'package b\\n')`,
    `console.log(JSON.stringify({ first: first.kind, second: second.kind, stats: client.polyglotParseClientStats() }))`,
    `await client.closePolyglotParseClient()`,
  ])
  assert.equal(out.first, 'parsed')
  assert.equal(out.second, 'parsed', `the phase was not bricked: ${stderr}`)
  const stats = out.stats as { spawns: number; faults: number; breakerTrips: number }
  assert.deepEqual(
    { spawns: stats.spawns, faults: stats.faults, breakerTrips: stats.breakerTrips },
    { spawns: 2, faults: 0, breakerTrips: 0 },
    'the released session respawned without a fault',
  )
  assert.match(stderr, /polyglot_parse_worker_released .*"attached":true/)
})

test('(g) consecutive faulted calls open the phase breaker; closePolyglotParseClient resets it', async t => {
  const limit = POLYGLOT_LOWER_BUDGETS.maxConsecutiveFaults
  const { out, stderr } = await runWithPoolPort(t, [
    // A pool whose isolate never attaches: every call ends on its (short) run deadline.
    `registerComputePoolPort({ run: () => new Promise(() => {}), teardown: async (route, reason) => ({ lane: route.lane, workerEntry: route.workerEntry, reason, workersTerminated: 0, queuedTasksRejected: 0 }) })`,
    `const faulted = []`,
    `for (let i = 0; i < ${limit}; i++) faulted.push(lower('f' + i + '.go', 'package f\\n', 100).reason)`,
    `const spawnsAtTrip = client.polyglotParseClientStats().spawns`,
    `const started = Date.now()`,
    `const fast = lower('late.go', 'package late\\n', 30000)`,
    `const fastMs = Date.now() - started`,
    `const tripped = client.polyglotParseClientStats()`,
    `await client.closePolyglotParseClient()`,
    `registerComputePoolPort(realPort(10000))`,
    `const healed = lower('healed.go', 'package healed\\n')`,
    `console.log(JSON.stringify({ faulted, spawnsAtTrip, fast, fastMs, tripped, healed: healed.kind, after: client.polyglotParseClientStats() }))`,
    `await client.closePolyglotParseClient()`,
  ])
  assert.deepEqual(out.faulted, Array(limit).fill('parse_fault'))
  const fast = out.fast as { reason: string; message: string }
  assert.equal(fast.reason, 'parse_fault')
  assert.match(fast.message, /breaker open after \d+ consecutive/)
  // Structural: the open breaker answers without spawning or waiting on a worker (a call deadline is 10 s away).
  const tripped = out.tripped as { spawns: number; breakerTrips: number }
  assert.equal(tripped.spawns, out.spawnsAtTrip, 'no spawn once the breaker is open')
  assert.equal(tripped.breakerTrips, 1)
  assert.ok(
    (out.fastMs as number) < POLYGLOT_PARSE_BUDGETS.callTimeoutMs,
    `answered in ${out.fastMs} ms`,
  )
  assert.equal(out.healed, 'parsed', `phase end reset the breaker: ${stderr}`)
  assert.match(stderr, /polyglot_parse_breaker_open/)
})
