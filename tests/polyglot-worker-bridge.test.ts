/**
 * C61 Wave 1c: pool-admitted polyglot parse worker + synchronous client bridge.
 *
 * (a) a TS-only batch never spawns a worker; (b) all six grammars parse + lower through the worker bridge with
 * `liveTrees === 0`, syntax errors included; (c) a faulting request wakes the blocked `Atomics.wait` at once via the
 * channel `fault` state (no call-deadline stall) and the worker keeps serving; (d) a process that parsed through the
 * bridge and never closed it still exits promptly (idle worker is unref'd).
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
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
  writeChannelPayload,
  type PolyglotParseWireReply,
} from '../src/server/discovery/syntax/polyglot-client.ts'
import type { SyntaxFile } from '../src/server/discovery/syntax/polyglot-ir.ts'
import { POLYGLOT_PARSE_BUDGETS } from '../src/server/run-safety-budgets.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'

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
    assert.ok(Object.isFrozen(ok), `${lang}: lowered IR is frozen like the in-process lowering`)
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

test('(d) a process that parsed through the bridge and never closed it exits promptly', async () => {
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
  const { stdout, code } = await new Promise<{ stdout: string; code: number | null }>(done => {
    const child = execFile(
      process.execPath,
      ['--disable-proto=delete', '--input-type=module', '-e', script],
      { cwd: repoRoot, timeout: 4_000, killSignal: 'SIGKILL' },
      (err, out) => done({ stdout: out, code: err === null ? 0 : (child.exitCode ?? null) }),
    )
  })
  assert.equal(code, 0, `child exit code ${code} after ${Date.now() - started} ms`)
  assert.deepEqual(JSON.parse(stdout.trim().split('\n').at(-1) ?? '{}'), {
    kind: 'parsed',
    spawns: 1,
  })
})
