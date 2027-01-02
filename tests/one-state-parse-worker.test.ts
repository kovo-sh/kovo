/**
 * What `runWorker` makes of one parser thread, for every order in which its messages, its crash, its exit and a stop of
 * the build can arrive. The threads are real; only the program they run is scripted, planted under a temporary app root.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import {
  ContractViolationError,
  createContractScope,
  withContractScope,
} from '../src/server/core/contracts/index.ts'
import { openParsePool, runWorker } from '../src/server/discovery/code-graph/builder.ts'
import type { ShardItem } from '../src/server/discovery/code-graph/types.ts'

const CONTRACTS = new URL('../src/server/core/contracts/index.ts', import.meta.url).href
const ENTRY_DIR = 'src/server/discovery/code-graph'
/** Runs the steps written in the text of the first file. */
const ENTRY = `
import { writeFileSync } from 'node:fs'
import { parentPort, workerData } from 'node:worker_threads'
const send = m => parentPort.postMessage(m)
const trip = async severity => {
  const c = await import(${JSON.stringify(CONTRACTS)})
  const contract = c.defineContract('discovery.code_graph.scripted_' + severity, severity)
  try {
    c.withContractScope(c.createContractScope({ kind: 'worker', port: parentPort }), () => c.invariant(contract, false, {}))
  } catch {}
}
let at = 0
for (const step of JSON.parse(workerData.shard[0].text)) {
  if (step === 'ready') send({ kind: 'ready' })
  else if (step === 'file') send({ kind: 'file', file: { relPath: workerData.shard[at++].rel } })
  else if (step === 'file_failed') { at++; send({ kind: 'file_failed', reason: 'bad file' }) }
  else if (step === 'worker_failed') send({ kind: 'worker_failed', reason: 'bad parser', stack: 's' })
  else if (step === 'diagnostic' || step === 'hard_abort') await trip(step)
  else if (step === 'hang') setInterval(() => {}, 1000)
  else if (step === 'exit') process.exit(3)
  else if (step === 'crash') {
    process.once('exit', () => writeFileSync(workerData.shard[0].rel, ''))
    throw new Error('boom')
  }
}
`

type Step =
  | 'ready'
  | 'file'
  | 'file_failed'
  | 'worker_failed'
  | 'diagnostic'
  | 'hard_abort'
  | 'hang'
  | 'exit'
  | 'crash'
/** `stop`: end the build once this many messages were handled. `busy`: block the builder until the thread crashed. */
type Builder = { kind: 'idle' } | { kind: 'busy' } | { kind: 'stop'; after: number }
const IDLE: Builder = { kind: 'idle' }

describe('one parser thread', () => {
  let root = ''
  let runs = 0
  const appRoot = process.env.KOVO_APP_ROOT
  before(() => {
    root = mkdtempSync(join(tmpdir(), 'kovo-parse-thread-'))
    mkdirSync(join(root, ENTRY_DIR), { recursive: true })
    writeFileSync(join(root, 'package.json'), '{"type":"module"}')
    writeFileSync(join(root, ENTRY_DIR, 'worker-entry.ts'), ENTRY)
    process.env.KOVO_APP_ROOT = root
  })
  after(() => {
    if (appRoot === undefined) delete process.env.KOVO_APP_ROOT
    else process.env.KOVO_APP_ROOT = appRoot
    rmSync(root, { recursive: true, force: true })
  })

  /** One thread over a shard of two files, `a` (its path is the crash marker) and `b`. */
  async function run(steps: readonly Step[], builder: Builder = IDLE) {
    const a = join(root, `a${++runs}`)
    const item = (rel: string, text: string): ShardItem => ({ rel, grammar: 'typescript', text })
    const pool = withContractScope(
      createContractScope({ kind: 'enforce', expectDiagnostics: [] }),
      openParsePool,
    )
    const done = runWorker([item(a, JSON.stringify(steps)), item('b', '')], pool)
    const [w] = pool.live
    assert.ok(w)
    const seen: string[] = []
    const stopAt = (n: number): void => {
      if (builder.kind !== 'stop' || builder.after !== n) return
      pool.stopped = true
      void w.terminate()
    }
    let handled = 0
    w.on('message', (m: { kind?: string }) => {
      seen.push(m.kind ?? 'breach')
      stopAt(++handled)
    })
    w.once('error', () => seen.push('error'))
    w.once('online', () => {
      stopAt(0)
      if (builder.kind !== 'busy') return
      const pause = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
      while (!existsSync(a)) pause(5)
      pause(100) // the thread reports its error right after the marker
    })
    const result = await done.catch((err: unknown) => err)
    const short = (path: string): string => (path === a ? 'a' : path)
    return {
      result: result instanceof ContractViolationError ? 'contract' : result,
      files: pool.files.map(f => short(f.relPath)),
      skipped: pool.skipped.map(s => `${short(s.path)}: ${s.detail}`),
      conserved: pool.conserved,
      live: pool.live.size,
      seen,
    }
  }

  const settles: readonly [string, readonly Step[], number, string[], string[]][] = [
    ['all files, then a crash', ['ready', 'file', 'file', 'crash'], 2, ['a', 'b'], []],
    ['a crash in a file', ['ready', 'file', 'crash'], 2, ['a'], ['b: Error: boom']],
    ['an exit in a file', ['ready', 'exit'], 1, [], ['a: parser worker exited with code 3']],
    ['a failed file, then a crash', ['ready', 'file_failed', 'crash'], 1, [], ['a: bad file']],
    ['a failed file, then an exit', ['ready', 'file_failed', 'exit'], 1, [], ['a: bad file']],
    ['a diagnostic trip', ['ready', 'diagnostic', 'file', 'file'], 2, ['a', 'b'], []],
  ]
  for (const [name, steps, count, files, skipped] of settles)
    it(`counts each file once: ${name}`, async () => {
      const r = await run(steps)
      assert.deepEqual([r.result, r.files, r.skipped], [count, files, skipped])
      assert.deepEqual([r.conserved, r.live], [1, 0])
    })

  const FAILED = 'code-graph parser worker failed: '
  const fails: readonly [string, readonly Step[], string, string[]][] = [
    ['a crash before ready', ['crash'], `${FAILED}Error: boom`, []],
    ['an exit before ready', ['exit'], `${FAILED}parser worker exited with code 3`, []],
    ['a parser failure before ready', ['worker_failed', 'exit'], `${FAILED}bad parser`, []],
    [
      'a parser failure, then a crash',
      ['ready', 'worker_failed', 'crash'],
      `${FAILED}bad parser`,
      [],
    ],
    [
      'a parser failure, then a trip',
      ['ready', 'worker_failed', 'hard_abort'],
      `${FAILED}bad parser`,
      [],
    ],
    ['a trip, then a parser failure', ['ready', 'hard_abort', 'worker_failed'], 'contract', []],
    ['a trip, then ready', ['hard_abort', 'ready', 'exit'], 'contract', []],
    [
      'a trip, then a failed file',
      ['ready', 'hard_abort', 'file_failed'],
      'contract',
      ['a: bad file'],
    ],
    [
      'a failed file, then a trip',
      ['ready', 'file_failed', 'hard_abort'],
      'contract',
      ['a: bad file'],
    ],
  ]
  for (const [name, steps, reason, skipped] of fails)
    it(`rejects with the first reason: ${name}`, async () => {
      const r = await run(steps)
      assert.equal(r.result instanceof Error ? r.result.message : r.result, reason)
      assert.deepEqual([r.skipped, r.conserved, r.live], [skipped, 0, 0])
    })

  const stops: readonly [string, readonly Step[], number, string[]][] = [
    ['before ready', ['hang'], 0, []],
    ['in a file', ['ready', 'hang'], 1, []],
    ['after a failed file', ['ready', 'file_failed', 'hang'], 2, ['a: bad file']],
    ['after a parser failure', ['ready', 'worker_failed', 'hang'], 2, []],
  ]
  for (const [name, steps, handled, skipped] of stops)
    it(`a stop wins and adds no skipped file: ${name}`, async () => {
      const r = await run(steps, { kind: 'stop', after: handled })
      assert.equal((r.result as Error).message, 'code-graph parse stopped')
      assert.deepEqual([r.skipped, r.conserved, r.live], [skipped, 0, 0])
    })

  // A busy builder handles the `error` event before messages the thread sent earlier.
  const late: readonly [readonly Step[], unknown, string[], string[]][] = [
    [['ready', 'file', 'crash'], 2, ['a'], ['b: Error: boom']],
    [['ready', 'file_failed', 'crash'], 1, [], ['a: bad file']],
    [['ready', 'worker_failed', 'crash'], new Error(`${FAILED}bad parser`, { cause: 's' }), [], []],
  ]
  for (const [steps, result, files, skipped] of late)
    it(`messages handled after the crash still count: ${steps.join(', ')}`, async () => {
      const r = await run(steps, { kind: 'busy' })
      assert.deepEqual(r.seen, ['error', ...steps.slice(0, -1)])
      assert.deepEqual([r.result, r.files, r.skipped], [result, files, skipped])
    })
})
