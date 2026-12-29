/**
 * A run's Kernel-Input Snapshots are made on its save thread (`kis-save-thread.ts`): the same rows as a synchronous save,
 * in the order asked for, each recorded exchange sent once, and the event loop left free. A run leaves its thread, empty,
 * to the next one. Real worker threads throughout.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { monitorEventLoopDelay } from 'node:perf_hooks'
import { describe, test } from 'node:test'
import type { Worker } from 'node:worker_threads'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  ContractViolationError,
  createContractScope,
  withContractScope,
} from '../src/server/core/contracts/index.ts'
import type { KernelInputSnapshotInsert } from '../src/server/store.ts'
import type { V11KisPersistResult } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import {
  captureTenancyCanarySnapshot,
  recordKernelCall,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { readBackPersistedKis } from '../src/server/verify/replay/kis-live-parity.ts'
import {
  KisDeltaDecoder,
  KisDeltaEncoder,
  type KisDelta,
} from '../src/server/verify/replay/kis-save-delta.ts'
import {
  createKisSaveThread,
  type KisSaveThread,
} from '../src/server/verify/replay/kis-save-thread.ts'
import { kisTextMemo } from '../src/server/verify/replay/kis-text-work.ts'
import { liveKisSink, resolvedOpIdOf } from '../src/server/verify/replay/live-kis-sink.ts'
import { anonymousItemRead } from './helpers/anonymous-read-round.ts'
import { mixedCapsuleOf, priorFactOf, proofCapsuleOf } from './helpers/kis-prior-history.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

/** Every save thread this file started, in order; `live` ones have not exited. */
const started: Worker[] = []
const live = new Set<Worker>()
process.on('worker', w => {
  started.push(w)
  live.add(w)
  w.on('exit', () => void live.delete(w))
})

const NEVER_GAINS = 'verify.kis.rejected_never_flips_confirmed_on_sanitize'

/** An in-memory run store and what each insert handed it. */
function memoryRun(onInsert: (n: number) => void = () => undefined) {
  const inserts: KernelInputSnapshotInsert[] = []
  const store = withKisReadBack({
    insertKernelInputSnapshot: (insert: KernelInputSnapshotInsert) => {
      onInsert(inserts.length)
      inserts.push(insert)
      return { ...insert, id: `kis-${inserts.length}`, attemptIndex: inserts.length, createdAt: '' }
    },
  })
  return { inserts, store, sink: () => liveKisSink(store, 'run') }
}

const saveOn = (
  saves: KisSaveThread,
  live: KernelInputSnapshotV1,
  sink: ReturnType<typeof memoryRun>['sink'],
): Promise<V11KisPersistResult | null> =>
  saves.save({ oracle: live.oracle, operation: 'probe', capture: () => live, sink })

/** The run's recorded exchanges: each payload is one object for the whole run, as the host's projection holds it. */
const historyOf = (n: number, rows: number): readonly KisFact[] =>
  Array.from({ length: n }, (_, i) => {
    const fact = priorFactOf(i, rows)
    return i % 4 === 2 ? fact : { ...fact, responseJson: JSON.parse(fact.responseBody!) }
  })
/** Proof `p` over `history`: every exchange around those payloads is projected anew, as a live capture does. */
function captureOver(p: number, history: readonly KisFact[]): KernelInputSnapshotV1 {
  const base = proofCapsuleOf(p, 0, 1)
  const facts = history.map(f => ({
    ...f,
    requestHeaders: { ...f.requestHeaders },
    responseHeaders: { ...f.responseHeaders },
  }))
  return { ...base, facts: [...facts, ...base.facts] }
}

describe('a run of saves over a growing history', () => {
  const HISTORY = historyOf(200, 24)
  const CAPSULES: readonly (readonly [string, readonly KernelInputSnapshotV1[]])[] = [
    ['shared payloads', [0, 1, 2, 3].map(p => captureOver(p, HISTORY.slice(0, 160 + 10 * p)))],
    ['every recorded body shape', [0, 1, 2].map(p => mixedCapsuleOf(p, 60 + 9 * p))],
  ]
  for (const [name, capsules] of CAPSULES)
    test(`${name}: the same rows, bodies and parity as a synchronous save`, async () => {
      const saves = createKisSaveThread(liveHostRuntime)
      const run = memoryRun()
      const direct = memoryRun()
      const texts = kisTextMemo()
      const held = new Set<string>()
      const returned: number[] = []
      const cited: number[] = []
      for (const [p, captured] of capsules.entries()) {
        const live = { ...captured, opId: resolvedOpIdOf(() => captured, texts) }
        const saved = saveKernelInputSnapshot(direct.store, live, { runId: 'run' }, texts)
        assert.ok(saved.saved)
        const readBack = readBackPersistedKis(direct.store, saved.row, live, texts)
        const result = await saveOn(saves, captured, run.sink)
        assert.ok(result?.saved)
        assert.deepEqual(result.readBack, readBack)
        assert.notEqual(readBack.parity.kind, 'unreadable')
        const { exchanges, ...row } = run.inserts[p]!
        const { exchanges: all, ...expected } = direct.inserts[p]!
        assert.ok(expected.opId !== null)
        assert.deepEqual(row, expected)
        // Only the bodies no earlier save stored come back, in the synchronous save's order.
        assert.deepEqual(
          exchanges,
          all.filter(e => !held.has(e.sha256)),
        )
        returned.push(exchanges.length)
        cited.push(all.length)
        for (const { sha256 } of all) held.add(sha256)
      }
      await saves.close()
      // The small bodies of the second history stay inline, so only the first one has any to repeat.
      if (name === 'shared payloads')
        for (const p of [1, 2, 3]) assert.ok(returned[p]! * 5 < cited[p]!, `${returned} ${cited}`)
    })

  test('an exchange is sent once, then named by its id', () => {
    const delta = new KisDeltaEncoder()
    const receiver = new KisDeltaDecoder()
    const sizeOf = ({ fresh }: KisDelta): number => JSON.stringify(fresh).length
    const sent = [0, 1, 2].map(p => {
      const live = captureOver(p, HISTORY.slice(0, 160 + 10 * p))
      const message = delta.encode(live)
      assert.deepEqual(recordKernelCall(receiver.decode(message)), recordKernelCall(live))
      return message
    })
    const text = JSON.stringify(sent.slice(1))
    for (const { exchangeId, responseBody } of HISTORY.slice(0, 160)) {
      assert.equal(text.includes(JSON.stringify(responseBody).slice(1, -1)), false, exchangeId)
    }
    assert.ok(sent[1]!.fresh.length > 0, 'its new exchanges')
    assert.ok(sizeOf(sent[1]!) * 5 < sizeOf(sent[0]!))
    const again = delta.encode(captureOver(2, HISTORY.slice(0, 180)))
    assert.deepEqual(again.fresh, [], 'a capsule of known exchanges sends none')
  })

  test('a capsule that cannot be encoded leaves the next one whole', () => {
    const delta = new KisDeltaEncoder()
    const receiver = new KisDeltaDecoder()
    const [known, next] = [HISTORY[0]!, HISTORY[1]!]
    const cyclic: Record<string, unknown> = {}
    cyclic['self'] = cyclic
    assert.throws(() => delta.encode([known, cyclic]), /cyclic/)
    assert.deepEqual(
      recordKernelCall(receiver.decode(delta.encode([known, next]))),
      recordKernelCall([known, next]),
    )
  })

  test('a reference to a value never sent is refused', () => {
    const root = JSON.stringify({ $kis: 'known', id: 0 })
    assert.throws(() => new KisDeltaDecoder().decode({ fresh: [], root }), TypeError)
  })
})

test('saves asked for at once land in order, and drain waits for all of them', async () => {
  const saves = createKisSaveThread(liveHostRuntime)
  const run = memoryRun()
  const sizes = [120, 1, 40, 2, 0]
  const settled: number[] = []
  for (const [p, priors] of sizes.entries())
    void saveOn(saves, proofCapsuleOf(p, priors, 4), run.sink).then(() => settled.push(p))
  assert.equal(run.inserts.length, 0, 'asking blocks on nothing')
  await saves.drain()
  assert.deepEqual(settled, [0, 1, 2, 3, 4])
  assert.deepEqual(
    run.inserts.map(i => /"probe":"(probe-\d)"/.exec(i.snapshotJson)?.[1]),
    sizes.map((_, p) => `probe-${p}`),
  )
  await saves.close()
})

test('a save moves on only on a turn of the clock it was given, whenever the thread answers', async () => {
  const armed: (() => void)[] = []
  const clock = {
    monotonicNow: () => 0,
    schedule: (_ms: number, fire: () => void) => {
      armed.push(fire)
      return { dispose: () => undefined }
    },
  }
  const saves = createKisSaveThread(clock)
  const run = memoryRun()
  let done = false
  const saved = saveOn(saves, proofCapsuleOf(0, 2, 1), run.sink).then(r => ((done = true), r))
  // Far longer than the thread takes to answer: its answer alone never resumes the save.
  await new Promise(wake => setTimeout(wake, 1500))
  assert.deepEqual([run.inserts.length, armed.length, done], [0, 1, false])
  const pump = setInterval(() => armed.shift()?.(), 1)
  try {
    assert.ok((await saved)?.saved)
    await saves.close()
  } finally {
    clearInterval(pump)
  }
})

test('bodies of a row the store refused are sent again', async () => {
  const saves = createKisSaveThread(liveHostRuntime)
  const run = memoryRun()
  const refused: string[][] = []
  const live = captureOver(0, historyOf(12, 24))
  const clipping = {
    insertKernelInputSnapshot: (insert: KernelInputSnapshotInsert) => {
      refused.push(insert.exchanges.map(e => e.sha256))
      return { refused: 'run_storage_ceiling_clipped' as const, incomingBytes: 7 }
    },
    readKisExchange: () => null,
  }
  const lost = await saveOn(saves, live, () => liveKisSink(clipping, 'run'))
  assert.deepEqual(lost, {
    ...{ saved: false, oracle: live.oracle, probe: 'probe-0' },
    ...{ reason: 'run_storage_ceiling_clipped', bytes: 7 },
  })
  assert.ok((await saveOn(saves, live, run.sink))?.saved)
  assert.ok(refused[0]!.length > 0)
  assert.deepEqual(
    run.inserts[0]!.exchanges.map(e => e.sha256),
    refused[0],
  )
  await saves.close()
})

test('a thread that dies fails the save it was on, and the next save starts from nothing', async () => {
  const saves = createKisSaveThread(liveHostRuntime)
  const capsule = captureOver(0, historyOf(12, 24))
  const first = memoryRun()
  assert.ok((await saveOn(saves, capsule, first.sink))?.saved)
  const before = started.length
  // Gone between the prepared row and its read-back.
  const dying = memoryRun(() => {
    for (const w of live) void w.terminate()
  })
  const lost = await saveOn(saves, capsule, dying.sink)
  assert.ok(lost !== null && !lost.saved)
  assert.deepEqual([lost.reason, lost.errorName], ['persist_failed', 'KisSaveThreadExited'])
  const after = memoryRun()
  assert.ok((await saveOn(saves, capsule, after.sink))?.saved)
  assert.equal(started.length, before + 1)
  assert.deepEqual(after.inserts, first.inserts, 'the new thread was sent, and sends back, it all')
  await saves.close()
})

describe('the thread a closed run leaves', () => {
  const capsule = captureOver(0, historyOf(12, 24))
  const savedOnce = async (saves: KisSaveThread) => {
    const run = memoryRun()
    assert.ok((await saveOn(saves, capsule, run.sink))?.saved)
    return run.inserts
  }

  test('serves the next run, which finds nothing of the last one on it', async () => {
    const first = createKisSaveThread(liveHostRuntime)
    const rows = await savedOnce(first)
    assert.ok(rows[0]!.exchanges.length > 0)
    const [again] = await savedOnce(first)
    assert.deepEqual(again!.exchanges, [], 'within a run, a stored body is not sent back')
    await first.close()
    const before = started.length
    for (let run = 0; run < 3; run++) {
      const next = createKisSaveThread(liveHostRuntime)
      // The same run id and bodies: only a thread that forgot them sends them all back.
      assert.deepEqual(await savedOnce(next), rows)
      await next.close()
    }
    assert.equal(started.length, before, 'no run started a thread')
  })

  test('is never shared: runs open at once hold one each, and one stays when they close', async () => {
    const runs = [0, 1, 2].map(() => createKisSaveThread(liveHostRuntime))
    const rows = await Promise.all(runs.map(savedOnce))
    assert.deepEqual(rows[1], rows[0])
    assert.deepEqual(rows[2], rows[0])
    assert.ok(live.size >= 3)
    for (const run of runs) await run.close()
    // Exits are not awaited by a run; wait for the ended threads here.
    while (live.size > 1) await new Promise(done => setTimeout(done, 5))
    const before = started.length
    const next = createKisSaveThread(liveHostRuntime)
    assert.deepEqual(await savedOnce(next), rows[0])
    await next.close()
    assert.equal(started.length, before, 'the one that stayed serves it')
  })

  test('that died idle is replaced', async () => {
    const saves = createKisSaveThread(liveHostRuntime)
    const rows = await savedOnce(saves)
    await saves.close()
    await Promise.all([...live].map(w => w.terminate()))
    const next = createKisSaveThread(liveHostRuntime)
    assert.deepEqual(await savedOnce(next), rows)
    await next.close()
  })
})

describe('a live rejection whose saved copy confirms', () => {
  const confirms = anonymousItemRead('leak', true)
  const denied = judgeRecordedTenancy(anonymousItemRead('denied', false))
  const breached = captureTenancyCanarySnapshot(confirms, denied)
  const isBreach = (err: unknown): boolean =>
    err instanceof ContractViolationError && String(err.violation.id) === NEVER_GAINS

  test('rejects its save after the row landed, and every later drain', async () => {
    const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
    const saves = createKisSaveThread(liveHostRuntime)
    const run = memoryRun()
    await withContractScope(scope, () =>
      assert.rejects(saveOn(saves, breached, run.sink), isBreach),
    )
    assert.equal(run.inserts.length, 1)
    assert.throws(() => scope.assertClean(), new RegExp(NEVER_GAINS), "tripped in the caller's run")
    await assert.rejects(saves.drain(), isBreach)
    await assert.rejects(saves.drain(), isBreach)
    await saves.close() // already thrown: teardown goes on
  })

  test('is thrown by close when nothing awaited it', async () => {
    const saves = createKisSaveThread(liveHostRuntime)
    void saveOn(saves, breached, memoryRun().sink)
    await assert.rejects(saves.close(), isBreach)
  })
})

test('a capture that throws, and a save after close, are reported and never thrown', async () => {
  const saves = createKisSaveThread(liveHostRuntime)
  const { sink, inserts } = memoryRun()
  const uncaptured = await saves.save({
    ...{ oracle: 'x', operation: 'captured', sink },
    capture: () => {
      throw new RangeError('no capsule')
    },
  })
  const lost = { saved: false, reason: 'persist_failed' }
  assert.deepEqual(uncaptured, { ...lost, oracle: 'x', probe: null, errorName: 'RangeError' })
  await saves.close()
  const live = proofCapsuleOf(0, 1, 1)
  assert.deepEqual(await saveOn(saves, live, sink), {
    ...{ ...lost, oracle: live.oracle, probe: 'probe-0', errorName: 'KisSaveThreadClosed' },
  })
  assert.equal(inserts.length, 0)
})

test('an idle save thread keeps no process alive, and a save in flight does', () => {
  const at = (path: string): string => JSON.stringify(resolve(import.meta.dirname, path))
  const script = `
    const { createKisSaveThread } = await import(${at('../src/server/verify/replay/kis-save-thread.ts')})
    const { liveHostRuntime } = await import(${at('../src/server/core/fx/host-runtime.ts')})
    const { proofCapsuleOf } = await import(${at('./helpers/kis-prior-history.ts')})
    const store = {
      insertKernelInputSnapshot: insert => ({ ...insert, id: 'k', attemptIndex: 0, createdAt: '' }),
      readKisExchange: () => null,
    }
    createKisSaveThread(liveHostRuntime).save({
      oracle: 'x', operation: 'probe', capture: () => proofCapsuleOf(0, 2, 1),
      sink: () => ({ store, runId: 'run', onResult: r => console.log('saved', r.saved) }),
    })`
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
    timeout: 60_000,
  })
  assert.equal(child.status, 0, child.stderr)
  assert.equal(child.stdout.trim(), 'saved true')
})

test('a long history never holds the event loop', async () => {
  const saves = createKisSaveThread(liveHostRuntime)
  const run = memoryRun()
  const history = historyOf(4000, 4)
  const blocked: number[] = []
  for (const p of [0, 1, 2]) {
    const live = captureOver(p, history.slice(0, 3980 + 10 * p))
    const delay = monitorEventLoopDelay({ resolution: 5 })
    delay.enable()
    // The monitor counts from its first tick.
    await new Promise(done => setTimeout(done, 20))
    assert.ok((await saveOn(saves, live, run.sink))?.saved)
    await new Promise(done => setTimeout(done, 20))
    delay.disable()
    blocked.push(delay.max / 1e6)
  }
  await saves.close()
  checkPerfBudget({
    ...{ file: import.meta.filename, name: 'longest event loop block of a KIS save' },
    ...{ ms: Math.max(...blocked), budgetMs: 200 },
  })
})
