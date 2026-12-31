/**
 * Rung 1 (hermetic, `$0`): what a second close, a `dispose` and the review stream do in every phase of a run session's
 * close, through the real `openRunSession`, `Store` and git intake; only the model is a loopback server. The end of a close
 * is its stored `seam.session.closed` event, and an abandoned stream is one whose pinned intake left the disk.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { LiveRunSessionClose } from '../src/server/engine/live-adapters.ts'
import { ACQUITS, closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
import { backendOf, modelServer, type Scan } from './helpers/post-loop-close.ts'

const REVIEWED: LiveRunSessionClose = {
  ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1, partialReport: true },
  ...{ runStatus: 'complete', threatModel: null, sweep: null },
}
const UNREVIEWED: LiveRunSessionClose = { ...REVIEWED, runStatus: null }
const LATE: LiveRunSessionClose = { ...REVIEWED, workerStatus: 'failed', workerOutcome: 'late' }
/** The close reads the outcome once more at its very end, outside every guarded step. */
const failing = (input: LiveRunSessionClose): LiveRunSessionClose =>
  Object.defineProperty({ ...input }, 'workerOutcome', {
    get: () => {
      throw new Error('close fault')
    },
  })

const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))
async function until(what: string, ready: () => boolean): Promise<void> {
  const deadline = performance.now() + 10_000
  while (!ready()) {
    assert.ok(performance.now() < deadline, `never happened: ${what}`)
    await pause(5)
  }
}

/** An open session, and what is on record of its close. `drains`: how many closes were over at each drain of the scope. */
async function opened(
  t: TestContext,
  profiles: NonNullable<Parameters<Scan['compose']>[2]>['profiles'] = [],
) {
  const s = await closeScan(t)
  const session = s.open('ahead', undefined, { backend: backendOf(() => ''), profiles })
  // An uncommitted file makes the pin a sealed store on disk, which only the stream's own release deletes.
  assert.ok(session.repoDir)
  writeFileSync(join(session.repoDir, 'uncommitted.js'), 'export {}\n')
  const closes = () =>
    s.storage.eventsAfter(s.runId, 0).filter(e => e.kind === 'seam.session.closed').length
  const drains: number[] = []
  session.graph.scope.defer('test-drain-probe', () => void drains.push(closes()))
  const pins = session.intakeSnapshotParent
  return {
    ...{ s, session, closes, drains },
    outcome: () => s.storage.worker(session.assignment.id)?.outcome,
    isPinned: () => existsSync(pins) && readdirSync(pins).length > 0,
  }
}

describe('a close that goes on behind its review', () => {
  test('a second close is silent while the first runs and after it; dispose drains behind the tail', async t => {
    const { s, session, closes, drains, outcome } = await opened(t)
    s.seal(stripped())
    assert.equal(session.closed, false)
    session.close(REVIEWED)
    assert.equal(session.closed, true)
    session.close(LATE)
    assert.equal(closes(), 0, 'the first close still runs')
    await Promise.all([session.dispose(), session.dispose()])
    assert.deepEqual(drains, [1])
    session.close(LATE)
    await session.dispose()
    assert.equal(closes(), 1)
    assert.equal(outcome(), 'done')
  })

  test('a dispose from inside the close finds no tail yet, and drains before the close is over', async t => {
    const { s, session, closes, drains, outcome } = await opened(t)
    s.seal(stripped())
    let inner: Promise<unknown> | undefined
    session.prewarmSignal.addEventListener('abort', () => {
      assert.equal(session.closed, true)
      session.close(LATE)
      inner = session.dispose()
    })
    session.close(REVIEWED)
    assert.ok(inner)
    await inner
    assert.deepEqual(drains, [0])
    await session.dispose()
    assert.equal(closes(), 1)
    assert.equal(outcome(), 'done')
  })

  test('a tail that fails fails every dispose, and the scope is never drained', async t => {
    const { s, session, drains } = await opened(t)
    s.seal(stripped())
    session.close(failing(REVIEWED))
    await assert.rejects(session.dispose(), /close fault/)
    await assert.rejects(session.dispose(), /close fault/)
    assert.deepEqual(drains, [])
  })

  test('a tail without a review of its own abandons the stream once it is over', async t => {
    assert.ok(ACQUITS.kind === 'submitted')
    const args = ACQUITS.args as Record<string, unknown>
    const reply = { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
    const { bodies, profile } = await modelServer(t, [reply])
    const { s, session, closes, isPinned } = await opened(t, [profile])
    session.tier2Stream.start()
    s.seal(stripped())
    await until('the stream reviews', () => bodies.length === 1)
    // The stream reads this one on a zero timer; the next zero timer finds that pass under way, and the close waits for it.
    s.seal(onPath(stripped(), REVOKE))
    await pause(0)
    session.close(UNREVIEWED)
    assert.equal(closes(), 0, 'the close waits for the pass')
    assert.equal(isPinned(), true)
    await until('the stream is abandoned', () => !isPinned())
    assert.equal(closes(), 1)
    await session.dispose()
  })
})

describe('a close with no tail', () => {
  test('it is over when it returns: the stream is abandoned without a dispose, which then drains', async t => {
    const { session, closes, drains, outcome, isPinned } = await opened(t)
    session.tier2Stream.start()
    await until('the intake is pinned', isPinned)
    session.close(UNREVIEWED)
    assert.equal(closes(), 1)
    await until('the stream is abandoned', () => !isPinned())
    session.close(LATE)
    await session.dispose()
    assert.deepEqual(drains, [1])
    assert.equal(outcome(), 'done')
  })

  test('a close that throws stays closed and abandons nothing; the next dispose drains', async t => {
    const { session, closes, drains, isPinned } = await opened(t)
    session.tier2Stream.start()
    await until('the intake is pinned', isPinned)
    assert.throws(() => session.close(failing(UNREVIEWED)), /close fault/)
    assert.equal(session.closed, true)
    await pause(250)
    assert.equal(isPinned(), true, 'the stream still holds its pin')
    session.close(LATE)
    await session.dispose()
    assert.deepEqual(drains, [0])
    assert.equal(closes(), 0)
    assert.equal(isPinned(), false)
  })
})
