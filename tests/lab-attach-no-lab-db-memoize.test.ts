/**
 * An attached stack whose DB discovery settles "no forkable database" is refused without another discovery while its
 * running topology stays the same, and is discovered again once that changes. The real router, pool and DB discovery run
 * over a real `docker` child process (`helpers/sealed-egress-docker-shim.ts`); only `exec` in a container, which the shim
 * does not model, is answered here (an empty file listing).
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import type { S0Reading } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { attached, DB, RUN, STATELESS, stackOf, WEB, WORKER } from './helpers/attached-stack.ts'
import type { ShimContainer, ShimTopology } from './helpers/sealed-egress-docker-shim.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'

const NO_DB = 'attached stack has no attested forkable database'
const REFUSED = { kind: 'unavailable', reason: 'attach_databaseless_settled', detail: NO_DB }

function assertNoDb(
  reading: S0Reading,
  fault: 'attach_databaseless_settled' | 'db_discovery_incomplete' = 'attach_databaseless_settled',
): void {
  assert.ok(reading.kind === 'unsettled', 'never a standing refusal: no proof runs on the primary')
  assert.deepEqual([reading.fault, reading.detail], [fault, NO_DB])
}

describe('settled "no database" of an attached stack', { concurrency: true }, () => {
  test('stays unsettled and starts nothing, first read and kept alike', async t => {
    const h = attached(t, STATELESS)
    assertNoDb(await h.port.forkability(t.signal))
    assertNoDb(await h.port.forkability(t.signal))
    assert.deepEqual(await h.port.fork(t.signal, FRESH_STATE), REFUSED)
    const verbs = new Set(h.shim.calls().map(([verb]) => verb))
    assert.deepEqual([...verbs].sort(), ['inspect', 'ps'], 'the engine is only read')
  })

  test('an unchanged topology is discovered once, however many forks ask', async t => {
    const h = attached(t, STATELESS)
    for (let i = 0; i < 6; i += 1)
      assert.deepEqual(await h.port.fork(t.signal, FRESH_STATE), REFUSED)
    assertNoDb(await h.port.forkability(t.signal))
    assert.equal(h.state.discoveries, 1)
    // Neither the engine's listing order nor a container of another stack is a change of this one.
    const other = { ...DB, id: 'e'.repeat(64), name: 'app-b-db-1', project: 'app-b' }
    h.shim.setTopology(stackOf(WORKER, { ...other, ownNetwork: 'app-b_default' }, WEB))
    assertNoDb(await h.port.forkability(t.signal))
    assert.equal(h.state.discoveries, 1)
  })

  const outsider: ShimContainer = { ...WORKER, id: 'd'.repeat(64), name: 'outside', project: 'x' }
  const changes: readonly (readonly [string, ShimTopology])[] = [
    ['a recreated primary', stackOf({ ...WEB, id: 'c'.repeat(64) }, WORKER)],
    ['a recreated service', stackOf(WEB, { ...WORKER, id: 'c'.repeat(64) })],
    ['a restarted primary', stackOf({ ...WEB, startedAt: '2026-01-02T00:00:00Z' }, WORKER)],
    ['a removed service', stackOf(WEB)],
    ['a new container of another project on its network', stackOf(WEB, WORKER, outsider)],
    [
      'a service on one more network',
      { ...STATELESS, moreNetworks: [{ name: 'shared', members: [WORKER.id] }] },
    ],
  ]
  for (const [change, topology] of changes)
    test(`${change} is discovered again, then kept`, async t => {
      const h = attached(t, STATELESS)
      assertNoDb(await h.port.forkability(t.signal))
      h.shim.setTopology(topology)
      assertNoDb(await h.port.forkability(t.signal))
      assertNoDb(await h.port.forkability(t.signal))
      assert.equal(h.state.discoveries, 2)
    })

  test('a database container that starts later is found', async t => {
    const h = attached(t, STATELESS)
    assertNoDb(await h.port.forkability(t.signal))
    h.shim.setTopology(stackOf(WEB, WORKER, DB))
    const reading = await h.port.forkability(t.signal)
    assert.equal(h.state.discoveries, 2)
    assert.notEqual(reading.kind === 'unsettled' && reading.detail, NO_DB)
  })

  test('a discovery gap is never kept: every call looks again', async t => {
    const h = attached(t, STATELESS, 'fails')
    for (const nth of [1, 2, 3]) {
      const reading = await h.port.forkability(t.signal)
      assert.ok(reading.kind === 'unsettled')
      assert.equal(reading.fault, 'db_discovery_incomplete')
      assert.notEqual(reading.detail, NO_DB)
      assert.equal(h.state.discoveries, nth)
    }
    h.state.listing = 'empty'
    assertNoDb(await h.port.forkability(t.signal))
    assert.equal(h.state.discoveries, 4)
  })

  test('a start the engine does not date is never kept', async t => {
    const h = attached(t, stackOf({ ...WEB, startedAt: '' }))
    for (const nth of [1, 2]) {
      assertNoDb(await h.port.forkability(t.signal), 'db_discovery_incomplete')
      assert.equal(h.state.discoveries, nth)
    }
  })

  test('the answer is dropped with its run', async t => {
    const h = attached(t, STATELESS)
    assertNoDb(await h.port.forkability(t.signal))
    await h.router.disposeRun(RUN)
    assertNoDb(await h.port.forkability(t.signal))
    assert.equal(h.state.discoveries, 2)
  })
})
