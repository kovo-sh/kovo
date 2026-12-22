/**
 * systemic-995b2bbc54: the run's disposable-object ledger is canonical-universe custody. A prove-host fork-dial hop
 * (its exchange records the canonical origin and a reverse-mapped `Location`) never binds or taints canonical objects,
 * and a followed `POST` -> `303` redirect never binds the final hop's landing-page ID as run-created.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  RunDisposableObjectLedger,
  type RunDisposableObjectPort,
} from '../src/server/boundary/transport/run-disposable-objects.ts'
import {
  disposableEgressUniverseOf,
  feedDisposableObjects,
  type DisposableEgressExchange,
  type DisposableEgressUniverse,
} from '../src/server/engine/live-egress-disposable.ts'

const LAB = 'http://127.0.0.1:4013'
const CANONICAL: DisposableEgressUniverse = disposableEgressUniverseOf(undefined)
const FORK: DisposableEgressUniverse = disposableEgressUniverseOf({
  forkId: 'fork-1',
  loopbackOrigin: 'http://127.0.0.1:59001',
  canonicalOrigin: LAB,
})

function tracked(): { port: RunDisposableObjectPort; ledger: RunDisposableObjectLedger } {
  const ledger = new RunDisposableObjectLedger()
  return { port: { kind: 'tracked', ledger }, ledger }
}

function feed(
  port: RunDisposableObjectPort,
  universe: DisposableEgressUniverse,
  exchange: Partial<DisposableEgressExchange> & Pick<DisposableEgressExchange, 'method' | 'pathAndQuery' | 'status'>,
  responseJson: unknown,
  id = 'ex-1',
) {
  feedDisposableObjects(
    port,
    universe,
    { origin: LAB, finalOrigin: LAB, respHeaders: {}, ...exchange },
    responseJson,
    id,
    [],
  )
}

describe('disposable custody never bleeds across fork / canonical universes', () => {
  it('maps a fork dial to the fork universe and no dial to canonical', () => {
    assert.deepEqual(CANONICAL, { kind: 'canonical' })
    assert.deepEqual(FORK, { kind: 'fork', forkId: 'fork-1' })
  })

  it('a fork-universe JSON or Location create never marks the canonical object disposable', () => {
    const { port, ledger } = tracked()
    feed(port, FORK, { method: 'POST', pathAndQuery: '/api/items', status: 201 }, { id: 9001 })
    feed(
      port,
      FORK,
      { method: 'POST', pathAndQuery: '/api/invoices', status: 303, respHeaders: { Location: '/api/invoices/77' } },
      null,
    )
    assert.equal(ledger.lookup(LAB, '/api/items/9001').kind, 'not_disposable')
    assert.equal(ledger.lookup(LAB, '/api/invoices/77').kind, 'not_disposable')
  })

  it('the same canonical create still binds (positive control)', () => {
    const { port, ledger } = tracked()
    feed(port, CANONICAL, { method: 'POST', pathAndQuery: '/api/items', status: 201 }, { id: 9001 })
    feed(
      port,
      CANONICAL,
      { method: 'POST', pathAndQuery: '/api/invoices', status: 303, respHeaders: { Location: '/api/invoices/77' } },
      null,
      'ex-2',
    )
    assert.equal(ledger.lookup(LAB, '/api/items/9001').kind, 'disposable_run_created')
    assert.equal(ledger.lookup(LAB, '/api/invoices/77').kind, 'disposable_run_created')
  })

  it('a fork read neither taints a canonical-created object nor revives a fork-created one', () => {
    const { port, ledger } = tracked()
    feed(port, CANONICAL, { method: 'POST', pathAndQuery: '/api/items', status: 201 }, { id: 500 })
    feed(port, FORK, { method: 'POST', pathAndQuery: '/api/items', status: 201 }, { id: 501 })
    feed(port, FORK, { method: 'GET', pathAndQuery: '/api/items', status: 200 }, [{ id: 500 }, { id: 501 }])
    assert.equal(ledger.lookup(LAB, '/api/items/500').kind, 'disposable_run_created')
    assert.equal(ledger.lookup(LAB, '/api/items/501').kind, 'not_disposable')
  })
})

describe('a followed POST -> 303 redirect never falsely admits the landing object', () => {
  it('never binds the final hop body ID, and taints it as observed baseline', () => {
    const { port, ledger } = tracked()
    // Broker followed `303 Location: /dashboard`; status / body are the GET landing page's (a seeded object).
    feed(
      port,
      CANONICAL,
      {
        method: 'POST',
        pathAndQuery: '/api/items',
        status: 200,
        redirectPaths: ['/api/items/41'],
        finalPathAndQuery: '/api/items/41',
      },
      { id: 41 },
    )
    assert.equal(ledger.lookup(LAB, '/api/items/41').kind, 'not_disposable')
    // A later genuine create echoing the tainted landing ID stays refused (baseline taint is monotone).
    feed(port, CANONICAL, { method: 'POST', pathAndQuery: '/api/items', status: 201 }, { id: 41 }, 'ex-3')
    assert.equal(ledger.lookup(LAB, '/api/items/41').kind, 'not_disposable')
  })

  it('an unfollowed 303 still binds its same-origin Location (recording without false admission)', () => {
    const { port, ledger } = tracked()
    feed(
      port,
      CANONICAL,
      { method: 'POST', pathAndQuery: '/api/items', status: 303, respHeaders: { location: '/api/items/5001' } },
      null,
    )
    assert.deepEqual(ledger.lookup(LAB, '/api/items/5001'), {
      kind: 'disposable_run_created',
      collectionPath: '/api/items',
      resourceId: '5001',
      createdByExchangeId: 'ex-1',
    })
    assert.equal(ledger.lookup(LAB, '/api/items/5002').kind, 'not_disposable')
  })

  it('a cross-origin followed redirect taints only its final origin', () => {
    const { port, ledger } = tracked()
    const OTHER = 'http://127.0.0.1:4014'
    feed(port, CANONICAL, { method: 'POST', pathAndQuery: '/api/items', status: 201 }, { id: 600 })
    feed(
      port,
      CANONICAL,
      {
        method: 'POST',
        pathAndQuery: '/api/orders',
        status: 200,
        finalOrigin: OTHER,
        redirectPaths: ['/api/items'],
        finalPathAndQuery: '/api/items',
      },
      [{ id: 600 }],
      'ex-4',
    )
    assert.equal(ledger.lookup(LAB, '/api/items/600').kind, 'disposable_run_created')
    assert.equal(ledger.lookup(OTHER, '/api/items/600').kind, 'not_disposable')
  })
})
