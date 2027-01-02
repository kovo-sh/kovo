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
  feedDisposableObjects,
  type DisposableEgressExchange,
  type DisposableEgressHop,
} from '../src/server/engine/live-egress-disposable.ts'

const LAB = 'http://127.0.0.1:4013'
const CANONICAL: DisposableEgressHop = {}
const FORK: DisposableEgressHop = {
  forkDial: {
    forkId: 'fork-1',
    loopbackOrigin: 'http://127.0.0.1:59001',
    canonicalOrigin: LAB,
    s0Epoch: null,
    templateId: null,
  },
}

function tracked(): { port: RunDisposableObjectPort; ledger: RunDisposableObjectLedger } {
  const ledger = new RunDisposableObjectLedger()
  return { port: { kind: 'tracked', ledger }, ledger }
}

function feed(
  port: RunDisposableObjectPort,
  hop: DisposableEgressHop,
  exchange: Partial<Omit<DisposableEgressExchange, 'body' | 'bodyTruncated'>> &
    Pick<DisposableEgressExchange, 'method' | 'pathAndQuery' | 'status'> & {
      readonly body?: string
      readonly bodyTruncated?: boolean
    },
  responseJson: unknown,
  id = 'ex-1',
) {
  feedDisposableObjects(
    port,
    hop,
    {
      origin: LAB,
      finalOrigin: LAB,
      respHeaders: {},
      body: JSON.stringify(responseJson) ?? '',
      bodyTruncated: false,
      ...exchange,
    },
    responseJson,
    id,
  )
}

describe('disposable custody never bleeds across fork / canonical universes', () => {
  it('a fork-universe JSON or Location create never marks the canonical object disposable', () => {
    const { port, ledger } = tracked()
    feed(port, FORK, { method: 'POST', pathAndQuery: '/api/items', status: 201 }, { id: 9001 })
    feed(
      port,
      FORK,
      {
        method: 'POST',
        pathAndQuery: '/api/invoices',
        status: 303,
        respHeaders: { Location: '/api/invoices/77' },
      },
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
      {
        method: 'POST',
        pathAndQuery: '/api/invoices',
        status: 303,
        respHeaders: { Location: '/api/invoices/77' },
      },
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
    feed(port, FORK, { method: 'GET', pathAndQuery: '/api/items', status: 200 }, [
      { id: 500 },
      { id: 501 },
    ])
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
    feed(
      port,
      CANONICAL,
      { method: 'POST', pathAndQuery: '/api/items', status: 201 },
      { id: 41 },
      'ex-3',
    )
    assert.equal(ledger.lookup(LAB, '/api/items/41').kind, 'not_disposable')
  })

  it('an unfollowed 303 still binds its same-origin Location (recording without false admission)', () => {
    const { port, ledger } = tracked()
    feed(
      port,
      CANONICAL,
      {
        method: 'POST',
        pathAndQuery: '/api/items',
        status: 303,
        respHeaders: { location: '/api/items/5001' },
      },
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

describe('a read whose IDs the host could not see taints its collection (find-or-create)', () => {
  const GET = { method: 'GET', pathAndQuery: '/api/items?page=1', status: 200 }
  const FIND = { method: 'POST', pathAndQuery: '/api/items', status: 200 }
  const lookup = (l: RunDisposableObjectLedger, path = '/api/items/7') => l.lookup(LAB, path).kind

  it('a cut or undecodable read refuses a later 200 / 202, in JSON or Location form', () => {
    const unseen = [
      { ...GET, body: '[{"id":1},{"i', bodyTruncated: true },
      { ...GET, body: '<li>7</li>' },
    ]
    for (const read of unseen) {
      const { port, ledger } = tracked()
      feed(port, CANONICAL, read, undefined)
      feed(port, CANONICAL, FIND, { id: 7 })
      feed(port, CANONICAL, { ...FIND, status: 202 }, { id: 7 })
      feed(port, CANONICAL, { ...FIND, respHeaders: { location: '/api/items/7' } }, undefined)
      assert.equal(lookup(ledger), 'not_disposable')
    }
  })

  it('an unfollowed 302 / 303 to a row of a tainted collection never binds it', () => {
    const list = { method: 'GET', pathAndQuery: '/notes', status: 200, body: '<li>7</li>' }
    const redirect = (status: number, id: string) => ({
      ...{ method: 'POST', pathAndQuery: '/notes', status, body: '' },
      respHeaders: { location: `/notes/${id}` },
    })
    const mint = 'kovo_canary1234abcd'
    for (const status of [302, 303]) {
      const { port, ledger } = tracked()
      feed(port, CANONICAL, list, undefined)
      feed(port, CANONICAL, redirect(status, '7'), undefined)
      assert.equal(lookup(ledger, '/notes/7'), 'not_disposable')
      // The run's own mint in the Location proves the row is new.
      feed(port, { roundMints: [mint] }, redirect(status, mint), undefined)
      assert.equal(lookup(ledger, `/notes/${mint}`), 'disposable_run_created')

      // Clean twins: a list read in full, and a row created before the unreadable read.
      const seen = tracked()
      feed(seen.port, CANONICAL, { ...list, body: '[{"id":1}]' }, [{ id: 1 }])
      feed(seen.port, CANONICAL, redirect(status, '7'), undefined)
      feed(seen.port, CANONICAL, list, undefined)
      assert.equal(lookup(seen.ledger, '/notes/7'), 'disposable_run_created')
    }
  })

  it('a big-integer ID the decode rounded taints, and never binds a deeper object ID', () => {
    const { port, ledger } = tracked()
    feed(port, CANONICAL, GET, JSON.parse('[{"id":9007199254740993}]'))
    feed(port, CANONICAL, FIND, { id: 7 })
    assert.equal(lookup(ledger), 'not_disposable')
    const rounded = JSON.parse('{"id":9007199254740993,"owner":{"id":8}}')
    feed(port, CANONICAL, { ...FIND, pathAndQuery: '/api/notes', status: 201 }, rounded)
    assert.equal(lookup(ledger, '/api/notes/8'), 'not_disposable')
  })

  it('a rounded ID below the exact created ID never blocks the bind; one beside or above it does', () => {
    const { port, ledger } = tracked()
    const post = (path: string, body: string) =>
      feed(port, CANONICAL, { ...FIND, pathAndQuery: path, status: 201 }, JSON.parse(body))
    post('/api/items', '{"id":7,"owner":{"id":9007199254740993}}')
    post('/api/notes', '{"data":{"id":8,"author":{"id":9007199254740993}}}')
    assert.equal(lookup(ledger), 'disposable_run_created')
    assert.equal(lookup(ledger, '/api/notes/8'), 'disposable_run_created')
    post('/api/tags', '{"tag":{"id":9},"owner":{"id":9007199254740993}}')
    post('/api/carts', '{"id":9007199254740993,"cart":{"id":10}}')
    assert.equal(lookup(ledger, '/api/tags/9'), 'not_disposable')
    assert.equal(lookup(ledger, '/api/carts/10'), 'not_disposable')
    assert.equal(lookup(ledger, '/api/items/9007199254740992'), 'not_disposable')
  })

  it('still binds what is proven new: a 201, an echoed round mint, another collection', () => {
    const { port, ledger } = tracked()
    feed(port, CANONICAL, { ...GET, body: '[{"i', bodyTruncated: true }, undefined)
    feed(port, CANONICAL, { ...FIND, status: 201 }, { id: 7 })
    const mint = 'kovo_canary1234abcd'
    feed(port, { roundMints: [mint] }, FIND, { id: mint })
    feed(port, CANONICAL, { ...FIND, pathAndQuery: '/api/notes' }, { id: 9 })
    assert.equal(lookup(ledger), 'disposable_run_created')
    assert.equal(lookup(ledger, `/api/items/${mint}`), 'disposable_run_created')
    assert.equal(lookup(ledger, '/api/notes/9'), 'disposable_run_created')
  })

  it('a complete, an empty and a binary read taint no collection (clean twins)', () => {
    const reads: [Parameters<typeof feed>[2], unknown][] = [
      [GET, [{ id: 1 }]],
      [{ ...GET, status: 204 }, undefined],
      [{ ...GET, body: '\u0000', rawResponseBodyBase64: 'AA==' }, undefined],
    ]
    for (const [read, json] of reads) {
      const { port, ledger } = tracked()
      feed(port, CANONICAL, read, json)
      feed(port, CANONICAL, FIND, { id: 7 })
      assert.equal(lookup(ledger), 'disposable_run_created')
    }
  })
})
