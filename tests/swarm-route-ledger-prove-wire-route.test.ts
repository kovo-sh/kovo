/**
 * pmr-1a4c3671c84d (Rung 1, hermetic, `$0`, < 5s): prove-hop sightings key on the host-SENT route, never the script
 * text. A prove hop whose script URL carries an opaque mint handle (`/api/items/__KOVO_MINT_<hex>__`) must fold onto
 * the same route as the explored wire path of that operation (`/api/items/:id`), never a per-round phantom route that
 * names a template which never crossed the wire, and the plaintext the host substituted never leaves either.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { ProofScriptTimelineExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { wireRouteOf } from '../src/server/verify/coding-prove/prove-wire-diff.ts'

const HANDLE_A = '__KOVO_MINT_0123456789abcdef01__'
const HANDLE_B = '__KOVO_MINT_fedcba9876543210fe__'

/** The wire-path fields `wireRouteOf` reads (the rest of the recorded exchange is irrelevant to the route). */
const recorded = (rawRequestUrl: string, path: string) =>
  ({ origin: 'http://app-a.test', rawRequestUrl, path }) as unknown as RecordedProveExchange

function ledgerOf() {
  const counters = new Map<string, number>()
  const ledger = new SwarmRouteLedger({
    target: 'http://app-a.test',
    counter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    personas: [
      { id: 'alice', authenticated: true, tenant: 't1', role: 'member' },
      { id: 'bob', authenticated: true, tenant: 't2', role: 'member' },
    ],
    onAnomaly: () => {},
  })
  return { ledger, counters }
}

const hopOf = (
  exchangeId: string,
  persona: string,
  ex: RecordedProveExchange,
): ProofScriptTimelineExchange => ({
  exchangeId,
  persona,
  method: 'GET',
  path: new URL(ex.rawRequestUrl, ex.origin).pathname,
  wireRoute: wireRouteOf(ex),
  status: 200,
})

describe('wireRouteOf: the host-sent route, substituted segments folded', () => {
  test('an unsubstituted path is the sent path verbatim', () => {
    assert.equal(wireRouteOf(recorded('/api/items/7', '/api/items/7')), '/api/items/7')
  })

  test('a mint-substituted segment folds to :id (neither handle nor plaintext)', () => {
    const route = wireRouteOf(
      recorded(`/api/items/${HANDLE_A}/notes`, '/api/items/slug-owner-x/notes'),
    )
    assert.equal(route, '/api/items/:id/notes')
  })

  test('a substitution that changes the segment count has no sound route', () => {
    assert.equal(wireRouteOf(recorded(`/files/${HANDLE_A}`, '/files/a/b')), null)
  })
})

describe('foldProveSightings keys on the wire route', () => {
  test('two rounds with fresh handles fold onto ONE route, never phantom handle routes', () => {
    const { ledger } = ledgerOf()
    ledger.foldProveSightings('root', 'prove-r1', [
      hopOf('x1', 'alice', recorded(`/api/items/${HANDLE_A}`, '/api/items/owner-slug-1')),
    ])
    ledger.foldProveSightings('w1', 'prove-r2', [
      hopOf('x2', 'bob', recorded(`/api/items/${HANDLE_B}`, '/api/items/owner-slug-2')),
    ])
    // A literal numeric id of the same operation (the explore spelling) normalizes onto the same route.
    ledger.foldProveSightings('w1', 'prove-r3', [
      hopOf('x3', 'alice', recorded('/api/items/7', '/api/items/7')),
    ])
    const live = ledger.unprovedLive2xxOps()
    const rendered = JSON.stringify(live)
    assert.equal(rendered.includes('__KOVO_MINT_'), false, 'no handle names a route')
    assert.equal(rendered.includes('owner-slug'), false, 'no substituted plaintext names a route')
    const ops = live.map(r => r.op)
    assert.deepEqual(
      ops.filter(op => op.startsWith('GET /api/items/')),
      ['GET /api/items/:id'],
      'both rounds fold onto the one wire route',
    )
  })

  test('an unaligned wire route is counted and never sighted', () => {
    const { ledger, counters } = ledgerOf()
    ledger.foldProveSightings('root', 'prove-r1', [
      hopOf('x1', 'alice', recorded(`/files/${HANDLE_A}`, '/files/a/b')),
    ])
    assert.equal(counters.get('route_ledger.unaligned_prove_wire_route'), 1)
    assert.equal(ledger.unprovedLive2xxOps().length, 0)
  })
})
