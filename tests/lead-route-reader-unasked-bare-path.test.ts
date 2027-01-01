/**
 * A lead on a bare route nobody requested is never closed by what its prefixed twin answered (Rung 1, `$0`): the two may be
 * separate routes until the app says the bare one is none. The ledger and the board are the production ones.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import {
  parseVariantOperationKey,
  type CanonicalOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import { LeadRouteReader } from '../src/server/engine/coding-swarm/lead-route-reader.ts'
import { NO_CREDENTIAL } from '../src/server/core/coverage/surface-ledger-types.ts'
import { s0EpochOf } from '../src/server/core/ids/state-plane.ts'

const TARGET = 'http://app-a.test'
const ORIGIN = toCanonicalOrigin(TARGET)
const CANONICAL: SightingUniverse = { kind: 'canonical' }
const fork = (forkId: string): SightingUniverse => ({
  ...{ kind: 'fork', forkId },
  baselineEpoch: s0EpochOf('s0'),
})
const keyOf = (op: string): CanonicalOperationKey => parseVariantOperationKey(op) ?? assert.fail(op)

/** Source spells only the bare family; two of its admin twins were answered live. */
function adminTwins() {
  const ledger = new RunSurfaceLedger()
  const reader = new LeadRouteReader()
  reader.bind(ledger)
  let sent = 0
  const answer = (
    op: string,
    status: number,
    universe = CANONICAL,
    locationTemplate: string | null = null,
  ) => {
    const [method = '', path = ''] = op.split(' ')
    const out = ledger.recordExchange({
      ...{ origin: TARGET, method, path, status, universe, locationTemplate },
      ...{ exchangeId: `e${++sent}`, persona: 'olga', authenticated: true },
      ...{ credentialBearing: NO_CREDENTIAL, wireObservedServedIdParams: [], attestedOwners: [] },
      ...{ workerId: 'w1', roundId: 'r1', liveExemplar: null },
    })
    assert.equal(out.kind, 'recorded')
  }
  for (const path of ['/projects', '/teams']) {
    ledger.recordDiscovery({ source: 'source_attested', origin: TARGET, method: 'GET', path })
    answer(`GET /admin${path}`, 200)
  }
  const lead = (route: string) => ({ origin: null, route: keyOf(route), oracle: null, input: null })
  const on = (op: string) => ({ origin: ORIGIN, operationKey: keyOf(op) })
  return {
    answer,
    settles: (route = 'GET /users/:id', op = 'GET /admin/users/:id') => {
      const isOn = reader.isOnRoute(lead(route), on(op))
      const [as] = reader.asSentBy(lead(route), on(op))
      assert.equal(as?.route === keyOf(op), isOn, 'a proof and a refusal match alike')
      return isOn
    },
    mayContest: () => reader.mayBeOnRoute(lead('GET /users/:id'), on('GET /admin/users/:id')),
  }
}

describe('a lead on a bare route, and an answer on its prefixed twin', () => {
  it('is not settled while nobody asked for the bare route, though an anomaly there still contests it', () => {
    const h = adminTwins()
    h.answer('GET /admin/users/7', 403)
    assert.equal(h.settles(), false)
    assert.equal(h.mayContest(), true)
  })

  it('is settled once one universe answered 404, or a redirect to the twin, on the bare route', () => {
    for (const [status, location] of [
      [404, null],
      [302, '/admin/users/:id'],
    ] as const) {
      const h = adminTwins()
      h.answer('GET /admin/users/7', 403)
      h.answer('GET /users/7', status, CANONICAL, location)
      assert.equal(h.settles(), true, String(status))
    }
  })

  it('takes no 404 of another universe, an unattested one, another method, or beside a served collection', () => {
    const cases: [string, (h: ReturnType<typeof adminTwins>) => void][] = [
      ['another fork', h => h.answer('GET /users/7', 404, fork('f2'))],
      ['unattested', h => h.answer('GET /users/7', 404, { kind: 'unattested' })],
      ['another method', h => h.answer('DELETE /users/7', 404)],
      [
        'a hidden record',
        h => {
          h.answer('GET /users/7', 404)
          h.answer('GET /users', 200)
        },
      ],
      [
        'a redirect to another mount',
        h => h.answer('GET /users/7', 302, CANONICAL, '/en/users/:id'),
      ],
    ]
    for (const [name, record] of cases) {
      const h = adminTwins()
      h.answer('GET /admin/users/7', 403)
      record(h)
      for (const route of ['GET /users/:id', 'GET /users/:userId'])
        assert.equal(h.settles(route), false, `${name}: ${route}`)
    }
  })

  it('pairs the two answers of one lab fork', () => {
    const h = adminTwins()
    h.answer('GET /admin/users/7', 403, fork('f1'))
    h.answer('GET /users/7', 404, fork('f1'))
    assert.equal(h.settles(), true)
  })
})
