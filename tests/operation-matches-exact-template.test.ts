/**
 * `PUT /path/:id` and `PUT /path/batch` are two routes: a verdict, a refusal or a confirmation on one never acquits,
 * closes or retires the other. The same template, and a request's path no more literal route claims, still match.
 * Drives the real board, lead reader, surface ledger and prove disposition.
 */
import { decisiveOn } from './helpers/attested-operation.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { SurfaceDiscoverySource } from '../src/server/core/coverage/surface-ledger-types.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { LeadRouteReader } from '../src/server/engine/coding-swarm/lead-route-reader.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { operationMatchesLeadRoute } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const A = 'http://app-a.test'
const ORIGIN = toCanonicalOrigin(A)!
const ITEM = 'PUT /path/:id'
const BATCH = 'PUT /path/batch'

const matches = (route: string, key: string) =>
  operationMatchesLeadRoute({ origin: null, route }, { origin: null, operationKey: key })

/** A reader over the routes `source` names, and the leads posted beside them. */
function readerOf(
  declared: readonly string[],
  leads: readonly string[] = [],
  source: SurfaceDiscoverySource = 'source_attested',
) {
  const ledger = new RunSurfaceLedger()
  const reader = new LeadRouteReader()
  reader.bind(ledger)
  const declare = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    assert.equal(ledger.recordDiscovery({ source, origin: A, method, path }).kind, 'recorded')
  }
  declared.forEach(declare)
  const place = (op: string) => ({ origin: null, route: operationKey(op) })
  for (const op of leads) reader.board(place(op))
  const sentTo = (op: string) => ({ origin: ORIGIN, operationKey: operationKey(op) })
  return {
    declare,
    /** Whether a request settles a lead: as a wire row or a sealed effect, and as a confirmation. */
    settles: (lead: string, sent: string): boolean => {
      const onRoute = reader.isOnRoute(place(lead), sentTo(sent))
      const spelled = reader.asSentBy({ ...place(lead), oracle: 'bola' }, sentTo(sent))
      const confirmed = spelled.some(
        on =>
          on.route !== null && operationMatchesLeadRoute({ ...on, route: on.route }, sentTo(sent)),
      )
      assert.equal(confirmed, onRoute, `${lead} <- ${sent}`)
      return onRoute
    },
  }
}

describe('two templates are one route only when they are equal', () => {
  it('never reads one template as a wildcard over the other, either way round', () => {
    for (const [a, b] of [
      [ITEM, BATCH],
      ['PUT /path/{itemId}', BATCH],
      ['GET /orgs/:org/members', 'GET /orgs/:org/:section'],
    ] as const)
      for (const [x, y] of [
        [a, b],
        [b, a],
      ] as const)
        assert.equal(matches(x, y), false, `${x} <- ${y}`)
  })

  it('takes the same template however its parameter is spelled, and an id-shaped value', () => {
    for (const [x, y] of [
      [ITEM, ITEM],
      [BATCH, BATCH],
      ['PUT /path/{itemId}', ITEM],
      [ITEM, 'PUT /path/42'],
      ['PUT /path/42', ITEM],
      [ITEM, 'PUT /path/usr_123'],
      ['PUT /path/usr_123', ITEM],
    ] as const)
      assert.equal(matches(x, y), true, `${x} <- ${y}`)
    assert.equal(matches('PUT /path/usr_123', 'PUT /path/usr_456'), false, 'two objects')
  })
})

describe('a lead on a parameter route, read against the declared routes', () => {
  it('a sibling literal route never settles it, nor it the sibling', () => {
    for (const r of [
      readerOf([ITEM, BATCH]),
      readerOf([ITEM], [ITEM, BATCH]),
      readerOf([]),
      readerOf([], [ITEM]),
      readerOf([ITEM], [], 'wire_index'),
    ]) {
      assert.equal(r.settles(ITEM, BATCH), false)
      assert.equal(r.settles(BATCH, ITEM), false)
      assert.equal(r.settles(ITEM, 'PUT /path/42'), true)
      assert.equal(r.settles(BATCH, BATCH), true)
    }
  })

  it('a value no shape tells from a word is its own while no other route claims it', () => {
    for (const source of ['source_attested', 'served_spec'] as const) {
      const r = readerOf([ITEM], [ITEM], source)
      assert.equal(r.settles(ITEM, 'PUT /path/my-page'), true)
      assert.equal(r.settles(ITEM, BATCH), true, 'nobody declared it yet')
      r.declare(BATCH)
      assert.equal(r.settles(ITEM, BATCH), false)
      assert.equal(r.settles(ITEM, 'PUT /path/my-page'), true)
      assert.equal(r.settles(ITEM, 'DELETE /path/my-page'), false)
    }
  })

  it('a catch-all yields to the more literal route beneath it', () => {
    const r = readerOf(['GET /auth/[...rest]', 'GET /auth/session'])
    assert.equal(r.settles('GET /auth/[...rest]', 'GET /auth/callback/saml'), true)
    assert.equal(r.settles('GET /auth/[...rest]', 'GET /auth/session'), false)
  })
})

describe('the board', () => {
  it('a confirmation settles the lead on its own route, never the one beside it', () => {
    const { board } = factBoundBoard()
    const ledger = new RunSurfaceLedger()
    board.leads.bindDeclaredVariants(ledger)
    // Only a lead names the batch route: nothing declares it.
    ledger.recordDiscovery({
      source: 'source_attested',
      origin: A,
      method: 'PUT',
      path: '/path/:id',
    })
    for (const op of [ITEM, BATCH])
      board.postLead(
        'w1',
        'src',
        `any member writes ${op}`,
        { kind: 'model_authored' },
        {
          ...{ origin: null, route: operationKey(op), oracle: 'bola' },
        },
      )
    const states = () => board.leads.rows().map(r => r.state.kind)
    const confirm = (op: string) =>
      board.markConfirmed({
        ...{ kind: 'floor', workerId: 'w2', oracle: 'bola', receiptId: `receipt ${op}` },
        ...{ operationKey: operationKey(op), origin: ORIGIN },
      })
    confirm(BATCH)
    assert.deepEqual(states(), ['open', 'settled_confirmed'])
    confirm('PUT /path/my-page')
    assert.deepEqual(states(), ['settled_confirmed', 'settled_confirmed'])
  })
})

describe('an enforced control needs a refusal on its own route', () => {
  const denied = (opId: string, wireRoute: string) =>
    proveDispositionOf(
      { oracle: 'cross_tenant_write' },
      {
        ...decisiveOn(opId, 'ben'),
        confirmed: false,
        reasonCode: 'probe_not_2xx',
        timeline: [
          {
            exchangeId: 't1',
            persona: 'ben',
            method: 'PUT',
            path: wireRoute,
            wireRoute,
            status: 403,
          },
        ],
      },
    )

  it('a 403 on the sibling route judges nobody', () => {
    assert.equal(denied(ITEM, '/path/batch').kind, 'kernel_open')
    assert.equal(denied(BATCH, '/path/42').kind, 'kernel_open')
  })

  it('a 403 on the route itself judges its actor', () => {
    for (const d of [denied(ITEM, '/path/42'), denied(BATCH, '/path/batch')]) {
      assert.equal(d.kind, 'not_applicable')
      assert.deepEqual(d.scope, { kind: 'actor', persona: 'ben' })
    }
  })
})
