/**
 * PULSE11-P0 Stream 3 (Rung 1, hermetic, `$0`, < 5s), over the REAL `SwarmRouteLedger`:
 *
 *   (a) `recordHop` sights a prove round's tapped hops (a `GET / -> 302 -> GET /signin -> 200` redirect chain
 *       included) as plain sightings: the anonymous redirect-followed `200` surfaces in `unprovedLive2xxOps`, while only
 *       the settled target operation is retired (never the incidental hops);
 *   (b) unprobed declared-spec routes stay spelled as the spec spells them, whatever mount the wire shows: the live
 *       paths and the origin split carry the facts a reader joins them with.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { unprobedWriteRoutesOf } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import type { RouteHop } from '../src/server/engine/coding-swarm/swarm-hop-tap.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { tappedHop } from './helpers/route-hops.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const route = (method: string, pathTemplate: string) => ({ method, pathTemplate })

function ledgerOf() {
  const counters = new Map<string, number>()
  const ledger = new SwarmRouteLedger({
    target: 'http://app-a.test',
    counter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    personas: [
      { id: 'anon', authenticated: false, tenant: null, role: null },
      { id: 'alice', authenticated: true, tenant: 't1', role: 'member' },
      { id: 'bob', authenticated: true, tenant: 't2', role: 'member' },
    ],
    onAnomaly: () => {},
  })
  return { ledger, counters }
}

/** Seed the browser wire-index spellings of `ops` (`METHOD /path`) as discovered, never explored. */
function foldWireIndex(ledger: SwarmRouteLedger, ops: readonly string[]): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pulse11-'))
  dirs.push(dir)
  const file = join(dir, 'wire-index.jsonl')
  const lines = ops.map((op, i) => {
    const [method, path] = op.split(' ') as [string, string]
    return JSON.stringify({
      method,
      url: `http://app-a.test${path}`,
      persona: 'alice',
      status: 200,
      visit: 'v1',
      line: i + 1,
    })
  })
  writeFileSync(file, `${lines.join('\n')}\n`)
  ledger.foldRound({ workerId: 'root', roundId: 'r1', autoMatrix: [], wireIndexFile: file })
}

const hop = (
  exchangeId: string,
  persona: string,
  method: string,
  path: string,
  status: number,
): RouteHop => tappedHop({ exchangeId, persona, method, url: `http://app-a.test${path}`, status })

describe('recordHop: prove hops are sightings, never settlements', () => {
  test('a redirect-followed anonymous 200 surfaces; only the settled target retires', () => {
    const { ledger } = ledgerOf()
    const opId = 'GET /api/items/{id}'
    ledger.settleProve(
      proveDispositionOf(
        { oracle: 'cross_tenant_read', opId },
        { confirmed: false, reasonCode: 'enforced_control' },
      ),
    )
    for (const h of [
      hop('x1', 'anon', 'GET', '/', 302),
      hop('x2', 'anon', 'GET', '/signin', 200),
      hop('x3', 'alice', 'GET', '/api/items/7', 200),
      hop('x4', 'bob', 'GET', '/api/items/7', 200),
    ])
      ledger.recordHop(h)
    const live = ledger.unprovedLive2xxOps()
    const signin = live.find(r => r.op === 'GET /signin')
    assert.ok(signin, 'the redirect-followed 200 surfaces as an unproved live 2xx op')
    assert.deepEqual(signin.strata2xx, ['anonymous'])
    assert.match(signin.sightings[0] ?? '', /anon:unauth 200 root:prove-r1 ex=x2/)
    assert.equal(
      live.some(r => r.op === 'GET /'),
      false,
      'a 302 is never a 2xx sighting',
    )
    // The settled target (`not_applicable`) is retired; the incidental hops never are.
    assert.equal(
      live.some(r => r.op === 'GET /api/items/{id}'),
      false,
    )
    assert.ok(ledger.unprobedRouteFamilies().length > 0, 'incidental hops stay unprobed families')
  })

  test('a repeated hop adds no second sighting', () => {
    const { ledger } = ledgerOf()
    ledger.recordHop(hop('x1', 'anon', 'GET', '/signin', 200))
    ledger.recordHop(hop('x2', 'anon', 'GET', '/signin', 200))
    const signin = ledger.unprovedLive2xxOps().find(r => r.op === 'GET /signin')
    assert.equal(signin?.sightings.length, 1)
  })
})

const MAP = [
  'GET /api/v1/items',
  'GET /api/v1/items/{id}',
  'DELETE /api/v1/items/{id}',
  'GET /api/v1/users',
  'POST /api/v1/users',
]

describe('declared-spec routes stay verbatim beside the live mount', () => {
  const thrash = { untouchedDirs: [], thrashRoutes: [] }
  const seeded = () => {
    const h = ledgerOf()
    h.ledger.seedDeclaredRoutes(MAP.map(op => route(...(op.split(' ') as [string, string]))))
    return h
  }

  test('mounted browser frames never rewrite or absorb a declared route', () => {
    const { ledger } = seeded()
    const wire = [
      'GET /ctx/api/v1/items',
      'GET /ctx/api/v1/items/:id',
      'GET /ctx/api/v1/users',
    ]
    foldWireIndex(ledger, wire)
    const coverage = ledger.coverage()
    assert.deepEqual(coverage.unprobedRoutes, [...MAP, ...wire])
    assert.deepEqual(coverage.unprobedRoutesByOrigin, { declared_spec: MAP, wire_index: wire })
    assert.deepEqual(unprobedWriteRoutesOf({ ...coverage, ...thrash }).sort(), [
      'DELETE /api/v1/items/{id}',
      'POST /api/v1/users',
    ])
  })

  test('a live mounted read is listed with its concrete path and covers its own shape only', () => {
    const { ledger } = seeded()
    ledger.recordHop(hop('x1', 'alice', 'GET', '/ctx/api/v1/items/9', 200))
    const coverage = ledger.coverage()
    assert.deepEqual(coverage.unprobedRoutes, MAP)
    assert.deepEqual(coverage.liveRoutes, [
      { op: 'GET /ctx/api/v1/items/:id', statuses: [200], liveExemplar: '/ctx/api/v1/items/9' },
    ])
    assert.equal(
      coverage.routeStrataGaps.some(g => g.kind === 'no_write_sibling'),
      false,
      'the host claims no join between the two spellings',
    )
    assert.ok(
      coverage.routeStrataGaps.some(
        g => g.kind === 'observed_read_only_id_route' && g.op === 'GET /ctx/api/v1/items/:id',
      ),
      'the mounted read still surfaces as an id route no write was sent on',
    )
  })
})
