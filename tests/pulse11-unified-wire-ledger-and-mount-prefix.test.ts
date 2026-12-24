/**
 * PULSE11-P0 Stream 3 (Rung 1, hermetic, `$0`, < 5s), over the REAL `SwarmRouteLedger`:
 *
 *   (a) `recordHop` sights a prove round's tapped hops (a `GET / -> 302 -> GET /signin -> 200` redirect chain
 *       included) as plain sightings: the anonymous redirect-followed `200` surfaces in `unprovedLive2xxOps`, while only
 *       the settled target operation is retired (never the incidental hops);
 *   (b) `inferDominantMountPrefix`: one strictly dominant prefix with >= 2 matches, `null` on a tie, on a single
 *       match, and when a declared-spec route itself spells the prefix;
 *   (c) unprobed declared-spec routes are listed under the inferred live mount, deduplicated against the mounted wire
 *       spelling of the same operation, in `unprobedRoutes` and `unprobedWriteRoutes`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { unprobedWriteRoutesOf } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { inferDominantMountPrefix } from '../src/server/engine/coding-swarm/route-mount-prefix.ts'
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

const MAP = new Set([
  'GET /api/v1/items',
  'GET /api/v1/items/{id}',
  'DELETE /api/v1/items/{id}',
  'GET /api/v1/users',
  'POST /api/v1/users',
])

describe('inferDominantMountPrefix', () => {
  test('a single prefix explaining several distinct mounted shapes wins', () => {
    const mounted = ['GET /ctx/api/v1/items', 'GET /ctx/api/v1/items/{id}', 'GET /ctx/api/v1/users']
    assert.equal(inferDominantMountPrefix(mounted, MAP), '/ctx')
  })

  test('two corroborating matches are a mount; a single match is null', () => {
    const two = ['GET /ctx/api/v1/items', 'GET /ctx/api/v1/users']
    assert.equal(inferDominantMountPrefix(two, MAP), '/ctx')
    assert.equal(inferDominantMountPrefix(two.slice(0, 1), MAP), null)
  })

  test('a tie between two prefixes is null', () => {
    const mounted = [
      'GET /ctx/api/v1/items',
      'GET /ctx/api/v1/items/{id}',
      'GET /ctx/api/v1/users',
      'GET /alt/api/v1/items',
      'GET /alt/api/v1/items/{id}',
      'GET /alt/api/v1/users',
    ]
    assert.equal(inferDominantMountPrefix(mounted, MAP), null)
  })

  test('a prefix a declared-spec route spells itself is null', () => {
    const map = new Set([...MAP, 'GET /ctx/health'])
    const mounted = ['GET /ctx/api/v1/items', 'GET /ctx/api/v1/items/{id}', 'GET /ctx/api/v1/users']
    assert.equal(inferDominantMountPrefix(mounted, map), null)
  })
})

describe('declared-spec routes are projected onto the inferred live mount', () => {
  const thrash = { untouchedDirs: [], thrashRoutes: [] }

  test('unprobedRoutes / unprobedWriteRoutes list each operation once, under the mount', () => {
    const { ledger } = ledgerOf()
    ledger.seedDeclaredRoutes([...MAP].map(op => route(...(op.split(' ') as [string, string]))))
    // The wire / served spelling under `/ctx`: three mounted read operations (one of them duplicating a declared route).
    foldWireIndex(ledger, [
      'GET /ctx/api/v1/items',
      'GET /ctx/api/v1/items/1',
      'GET /ctx/api/v1/users',
    ])
    const coverage = ledger.coverage()
    assert.deepEqual([...coverage.unprobedRoutes].sort(), [
      'DELETE /ctx/api/v1/items/{id}',
      'GET /ctx/api/v1/items',
      'GET /ctx/api/v1/items/{id}',
      'GET /ctx/api/v1/users',
      'POST /ctx/api/v1/users',
    ])
    assert.equal(
      coverage.unprobedRoutes.some(op => op.includes(' /api/')),
      false,
      'no unmounted duplicate',
    )
    assert.deepEqual(unprobedWriteRoutesOf({ ...coverage, ...thrash }).sort(), [
      'DELETE /ctx/api/v1/items/{id}',
      'POST /ctx/api/v1/users',
    ])
  })

  test('no dominant mount: declared-spec spellings pass through unchanged', () => {
    const { ledger } = ledgerOf()
    ledger.seedDeclaredRoutes([...MAP].map(op => route(...(op.split(' ') as [string, string]))))
    foldWireIndex(ledger, ['GET /ctx/api/v1/items'])
    const { unprobedRoutes } = ledger.coverage()
    assert.ok(unprobedRoutes.includes('POST /api/v1/users'))
    assert.ok(unprobedRoutes.includes('GET /ctx/api/v1/items'))
    assert.ok(unprobedRoutes.includes('GET /api/v1/items'))
  })

  test('a mounted explored route covers its live sibling projection', () => {
    const { ledger } = ledgerOf()
    ledger.seedDeclaredRoutes([...MAP].map(op => route(...(op.split(' ') as [string, string]))))
    foldWireIndex(ledger, ['GET /ctx/api/v1/items', 'GET /ctx/api/v1/users'])
    ledger.recordHop(hop('x1', 'alice', 'GET', '/ctx/api/v1/items/9', 200))
    const coverage = ledger.coverage()
    assert.deepEqual([...coverage.unprobedRoutes].sort(), [
      'DELETE /ctx/api/v1/items/{id}',
      'GET /ctx/api/v1/items',
      'GET /ctx/api/v1/users',
      'POST /ctx/api/v1/users',
    ])
    const gap = coverage.routeStrataGaps.find(g => g.kind === 'no_write_sibling')
    assert.deepEqual(gap, {
      kind: 'no_write_sibling',
      op: 'GET /ctx/api/v1/items/:id',
      liveExemplar: '/ctx/api/v1/items/9',
      unsentWriteSiblings: ['DELETE /ctx/api/v1/items/{id}'],
      sentAs: [],
    })
  })
})
