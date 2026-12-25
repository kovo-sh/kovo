/**
 * PULSE11-P0 Stream 3 (Rung 1, hermetic, `$0`, < 5s), over the REAL `RunSurfaceAdapter`:
 *
 *   (a) `recordHop` sights a prove round's tapped hops (a `GET / -> 302 -> GET /signin -> 200` redirect chain
 *       included) as plain sightings, one per distinct answer;
 *   (b) declared-spec routes stay spelled as the spec spells them, whatever mount the wire shows: the live paths and each
 *       route's origin carry the facts a reader joins them with.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { RouteHop } from '../src/server/engine/coding-swarm/swarm-hop-tap.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { tappedHop } from './helpers/route-hops.ts'
import {
  discoveredOps,
  discoveredRoutes,
  liveRoutes,
  sentRoutes,
} from './helpers/route-coverage.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const route = (method: string, pathTemplate: string) => ({ method, pathTemplate })

function ledgerOf() {
  const counters = new Map<string, number>()
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: 'http://app-a.test',
    counter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    personas: [
      { id: 'anon', authenticated: false },
      { id: 'alice', authenticated: true },
      { id: 'bob', authenticated: true },
    ],
    onAnomaly: () => {},
  })
  return { ledger, counters }
}

/** Seed the browser wire-index spellings of `ops` (`METHOD /path`) as discovered, never explored. */
function foldWireIndex(ledger: RunSurfaceAdapter, ops: readonly string[]): void {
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
  ledger.foldWireIndex(file)
}

const hop = (
  exchangeId: string,
  persona: string,
  method: string,
  path: string,
  status: number,
): RouteHop => tappedHop({ exchangeId, persona, method, url: `http://app-a.test${path}`, status })

describe('recordHop: prove hops are sightings, never settlements', () => {
  test('every hop of a redirect chain is listed with the answer it drew', () => {
    const { ledger } = ledgerOf()
    ledger.recordHop(hop('x1', 'anon', 'GET', '/', 302))
    ledger.recordHop(hop('x2', 'anon', 'GET', '/signin', 200))
    assert.deepEqual(liveRoutes(ledger), [
      { op: 'GET /', statuses: [302], liveExemplar: null },
      { op: 'GET /signin', statuses: [200], liveExemplar: '/signin' },
    ])
  })

  test('a repeated hop adds no second sighting', () => {
    const { ledger } = ledgerOf()
    ledger.recordHop(hop('x1', 'anon', 'GET', '/signin', 200))
    ledger.recordHop(hop('x2', 'anon', 'GET', '/signin', 200))
    const signin = sentRoutes(ledger).find(r => r.op === 'GET /signin')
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

const MAPPED = MAP.map(op => op.replace('{id}', ':id'))

describe('declared-spec routes keep their own path beside the live mount', () => {
  const seeded = () => {
    const h = ledgerOf()
    h.ledger.seedDeclaredRoutes(MAP.map(op => route(...(op.split(' ') as [string, string]))))
    return h
  }

  test('mounted browser frames never rewrite or absorb a declared route', () => {
    const { ledger } = seeded()
    const wire = ['GET /ctx/api/v1/items', 'GET /ctx/api/v1/items/:id', 'GET /ctx/api/v1/users']
    foldWireIndex(ledger, wire)
    assert.deepEqual(discoveredRoutes(ledger), [
      ...MAPPED.map(op => ({ op, sources: ['declared_spec'] })),
      ...wire.map(op => ({ op, sources: ['wire_index'] })),
    ])
  })

  test('a live mounted read is listed with its concrete path', () => {
    const { ledger } = seeded()
    ledger.recordHop(hop('x1', 'alice', 'GET', '/ctx/api/v1/items/9', 200))
    assert.deepEqual(discoveredOps(ledger), MAPPED)
    assert.deepEqual(liveRoutes(ledger), [
      { op: 'GET /ctx/api/v1/items/:id', statuses: [200], liveExemplar: '/ctx/api/v1/items/9' },
    ])
  })
})
