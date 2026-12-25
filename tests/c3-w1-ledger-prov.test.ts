/**
 * C3 W1 (Rung 1, hermetic, `$0`, < 5s), over the REAL `SwarmRouteLedger` and hop tap: each discovered route carries one
 * origin, only a spec says which writes a shape has, every unprobed route stays spelled as its origin spells it and stays
 * owed on a bare `404`, and every origin has a live production producer (pmr-32273f09af78; the producer of
 * `source_attested` is `kovo-board route`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import {
  admitRoute,
  specShapesOf,
  unprobedRoutesByOriginOf,
} from '../src/server/engine/coding-swarm/route-provenance.ts'
import {
  type DiscoveredRouteOrigin,
  SwarmRouteLedger,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { tappedHop } from './helpers/route-hops.ts'

const TARGET = 'http://app-a.test'
const dir = mkdtempSync(join(tmpdir(), 'kovo-ledger-prov-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const rowsOf = (ops: readonly string[]) =>
  ops.map(op => {
    const [method, pathTemplate] = op.split(' ') as [string, string]
    return { method, pathTemplate }
  })

let files = 0
function ledgerOf(declared: readonly string[]) {
  const counters = new Map<string, number>()
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    personas: [
      { id: 'alice', authenticated: true, tenant: 't1', role: 'member' },
      { id: 'bob', authenticated: true, tenant: 't2', role: 'member' },
    ],
    onAnomaly: () => {},
  })
  ledger.seedDeclaredRoutes(rowsOf(declared))
  let n = 0
  const send = (method: string, path: string, status: number, persona = 'alice') =>
    ledger.recordHop(
      tappedHop({ exchangeId: `x${++n}`, persona, method, url: `${TARGET}${path}`, status }),
    )
  const browse = (ops: readonly string[]) => {
    const wireIndexFile = join(dir, `wire-index-${++files}.jsonl`)
    const lines = rowsOf(ops).map(({ method, pathTemplate }, i) =>
      JSON.stringify({
        visit: 'visit-1',
        line: i + 1,
        method,
        url: `${TARGET}${pathTemplate}`,
        status: 200,
        persona: 'alice',
        operationKey: `http:${method} ${pathTemplate}`,
      }),
    )
    writeFileSync(wireIndexFile, `${lines.join('\n')}\n`)
    ledger.foldRound({ workerId: 'w1', roundId: 'r1', autoMatrix: [], wireIndexFile })
  }
  const unprobed = () => [...ledger.probeCoverage().unprobedRoutes]
  const notFound = () => ledger.probeCoverage().notFoundOnlyRoutes.map(r => r.op)
  return { ledger, counters, send, browse, unprobed, notFound }
}

const ORDER: readonly DiscoveredRouteOrigin[] = [
  'declared_spec',
  'served_spec',
  'wire_index',
  'html_form',
  'source_attested',
]
const ORIGINS: ReadonlySet<DiscoveredRouteOrigin> = new Set(ORDER)

describe('origin precedence', () => {
  test('the stronger origin wins in either arrival order and keeps the first-seen position', () => {
    for (const [i, strong] of ORDER.entries())
      for (const weak of ORDER.slice(i + 1))
        for (const arrival of [
          [strong, weak],
          [weak, strong],
        ] as const) {
          const map = new Map<string, DiscoveredRouteOrigin>()
          assert.equal(admitRoute(map, 'GET /a', arrival[0]), null)
          admitRoute(map, 'GET /b', 'wire_index')
          assert.equal(admitRoute(map, 'GET /a', arrival[1]), arrival[0])
          assert.equal(map.get('GET /a'), strong, arrival.join(' then '))
          assert.deepEqual([...map.keys()], ['GET /a', 'GET /b'])
        }
  })

  test('spec shapes and the unprobed split read each route under its own origin', () => {
    const map = new Map(ORDER.map(origin => [`GET /${origin}`, origin] as const))
    assert.deepEqual([...specShapesOf(map)], ['GET /declared_spec', 'GET /served_spec'])
    assert.deepEqual(
      unprobedRoutesByOriginOf([...map.keys()], map),
      Object.fromEntries(ORDER.map(origin => [origin, [`GET /${origin}`]])),
    )
    assert.deepEqual(unprobedRoutesByOriginOf([], map), {})
  })

  test('a route named twice is one discovered operation', () => {
    const { ledger, browse, unprobed } = ledgerOf(['GET /items'])
    browse(['GET /items', 'POST /items'])
    assert.equal(ledger.tally().discovered, 2)
    assert.deepEqual(unprobed(), ['GET /items', 'POST /items'])
  })
})

describe('spec and source spellings beside a live mount', () => {
  const API = ['GET /items', 'PATCH /items/:id']

  for (const origin of ['declared_spec', 'source_attested'] as const)
    test(`${origin} routes stay verbatim through live mounted traffic and a bare 404`, () => {
      const h = ledgerOf(origin === 'declared_spec' ? API : [])
      if (origin === 'source_attested') h.ledger.declareSource(rowsOf(API))
      h.browse(['GET /app-ctx/v2/items', 'GET /app-ctx/v2/users'])
      h.send('GET', '/app-ctx/v2/items', 200)
      h.send('GET', '/app-ctx/v2/items/7', 200)
      h.send('GET', '/items', 404)
      h.send('PATCH', '/items/7', 404)
      const cov = h.ledger.probeCoverage()
      assert.deepEqual(cov.unprobedRoutesByOrigin, {
        [origin]: API,
        wire_index: ['GET /app-ctx/v2/users'],
      })
      assert.deepEqual([...h.unprobed()].sort(), [...API, 'GET /app-ctx/v2/users'].sort())
      assert.deepEqual(h.notFound(), API)
      assert.deepEqual(
        cov.liveRoutes.map(r => r.liveExemplar),
        ['/app-ctx/v2/items', '/app-ctx/v2/items/7'],
      )
    })
})

describe('source-read routes on the wire', () => {
  test('a route answered only 404 stays owed and is a 404-only row too', () => {
    const { ledger, counters, send, unprobed, notFound } = ledgerOf([])
    ledger.declareSource(rowsOf(['POST /old/items', 'GET /items']))
    assert.equal(counters.get('route_ledger.source_routes_registered'), 2)
    send('POST', '/old/items', 404)
    assert.deepEqual(unprobed(), ['POST /old/items', 'GET /items'])
    assert.deepEqual(notFound(), ['POST /old/items'])
  })

  test('only a write a spec declares on a shape silences its read-only id row', () => {
    const readOnly = (h: ReturnType<typeof ledgerOf>) =>
      h.ledger.routeStrataGaps().some(g => g.kind === 'observed_read_only_id_route')
    const spec = ledgerOf(['PATCH /items/{id}'])
    spec.send('GET', '/items/7', 200)
    assert.equal(readOnly(spec), false)
    const source = ledgerOf([])
    source.ledger.declareSource(rowsOf(['PATCH /items/{id}']))
    source.send('GET', '/items/7', 200)
    assert.equal(readOnly(source), true)
  })
})

describe('every discovered-route origin has a live production producer', () => {
  const SRC_ROOT = new URL('../src/', import.meta.url)
  const LEDGER = new URL('server/engine/coding-swarm/swarm-route-ledger.ts', SRC_ROOT)
  const ledgerSrc = readFileSync(LEDGER, 'utf8')
  /** Every other production source file under `src/`. */
  const otherProd = readdirSync(SRC_ROOT, { recursive: true, encoding: 'utf8' })
    .filter(f => f.endsWith('.ts') && new URL(f, SRC_ROOT).href !== LEDGER.href)
    .map(f => readFileSync(new URL(f, SRC_ROOT), 'utf8'))
    .join('\n')

  /** Ledger class members by name: their body lines and whether they are private. */
  const members = new Map<string, { readonly isPrivate: boolean; readonly body: string[] }>()
  let current: { isPrivate: boolean; body: string[] } | null = null
  for (const line of ledgerSrc.split('\n')) {
    const head = /^  (private )?([A-Za-z]\w*)\(/.exec(line)
    if (head !== null)
      members.set(head[2]!, (current = { isPrivate: head[1] !== undefined, body: [] }))
    current?.body.push(line)
  }
  const ownerOf = (needle: string): string[] =>
    [...members].filter(([, m]) => m.body.some(l => l.includes(needle))).map(([name]) => name)
  /** Whether production code outside the ledger reaches `name`, directly or through the members calling it. */
  const reached = (name: string, seen = new Set<string>()): boolean => {
    if (seen.has(name)) return false
    seen.add(name)
    const m = members.get(name)
    if (m !== undefined && !m.isPrivate && otherProd.includes(`.${name}(`)) return true
    return ownerOf(`this.${name}(`).some(caller => reached(caller, seen))
  }

  test('declareSource is reached from production code outside the ledger', () => {
    assert.equal(members.get('declareSource')?.isPrivate, false)
    assert.ok(reached('declareSource'))
  })

  test('each origin is admitted only inside members production code reaches', () => {
    const admitted = new Set<string>()
    for (const [owner, m] of members)
      for (const line of m.body) {
        const site = /admitRoute\(.*'(\w+)'\)/.exec(line)
        if (site === null) continue
        admitted.add(site[1]!)
        assert.ok(reached(owner), `${site[1]}: ${owner} has no production caller`)
      }
    assert.deepEqual([...admitted].sort(), [...ORIGINS].sort())
  })
})
