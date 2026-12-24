/**
 * C3 W1 (Rung 1, hermetic, `$0`, < 5s), over the REAL `SwarmRouteLedger` and hop tap: each discovered route carries one
 * origin, only the declared spec is the spec side of mount inference, a source-read route is never mount evidence, and a
 * source-read route the wire only answered `404` drains to `notFoundOnlyRoutes` unless its shape is live.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import {
  admitRoute,
  declaredShapesOf,
  mountEvidenceOf,
  specShapesOf,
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
function ledgerOf(declared: readonly string[], source: readonly string[]) {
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
  ledger.declareSource(rowsOf(source))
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

describe('origin precedence', () => {
  const ORDER: readonly DiscoveredRouteOrigin[] = [
    'declared_spec',
    'served_spec',
    'wire_index',
    'html_form',
    'source_attested',
  ]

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

  test('each derived set reads only its own origins', () => {
    const map = new Map(ORDER.map(origin => [`GET /${origin}`, origin] as const))
    assert.deepEqual([...declaredShapesOf(map)], ['GET /declared_spec'])
    assert.deepEqual([...specShapesOf(map)], ['GET /declared_spec', 'GET /served_spec'])
    assert.deepEqual(mountEvidenceOf(map), [
      'GET /served_spec',
      'GET /wire_index',
      'GET /html_form',
    ])
  })

  test('a route named twice is one discovered operation', () => {
    const { ledger, counters, unprobed } = ledgerOf(['GET /items'], ['GET /items', 'POST /items'])
    assert.equal(ledger.tally().discovered, 2)
    assert.equal(counters.get('route_ledger.source_routes_registered'), 2)
    assert.deepEqual(unprobed(), ['GET /items', 'POST /items'])
  })
})

describe('mount inference is isolated from source-read routes', () => {
  const API = ['GET /api/items', 'GET /api/users', 'DELETE /api/items/{id}']
  const MOUNTED = ['GET /ctx/api/items', 'GET /ctx/api/users']

  test('mounted source-read routes never project the declared spec; the same browser frames do', () => {
    const source = ledgerOf(API, MOUNTED)
    assert.deepEqual(source.unprobed(), [...API, ...MOUNTED])
    const browser = ledgerOf(API, [])
    browser.browse(MOUNTED)
    assert.deepEqual(browser.unprobed(), [...MOUNTED, 'DELETE /ctx/api/items/{id}'])
  })

  test('source-read routes are never the spec side: a mounted wire route is no evidence against them', () => {
    const { send, unprobed } = ledgerOf([], API)
    send('GET', '/ctx/api/items', 200)
    send('GET', '/ctx/api/users', 200)
    assert.deepEqual(unprobed(), API)
  })

  test('a dead source path the wire answered 404 is no mount evidence either', () => {
    const { send, unprobed, notFound } = ledgerOf(API, MOUNTED)
    send('GET', '/ctx/api/items', 404)
    send('GET', '/ctx/api/users', 404)
    assert.deepEqual(notFound(), MOUNTED)
    assert.ok(unprobed().includes('DELETE /api/items/{id}'), unprobed().join(', '))
  })
})

describe('404-only source-read routes drain', () => {
  const DOC = '/docs/{docId}'

  test('a route every persona drew 404 on moves to notFoundOnlyRoutes; an unsent one stays owed', () => {
    const { send, unprobed, notFound } = ledgerOf([], [`DELETE ${DOC}`, 'POST /ghost', 'PUT /new'])
    send('DELETE', '/docs/7', 404)
    send('DELETE', '/docs/7', 404, 'bob')
    send('POST', '/ghost', 404)
    assert.deepEqual(unprobed(), ['PUT /new'])
    assert.deepEqual(notFound(), ['DELETE /docs/:id', 'POST /ghost'])
  })

  test('a sibling method that answered anything but 404 keeps the write owed, whatever the order', () => {
    for (const status of [200, 302, 401, 403, 405, 500]) {
      const { send, unprobed } = ledgerOf([], [`DELETE ${DOC}`])
      send('DELETE', '/docs/7', 404)
      assert.deepEqual(unprobed(), [])
      send('GET', '/docs/1', status)
      assert.deepEqual(unprobed(), [`DELETE ${DOC}`], `GET answered ${status}`)
    }
  })

  test('a 404 sibling, or a live route on another shape, saves nothing', () => {
    const { send, unprobed } = ledgerOf([], [`DELETE ${DOC}`])
    send('DELETE', '/docs/7', 404)
    send('GET', '/docs/7', 404)
    send('GET', '/docs', 200)
    assert.deepEqual(unprobed(), [])
  })

  test('its own non-404 refusal keeps it owed', () => {
    const { send, unprobed } = ledgerOf([], [`DELETE ${DOC}`])
    send('DELETE', '/docs/7', 404)
    send('DELETE', '/docs/7', 403, 'bob')
    assert.deepEqual(unprobed(), [`DELETE ${DOC}`])
  })

  test('a declared or browser-observed route never drains, even under another placeholder name', () => {
    const declared = ledgerOf(['DELETE /docs/{id}'], [`DELETE ${DOC}`])
    declared.send('DELETE', '/docs/7', 404)
    assert.deepEqual(declared.unprobed(), ['DELETE /docs/{id}'])
    const browser = ledgerOf([], ['POST /search'])
    browser.browse(['POST /search'])
    browser.send('POST', '/search', 404)
    assert.deepEqual(browser.unprobed(), ['POST /search'])
  })
})
