/**
 * C3 W1 (Rung 1, hermetic, `$0`, < 5s), over the REAL `RunSurfaceAdapter` and hop tap: one row
 * per discovered operation lists everything that named it, a mount never re-keys one, and every source has a live production producer (pmr-32273f09af78; the producer of
 * `source_attested` is `kovo-board route`).
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import type { SurfaceDiscoverySource } from '../src/server/core/coverage/surface-ledger-types.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { discoveredRoutes, liveRoutes, sentRoutes } from './helpers/route-coverage.ts'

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
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    personas: [
      { id: 'alice', authenticated: true },
      { id: 'bob', authenticated: true },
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
    ledger.foldWireIndex(wireIndexFile)
  }
  return { ledger, counters, send, browse }
}

const SOURCES: readonly SurfaceDiscoverySource[] = [
  'declared_spec',
  'served_spec',
  'source_attested',
  'wire_index',
]

describe('everything that named an operation', () => {
  test('is listed on its one row, first-seen order', () => {
    const { ledger, browse } = ledgerOf(['GET /items/{itemId}'])
    browse(['GET /items/7', 'POST /items'])
    ledger.declareSource(rowsOf(['GET /items/:id']))
    assert.equal(ledger.tally().discovered, 2)
    assert.deepEqual(discoveredRoutes(ledger), [
      { op: 'GET /items/:id', sources: ['declared_spec', 'wire_index', 'source_attested'] },
      { op: 'POST /items', sources: ['wire_index'] },
    ])
  })
})

describe('spec and source spellings beside a live mount', () => {
  const API = ['GET /items', 'PATCH /items/:id']

  for (const source of ['declared_spec', 'source_attested'] as const)
    test(`${source} routes stay verbatim through live mounted traffic and a bare 404`, () => {
      const h = ledgerOf(source === 'declared_spec' ? API : [])
      if (source === 'source_attested') h.ledger.declareSource(rowsOf(API))
      h.browse(['GET /app-ctx/v2/items', 'GET /app-ctx/v2/users'])
      h.send('GET', '/app-ctx/v2/items', 200)
      h.send('GET', '/app-ctx/v2/items/7', 200)
      h.send('GET', '/items', 404)
      h.send('PATCH', '/items/7', 404)
      assert.deepEqual(
        discoveredRoutes(h.ledger)
          .filter(r => r.sources.includes(source))
          .map(r => r.op),
        API,
      )
      assert.deepEqual(
        sentRoutes(h.ledger)
          .filter(r => API.includes(r.op))
          .map(r => [r.op, r.sightings[0]?.status]),
        API.map(op => [op, 404]),
      )
      assert.deepEqual(
        liveRoutes(h.ledger).map(r => r.liveExemplar),
        ['/app-ctx/v2/items', '/app-ctx/v2/items/7'],
      )
    })
})

describe('every discovery source has a live production producer', () => {
  const SRC_ROOT = new URL('../src/', import.meta.url)
  const LEDGER = new URL('server/engine/coding-swarm/seam-surface-adapter.ts', SRC_ROOT)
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

  test('each source is recorded only inside members production code reaches', () => {
    const admitted = new Set<string>()
    for (const [owner, m] of members)
      for (const line of m.body) {
        const site = /this\.discover\(.*'(\w+)'\)/.exec(line)
        if (site === null) continue
        admitted.add(site[1]!)
        assert.ok(reached(owner), `${site[1]}: ${owner} has no production caller`)
      }
    assert.deepEqual([...admitted].sort(), [...SOURCES])
  })
})
