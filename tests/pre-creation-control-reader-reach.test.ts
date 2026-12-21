/**
 * pmr-b6023a74a3bd / pmr-d687b2ab95c7: each body read takes a fixed reach set by what a hit does.
 * - The exported binding reader `entryRefsEntity` reads the WHOLE body. Its hits veto
 *   (`isBoundReadbackDelta` via `isReadbackBoundToTarget`) or bind, so no depth / element / 64 KiB cut may read a
 *   reference as absent.
 * - The `clock_first` shadow (`findEntityCreationExchange`) also reads whole. A deep earlier mention of the id proves
 *   the entity pre-existed, so a later write is never credited as its creation (`isReadbackOfNewlyCreatedEntity`).
 * - Only evidence that discharges the pre-creation veto (shadows, sightings, the `entityRefs` sighting gate) is held
 *   to the kernel-owned bar registered in `run-safety-budgets.ts` (depth 5, 64 array elements, 64 KiB token window).
 *   Past the bar the veto stays (fail closed).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  isReadbackBoundToTarget,
  isReadbackOfNewlyCreatedEntity,
} from '../src/server/kernel/invariants/crypto-forgery.ts'
import { entityRefs } from '../src/server/kernel/support/pre-creation-control.ts'
import {
  entryRefsEntity,
  findEntityCreationExchange,
  isPreCreationNonexistenceControl,
} from '../src/server/v8-oracle-families.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

/** The registered pre-creation veto admissibility bar (`run-safety-budgets.ts`, pmr-b6023a74a3bd block). */
const BAR = { depth: 5, arrayElements: 64, tokenScanChars: 65_536 } as const
const ORIGIN = 'https://api.example.test'
const ID = 'itm_70913'
const ex = (id: string, seq: number, step: Partial<HydratableEntry['step']>): HydratableEntry => ({
  exchangeId: id,
  origin: ORIGIN,
  seq,
  timestampMs: 1000 + seq,
  step: { arm: 'probe', method: 'GET', status: 200, actor: { handle: 'member_a' }, ...step },
})
/** `leaf` nested `levels` objects deep (`{ data: { data: ... } }`). */
const nest = (levels: number, leaf: unknown): unknown => {
  let v = leaf
  for (let i = 0; i < levels; i++) v = { data: v }
  return v
}
/** `n` rows with `ID` at row `idx`. */
const rows = (n: number, idx: number) =>
  Array.from({ length: n }, (_, i) => ({ id: i === idx ? ID : `itm_${10000 + i}` }))
const feed = (seq: number, json: unknown) => ex('feed', seq, { pathAndQuery: '/api/v1/feed', json })
const tokenFeed = (seq: number, body: string) =>
  ex('feed', seq, { pathAndQuery: '/api/v1/feed', json: undefined, body })
const pastTokenWindow = `${'x '.repeat(BAR.tokenScanChars)} ${ID}`

// Deep / wide / past-token-window shapes far beyond the bar; the whole-reach readers must see all of them.
const BEYOND_BAR: ReadonlyArray<readonly [string, HydratableEntry]> = [
  ['depth 40', feed(1, nest(40, { id: ID }))],
  ['row 5000', feed(1, rows(5001, 5000))],
  ['past the token window', tokenFeed(1, pastTokenWindow)],
]

test('the exported binding reader reads the whole body: no depth, element, or token-window cut reads as absent', () => {
  for (const [label, rb] of BEYOND_BAR) {
    assert.equal(entryRefsEntity(rb, ID), true, `entryRefsEntity ${label}`)
  }
})

test('entityRefs (the isCleanDeniedControl sighting gate) admits only veto-bar evidence', () => {
  assert.equal(entityRefs(feed(1, nest(BAR.depth, ID)), ID), true)
  for (const [label, rb] of BEYOND_BAR) assert.equal(entityRefs(rb, ID), false, label)
})

test('isBoundReadbackDelta veto edge: a same-actor sibling write whose id sits deep / past row 64 still binds the readback', () => {
  const sibling = ex('sib', 2, {
    method: 'POST',
    pathAndQuery: '/api/v1/items',
    status: 201,
    json: { id: ID },
  })
  const write = { ...sibling, entityId: ID }
  for (const json of [nest(BAR.depth + 2, { id: ID }), rows(100, BAR.arrayElements + 6)])
    assert.equal(isReadbackBoundToTarget(feed(3, json), write), true)
})

test('clock_first shadow: a deep earlier mention means a later write is never the creation, nor a newly created readback', () => {
  const create = ex('create', 2, {
    method: 'POST',
    pathAndQuery: '/api/v1/items',
    status: 201,
    json: { id: ID },
  })
  const target = { ...create, entityId: ID }
  const rb = ex('rb', 3, { pathAndQuery: `/api/v1/items/${ID}`, json: { id: ID } })
  for (const [label, prior] of BEYOND_BAR) {
    const all = [prior, target, rb]
    assert.equal(findEntityCreationExchange(ID, all, ORIGIN), null, label)
    const byId = new Map(all.map(e => [e.exchangeId, e]))
    assert.equal(isReadbackOfNewlyCreatedEntity(rb, target, byId), false, label)
  }
  // Clean twin: with no earlier mention the target is the creation and its readback is credited.
  const byId = new Map([target, rb].map(e => [e.exchangeId, e]))
  assert.equal(findEntityCreationExchange(ID, [target, rb], ORIGIN)?.exchangeId, 'create')
  assert.equal(isReadbackOfNewlyCreatedEntity(rb, target, byId), true)
})

test('clock_first shadow fails closed: an untimed creation is never credited after an earlier mention (any reach)', () => {
  const mk = (id: string, seq: number) =>
    ex(id, seq, { method: 'POST', pathAndQuery: '/api/v1/items', status: 201, json: { id: ID } })
  const untimed = { ...mk('untimed', 3), timestampMs: undefined, entityId: ID }
  const rb = ex('rb', 4, { pathAndQuery: `/api/v1/items/${ID}`, json: { id: ID } })
  for (const [label, prior] of [['shallow', feed(1, { id: ID })] as const, ...BEYOND_BAR]) {
    const all = [prior, mk('timed', 2), untimed, rb]
    assert.equal(findEntityCreationExchange(ID, all, ORIGIN), null, label)
    const byId = new Map(all.map(e => [e.exchangeId, e]))
    assert.equal(isReadbackOfNewlyCreatedEntity(rb, untimed, byId), false, label)
  }
  // Clean twin: with nothing referencing the id ahead of it the scan reaches the untimed creation and credits it.
  const byId = new Map([[untimed.exchangeId, untimed]])
  assert.equal(findEntityCreationExchange(ID, [untimed], ORIGIN)?.exchangeId, 'untimed')
  assert.equal(isReadbackOfNewlyCreatedEntity(rb, untimed, byId), true)
})

const ctl404 = (seq: number) =>
  ex('ctl', seq, {
    arm: 'control',
    status: 404,
    pathAndQuery: `/api/v1/items/${ID}`,
    json: { error: 'not_found' },
  })
const import201 = (seq: number) =>
  ex('import', seq, {
    method: 'POST',
    status: 201,
    pathAndQuery: '/api/v1/items/import',
    json: { id: ID },
  })
const isPre = (entries: HydratableEntry[], requireSighting = false) =>
  isPreCreationNonexistenceControl(
    entries.find(e => e.exchangeId === 'ctl')!,
    ID,
    entries,
    requireSighting,
  )

test('veto shadows are held to the registered bar: admissible at the bar, never past it (fail closed)', () => {
  assert.equal(isPre([feed(1, nest(BAR.depth, ID)), ctl404(2), import201(3)]), false)
  assert.equal(isPre([feed(1, nest(BAR.depth + 1, ID)), ctl404(2), import201(3)]), true)
  assert.equal(isPre([feed(1, rows(100, BAR.arrayElements - 1)), ctl404(2), import201(3)]), false)
  assert.equal(isPre([feed(1, rows(100, BAR.arrayElements)), ctl404(2), import201(3)]), true)
  assert.equal(isPre([tokenFeed(1, pastTokenWindow), ctl404(2), import201(3)]), true)
})

test('veto sightings are held to the registered bar: a sighting past it never discharges the veto', () => {
  assert.equal(isPre([feed(1, nest(BAR.depth, ID)), ctl404(2)], true), false)
  for (const [label, prior] of BEYOND_BAR)
    assert.equal(isPre([prior, ctl404(2)], true), true, label)
})
