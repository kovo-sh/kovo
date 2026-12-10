/**
 * Wave #9 Lane A: kind-scoped entity-id disambiguation in witness replay (`entity_slot_ambiguous`).
 *
 * Per-table auto-increment primary keys collide across entity kinds (every table starts at `1`), so a flat
 * `recorded -> fresh` id map cannot rebind a dual-kind URL (`/boards/1/reports/1`). The hermetic loopback app below
 * gives every table its own sequence and stride; each vulnerable trace confirms through the UNTOUCHED kernel, the clean
 * twin (tenant-enforcing) rejects (0 FP), non-entity small-int scalars (`?page=1`, `?with_ids=1`, `priority: 1`) ride
 * verbatim, and a genuine same-kind collision still fails closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  compileVariant,
  decodeTemplate,
  type CompiledRequestTemplate,
} from '../src/server/protocol/request-compiler.ts'
import {
  createKindIdRegistry,
  learnKindIds,
  slotAmbiguity,
} from '../src/server/verify/compiler/trace-witness-kind-idmap.ts'
import { jsonLeaves } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { idRebindings } from '../src/server/verify/compiler/trace-witness-replayer.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// ---- Pure resolver units (decoded templates + recorded/fresh response leaves) ----

const ORIGIN = 'http://wire.local'
const tplOf = (method: string, path: string, body?: unknown): CompiledRequestTemplate =>
  decodeTemplate({
    origin: ORIGIN,
    method,
    path,
    headers: body === undefined ? {} : { 'content-type': 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
const leaves = (v: unknown) => jsonLeaves(JSON.stringify(v)).leaves

function freshState() {
  return {
    kindIds: createKindIdRegistry(),
    idMap: new Map<string, string>(),
    idPaths: new Map<string, string>(),
    ambiguous: new Map<string, string[]>(),
    pinned: new Set<string>(),
  }
}

type State = ReturnType<typeof freshState>
const learn = (s: State, tpl: CompiledRequestTemplate, rec: unknown, fresh: unknown, pin = '') =>
  learnKindIds(s, leaves(rec), leaves(fresh), tpl, pin)

function chainState(): State {
  const s = freshState()
  learn(s, tplOf('POST', '/api/boards', { title: 'x' }), { id: 1, team: 1 }, { id: 2, team: 1 })
  learn(
    s,
    tplOf('POST', '/api/boards/1/cards', { title: 'x' }),
    { id: 1, board: 1, inner_id: 1 },
    { id: 5, board: 2, inner_id: 2 },
  )
  learn(
    s,
    tplOf('POST', '/api/cards/1/notes', { title: 'x' }),
    { id: 1, card: 1, priority: 1 },
    { id: 7, card: 5, priority: 1 },
  )
  return s
}

test('PATCH /cards/1 rebinds path + body FK by kind; identity-observed and unrelated small ints stay verbatim', () => {
  const s = chainState()
  assert.equal(s.ambiguous.has('1'), true, 'fixture: flat map sees the cross-kind collision')
  const patch = tplOf('PATCH', '/api/cards/1', { board: 1, team: 1, priority: 1, title: 'x' })
  assert.equal(slotAmbiguity(patch, s), null)
  const compiled = compileVariant(patch, idRebindings(patch, s.idMap, [], s))
  assert.ok(compiled.ok, JSON.stringify(compiled))
  assert.equal(compiled.request.path, '/api/cards/5')
  assert.deepEqual(JSON.parse(compiled.request.body!), {
    board: 2,
    team: 1,
    priority: 1,
    title: 'x',
  })
  for (const [path, want] of [
    ['/api/notes/1', '/api/notes/7'],
    ['/api/boards/1', '/api/boards/2'],
    ['/api/cards/1/notes?page=1', '/api/cards/5/notes?page=1'],
  ] as const) {
    const tpl = tplOf(path === '/api/cards/1/notes?page=1' ? 'GET' : 'DELETE', path)
    assert.equal(slotAmbiguity(tpl, s), null, path)
    const c = compileVariant(tpl, idRebindings(tpl, s.idMap, [], s))
    assert.ok(c.ok && c.request.path === want, `${path} -> ${c.ok ? c.request.path : 'error'}`)
  }
})

test('genuine same-kind collision fails closed (entity_slot_ambiguous) until entitySlot pins it', () => {
  const s = freshState()
  const create = tplOf('POST', '/api/boards', { title: 'x' })
  learn(s, create, { id: 1 }, { id: 2 })
  learn(s, create, { id: 1 }, { id: 3 })
  const ingest = tplOf('POST', '/api/boards/1/ingest', { title: 'x' })
  const amb = slotAmbiguity(ingest, s)
  assert.ok(amb && amb.failureCode === 'entity_slot_ambiguous', JSON.stringify(amb))
  assert.ok(amb.detail.includes('board entity slots'), amb.detail)
  const pinned = freshState()
  learn(pinned, create, { id: 1 }, { id: 2 })
  learn(pinned, create, { id: 1 }, { id: 3 }, '/id')
  assert.equal(slotAmbiguity(ingest, pinned), null)
  const c = compileVariant(ingest, idRebindings(ingest, pinned.idMap, [], pinned))
  assert.ok(c.ok && c.request.path === '/api/boards/3/ingest')
})

test('unrecognized cross-kind alias on an entity-ref path segment still fails closed', () => {
  const s = freshState()
  learn(s, tplOf('POST', '/api/folders', { name: 'x' }), { folderId: 1002 }, { folderId: 1003 })
  learn(
    s,
    tplOf('POST', '/api/folders/1002/docs', { title: 'x' }),
    { id: 1002, folderId: 1002 },
    { id: 1004, folderId: 1003 },
  )
  const amb = slotAmbiguity(tplOf('GET', '/api/folder-docs/1002'), s)
  assert.ok(amb && amb.failureCode === 'entity_slot_ambiguous', JSON.stringify(amb))
  assert.ok(amb.detail.includes('/folderId') && amb.detail.includes('/id'), amb.detail)
  const docs = tplOf('GET', '/api/folders/1002/docs')
  const c = compileVariant(docs, idRebindings(docs, s.idMap, [], s))
  assert.ok(
    c.ok && c.request.path === '/api/folders/1003/docs',
    'kind-matched folder segment rebinds',
  )
})

test('without a kind scope idRebindings keeps the flat legacy projection', () => {
  const tpl = tplOf('GET', '/api/items/abc123/parts?page=abc123')
  const b = idRebindings(tpl, new Map([['abc123', 'abc999']]))
  assert.deepEqual(
    b.map(x => x.slotPath),
    ['path.2', 'query.page'],
  )
})
