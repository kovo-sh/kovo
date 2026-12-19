// @kernel
/**
 * R3-05 (C60 post-merge review P0 1c7c2c85af): the `existing_entity_anon_mutation` twin-delete view ballot (rule d)
 * counted every exact copy of the twin's after-read served `2xx` as a twin view without checking that its response
 * binds the twin handle. When the twin after-read itself carries an alias carrier (a header picking the newest note),
 * its earlier exact copies were served as the entity (the newest note until it is gone) and consumed a read-once
 * entity, yet counted as twin views, so a clean twin's queued no-op anonymous DELETE confirmed. A view now
 * also binds the twin handle in its response; an exact copy served as another entity is a touch.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Request = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>

const NOTE = '/api/notes/abc'
const TWIN = '/api/notes/xyz'
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const SERVED = { id: 'abc', code: '0' }
const TWIN_SERVED = { id: 'xyz', code: '0' }
const DENIED = { error: 'denied' }

const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
interface Carrier {
  readonly headers: Record<string, string>
  readonly body?: string
}
const PLAIN: Carrier = { headers: {} }
const read = (
  who: string | null,
  status: number,
  body: unknown,
  path = NOTE,
  carrier: Carrier = PLAIN,
): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: {
    accept: 'application/json',
    ...(who === null ? {} : { cookie: `sid=${who}` }),
    ...carrier.headers,
  },
  ...(carrier.body === undefined ? {} : { requestBody: carrier.body }),
  ...res(status, body),
})
const create = (id: string): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes',
  requestHeaders: {
    accept: 'application/json',
    cookie: 'sid=owner',
    'content-type': 'application/json',
  },
  requestBody: '{"code":"0"}',
  ...res(201, { id, code: '0' }),
})
/** A served no-op DELETE: its queue worker enforces authz, so the entity outlives it until a read consumes it. */
const QUEUED: Raw = {
  method: 'DELETE',
  pathAndQuery: NOTE,
  requestHeaders: { accept: 'application/json' },
  ...res(202, { s: 'queued' }),
}

/**
 * ex-1 twin create, ex-2 create, a twin-target read (`carrier`) before each entity read served `early`, the DELETE,
 * the owner `404`, then the same twin-target read served as the twin (every entity read carries `carrier` too).
 */
function remove(carrier: Carrier, early: unknown): Request {
  const view = read('owner', 200, early, TWIN, carrier)
  const raws = [
    create('xyz'),
    create('abc'),
    view,
    read(null, 401, DENIED, NOTE, carrier),
    view,
    read('outsider', 403, DENIED, NOTE, carrier),
    view,
    read('owner', 200, SERVED, NOTE, carrier),
    QUEUED,
    read('owner', 404, { error: 'not found' }, NOTE, carrier),
    read('owner', 200, TWIN_SERVED, TWIN, carrier),
  ]
  const ledger = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  return {
    family: 'missing_authentication',
    ledger,
    premises: [],
    probe: 'ex-9',
    control: { kind: 'anon_read_denied', anonRead: 'ex-4', outsiderRead: 'ex-6' },
    mutation: {
      kind: 'delete',
      create: 'ex-2',
      entityPath: ENTITY,
      ownerBefore: 'ex-8',
      ownerAfter: 'ex-10',
      twinCreate: 'ex-1',
      twinAfter: 'ex-11',
      otherWrites: [],
    },
  }
}

const why = (r: CausalProofFacadeResult): string =>
  r.ok ? 'confirmed' : `${r.rejectCode}:${'reason' in r.unsat ? r.unsat.reason : r.unsat.code}`

/** A twin after-read whose alias header selects the newest note (the entity until it is gone). */
const HEADER_ALIAS: Carrier = { headers: { 'x-note-pick': 'newest' } }
/** The same alias in a JSON body on the GET (the entity slot binding already rejects it upstream). */
const BODY_ALIAS: Carrier = { headers: {}, body: '{"pick":"newest"}' }

describe('existing_entity_anon_mutation twin delete: a view binds the twin handle in its response', () => {
  test('exact plain twin views served as the twin confirm the queued DELETE (baseline)', () => {
    const r = kernel.evaluateCausalProof(remove(PLAIN, TWIN_SERVED))
    assert.equal(r.ok, true, why(r))
  })
  test('exact copies of an aliased twin after-read served as the entity are touches, not views', () => {
    const r = kernel.evaluateCausalProof(remove(HEADER_ALIAS, SERVED))
    assert.equal(r.ok, false, 'an alias view served as the entity never leads the ballot')
    assert.ok(why(r).endsWith('twin_views_trail_entity'), why(r))
  })
  test('the same aliased copies served as the twin still count as views', () => {
    const r = kernel.evaluateCausalProof(remove(HEADER_ALIAS, TWIN_SERVED))
    assert.equal(r.ok, true, why(r))
  })
  test('a JSON body alias served as the entity never confirms', () => {
    const r = kernel.evaluateCausalProof(remove(BODY_ALIAS, SERVED))
    assert.equal(r.ok, false, why(r))
  })
})

/**
 * R3-05 (C60 post-merge review P0 367a044450): binding the twin handle at the entity path is not enough. An exact copy
 * that binds the twin at `id` yet also embeds the entity's full representation beside it (an alias-selected sibling)
 * reached and consumed the entity, so it is a touch. A view now serves exactly the twin after-read's response, which
 * follows the owner's `404` (served with the entity gone).
 */
describe('existing_entity_anon_mutation twin delete: a view serves exactly the twin after-read response', () => {
  const EMBEDS_ENTITY = { ...TWIN_SERVED, newest: SERVED }
  test('aliased copies binding the twin but embedding the entity are touches, not views', () => {
    const r = kernel.evaluateCausalProof(remove(HEADER_ALIAS, EMBEDS_ENTITY))
    assert.equal(r.ok, false, 'a view that also served the entity never leads the ballot')
    assert.ok(why(r).endsWith('twin_views_trail_entity'), why(r))
  })
  test('plain copies binding the twin but embedding the entity are touches too', () => {
    const r = kernel.evaluateCausalProof(remove(PLAIN, EMBEDS_ENTITY))
    assert.ok(why(r).endsWith('twin_views_trail_entity'), why(r))
  })
  test('copies serving the twin response with keys reordered are touches (byte equality, fail closed)', () => {
    const r = kernel.evaluateCausalProof(remove(HEADER_ALIAS, { code: '0', id: 'xyz' }))
    assert.ok(why(r).endsWith('twin_views_trail_entity'), why(r))
  })
})

/**
 * R3-05 (C60 post-merge review P0 9b47774dc8): the view equality compared key-sorted canonical JSON over the
 * `JSON.parse` tree, so two distinct wire numbers past `Number.MAX_SAFE_INTEGER` (adjacent snowflake-scale sequence
 * values) folded into one double and an aliased copy embedding the entity's sequence number compared equal to the twin
 * after-read. A view now serves the twin after-read's exact wire body.
 */
describe('existing_entity_anon_mutation twin delete: view equality is lossless wire bytes', () => {
  /** Raw JSON bodies: the twin after-read and its aliased copies differ only in a digit past double precision. */
  const bigSeq = (seq: string): Raw => ({
    ...read('owner', 200, null, TWIN, HEADER_ALIAS),
    responseBody: `{"id":"xyz","code":"0","seq":${seq}}`,
  })
  function bigRemove(earlySeq: string): Request {
    const req = remove(HEADER_ALIAS, TWIN_SERVED)
    const ledger = req.ledger.map((x, i) => {
      if (i === 10) return { ...x, ...bigSeq('9007199254740993') }
      return i === 2 || i === 4 || i === 6 ? { ...x, ...bigSeq(earlySeq) } : x
    })
    return { ...req, ledger }
  }
  test('distinct wire numbers past MAX_SAFE_INTEGER are distinct responses (copies are touches)', () => {
    assert.equal(JSON.parse('9007199254740992'), JSON.parse('9007199254740993'), 'the folded pair')
    const r = kernel.evaluateCausalProof(bigRemove('9007199254740992'))
    assert.equal(
      r.ok,
      false,
      'a view whose wire body differs from the twin after-read never leads the ballot',
    )
    assert.ok(why(r).endsWith('twin_views_trail_entity'), why(r))
  })
  test('byte-identical big-number copies still count as views', () => {
    const r = kernel.evaluateCausalProof(bigRemove('9007199254740993'))
    assert.equal(r.ok, true, why(r))
  })
})
