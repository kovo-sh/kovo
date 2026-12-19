// @kernel
/**
 * R3-05 (C60 post-merge review P0s 10f01b1125 / 84b0ec708c / f63a1ae989): the `existing_entity_anon_mutation`
 * twin-delete view ballot (rule d) no longer decides a touch from how a request names the entity. A percent-encoded
 * UTF-8 accent- or fullwidth-variant of the handle (served as the entity by an accent- / width-insensitive collation),
 * a handle-less read whose routing header or JSON body names the entity, and a handle-less alias route resolving to the
 * newest entity each consumed a read-once entity the twin never mirrored, so a clean twin's queued no-op anonymous
 * DELETE confirmed. Every ledger exchange from the entity's create to the owner `404` that is not an exact copy of the
 * twin's after-read is now a touch; a twin-target read carrying another header or a body is no view.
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

const plane = (who: string | null, extra: Record<string, string> = {}): Record<string, string> => ({
  accept: 'application/json',
  ...(who === null ? {} : { cookie: `sid=${who}` }),
  ...extra,
})
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const create = (id: string): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: '{"code":"0"}',
  ...res(201, { id, code: '0' }),
})
const read = (
  who: string | null,
  status: number,
  body: unknown,
  path = NOTE,
  extra: Record<string, string> = {},
  requestBody?: string,
): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who, extra),
  ...(requestBody === undefined ? {} : { requestBody }),
  ...res(status, body),
})
const DENIED = { error: 'denied' }
const SERVED = { id: 'abc', code: '0' }
const TWIN_VIEW = read('owner', 200, { id: 'xyz', code: '0' }, TWIN)
/** A served no-op DELETE: its queue worker enforces authz, so the entity outlives it until a read consumes it. */
const QUEUED: Raw = {
  method: 'DELETE',
  pathAndQuery: NOTE,
  requestHeaders: plane(null),
  ...res(202, { s: 'queued' }),
}

/** ex-1 twin create, ex-2 create, a twin view before each entity read, `tail`, the DELETE, the owner `404`, twin read. */
function remove(tail: readonly Raw[]): Request {
  const raws = [
    create('xyz'),
    create('abc'),
    TWIN_VIEW,
    read(null, 401, DENIED),
    TWIN_VIEW,
    read('outsider', 403, DENIED),
    TWIN_VIEW,
    read('owner', 200, SERVED),
    ...tail,
    QUEUED,
    read('owner', 404, { error: 'not found' }),
    TWIN_VIEW,
  ]
  const ledger = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const id = (n: number): string => `ex-${n + tail.length}`
  return {
    family: 'missing_authentication',
    ledger,
    premises: [],
    probe: id(9),
    control: { kind: 'anon_read_denied', anonRead: 'ex-4', outsiderRead: 'ex-6' },
    mutation: {
      kind: 'delete',
      create: 'ex-2',
      entityPath: ENTITY,
      ownerBefore: 'ex-8',
      ownerAfter: id(10),
      twinCreate: 'ex-1',
      twinAfter: id(11),
      otherWrites: [],
    },
  }
}

const why = (r: CausalProofFacadeResult): string =>
  r.ok ? 'confirmed' : `${r.rejectCode}:${'reason' in r.unsat ? r.unsat.reason : r.unsat.code}`
const rejects = (req: Request): void => {
  const r = kernel.evaluateCausalProof(req)
  assert.equal(
    r.ok,
    false,
    'a queued no-op DELETE beside an unmirrored entity consumption never confirms',
  )
  assert.ok(why(r).endsWith('twin_views_trail_entity'), why(r))
}
const confirms = (req: Request): void => {
  const r = kernel.evaluateCausalProof(req)
  assert.equal(r.ok, true, why(r))
}

/** Stray reads that reach the entity without naming its handle as an ASCII token in the request target. */
const STRAY: Readonly<Record<string, Raw>> = {
  accent_variant_utf8: read('owner', 200, SERVED, '/api/notes/%C3%A0bc'),
  fullwidth_variant_utf8: read('owner', 200, SERVED, '/api/notes/%EF%BD%81%EF%BD%82%EF%BD%83'),
  routing_header: read('owner', 200, SERVED, '/api/notes', { 'x-original-url': NOTE }),
  id_header: read('owner', 200, SERVED, '/api/notes/current', { 'x-note-id': 'abc' }),
  json_body_on_get: read('owner', 200, SERVED, '/api/notes/view', {}, '{"id":"abc"}'),
  alias_route_newest: read('owner', 200, SERVED, '/api/notes/latest'),
}

describe('existing_entity_anon_mutation twin delete: a touch never depends on how the entity is named', () => {
  test('the baseline queued DELETE with one exact twin view before each entity read confirms', () => {
    confirms(remove([]))
  })
  for (const [name, stray] of Object.entries(STRAY)) {
    test(`an unmirrored ${name} read counts as a touch and rejects; led by a twin view it confirms`, () => {
      rejects(remove([stray]))
      confirms(remove([TWIN_VIEW, stray]))
    })
  }
  test('a twin-target read carrying another header or a body is no view', () => {
    const overridden = read('owner', 200, SERVED, TWIN, { 'x-original-url': NOTE })
    rejects(remove([overridden]))
    rejects(remove([read('owner', 200, SERVED, TWIN, {}, '{"id":"abc"}')]))
    rejects(remove([overridden, read('owner', 200, SERVED)]))
  })
})
