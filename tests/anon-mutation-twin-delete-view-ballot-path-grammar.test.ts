// @kernel
/**
 * c60-632c12cb46: the `existing_entity_anon_mutation` twin-delete view ballot (rule d) counts every spelling of the
 * entity's read as a touch. A stray read of the entity spelled with a query suffix, a trailing or doubled slash, or a
 * percent-escaped handle (one view-limited / read-once consumption the twin never mirrored) used to slip past the
 * raw-`pathAndQuery` template, so an unauthenticated queued no-op DELETE confirmed. Each spelling now rejects
 * `twin_views_trail_entity`; a served undecodable path may be a write (FP-22: `control_state_stale`, led or not); a
 * twin view spelled differently from the twin's after-read never counts as a view; and the same stray read led by one
 * more exact twin view still confirms.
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

const NOTE = '/api/notes/n-1'
const TWIN = '/api/notes/n-0'
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  ...(who === null ? {} : { cookie: `sid=${who}` }),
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
const read = (who: string | null, status: number, body: unknown, path = NOTE): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...res(status, body),
})
const DENIED = { error: 'denied' }
const SERVED = { id: 'n-1', code: '0' }
const TWIN_VIEW = read('owner', 200, { id: 'n-0', code: '0' }, TWIN)
/** A served no-op DELETE: its queue worker enforces authz, so the entity outlives it until a read consumes it. */
const QUEUED: Raw = {
  method: 'DELETE',
  pathAndQuery: NOTE,
  requestHeaders: plane(null),
  ...res(202, { status: 'queued' }),
}

/**
 * ex-1 twin create, ex-2 create, then a twin view before each entity exchange (ex-4 anon read, ex-6 outsider read,
 * ex-8 owner read), then `tail` (stray exchanges), the queued DELETE, the owner `404`, and the twin after-read.
 */
function remove(tail: readonly Raw[]): Request {
  const raws = [
    create('n-0'),
    create('n-1'),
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
const rejects = (req: Request, reason: string): void => {
  const r = kernel.evaluateCausalProof(req)
  assert.equal(r.ok, false, 'a queued no-op DELETE beside an uncounted entity read never confirms')
  assert.ok(why(r).endsWith(reason), why(r))
}
const confirms = (req: Request): void => {
  const r = kernel.evaluateCausalProof(req)
  assert.equal(r.ok, true, why(r))
}

/** Stray reads of the entity, each a non-canonical spelling of its owner read. */
const SPELLINGS: Readonly<Record<string, string>> = {
  query_suffix: `${NOTE}?view=1`,
  trailing_slash: `${NOTE}/`,
  double_slash: '/api//notes/n-1',
  percent_escaped_handle: '/api/notes/n%2D1',
}

describe('existing_entity_anon_mutation twin delete: the view ballot counts every spelling of the entity read', () => {
  test('the baseline queued DELETE with one exact twin view before each entity read confirms', () => {
    confirms(remove([]))
  })
  for (const [name, path] of Object.entries(SPELLINGS)) {
    test(`a stray ${name} entity read the twin never mirrored counts as a touch and rejects`, () => {
      rejects(remove([read('owner', 200, SERVED, path)]), 'twin_views_trail_entity')
      rejects(remove([read(null, 401, DENIED, path)]), 'twin_views_trail_entity')
    })
    test(`a stray ${name} entity read led by one more exact twin view still confirms`, () => {
      confirms(remove([TWIN_VIEW, read('owner', 200, SERVED, path)]))
    })
  }
  test('a served undecodable stray path (malformed escape) is never proven a read, so no twin view restores it', () => {
    const stray = read('owner', 200, SERVED, '/api/notes/n%ZZ1')
    rejects(remove([stray]), 'control_state_stale')
    rejects(remove([TWIN_VIEW, stray]), 'control_state_stale')
  })
  test('a twin view spelled differently from the twin after-read never counts as a view', () => {
    for (const path of [`${TWIN}?preview=1`, `${TWIN}/`, '/api/notes/n%2D0']) {
      const preview = read('owner', 200, { id: 'n-0', code: '0' }, path)
      rejects(remove([preview, read('owner', 200, SERVED)]), 'twin_views_trail_entity')
    }
  })
})
