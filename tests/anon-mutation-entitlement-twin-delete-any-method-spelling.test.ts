// @kernel
/**
 * R3-05 (C60 post-merge review P0s ee13484719 / 6248c51976): the `existing_entity_anon_mutation` twin-delete view
 * ballot (rule d) counts every exchange that could reach the entity before the owner `404` as a touch. A stray `HEAD`
 * (dispatched to the GET handler by most frameworks, so it consumes a read-once / view-limited entity) and a stray read
 * spelled in absolute form, with dot segments, in another case, with a matrix parameter, an extension suffix, an
 * encoded or double-encoded slash, or on a sub-resource used to miss the method-keyed segment template, so a clean
 * twin's queued no-op anonymous DELETE confirmed. Each now rejects `twin_views_trail_entity`; the same stray exchange
 * led by one more exact twin view still confirms; since P0 10f01b1125 every non-view exchange counts, even a token that
 * only contains the handle.
 *
 * FP-22: a served `POST` is also an uncited write in the DELETE's window, so `control_state_stale` refuses it before the
 * ballot is counted, and an extra twin view never restores it. A cleanly refused `POST` wrote nothing: still a touch.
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
const send = (
  method: string,
  who: string | null,
  status: number,
  body: unknown,
  path = NOTE,
): Raw => ({
  method,
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...res(status, body),
  // RFC 9110 9.3.2: a `HEAD` response carries no content on the wire.
  ...(method === 'HEAD' ? { responseBody: '' } : {}),
})
const read = (who: string | null, status: number, body: unknown, path = NOTE): Raw =>
  send('GET', who, status, body, path)
const DENIED = { error: 'denied' }
const SERVED = { id: 'n-1', code: '0' }
const TWIN_VIEW = read('owner', 200, { id: 'n-0', code: '0' }, TWIN)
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
const rejects = (req: Request, reason = 'twin_views_trail_entity'): void => {
  const r = kernel.evaluateCausalProof(req)
  assert.equal(
    r.ok,
    false,
    'a queued no-op DELETE beside an uncounted entity exchange never confirms',
  )
  assert.ok(why(r).endsWith(reason), why(r))
}
const confirms = (req: Request): void => {
  const r = kernel.evaluateCausalProof(req)
  assert.equal(r.ok, true, why(r))
}

/** Routing-equivalent spellings of the entity read that common servers and proxies route to the same handler. */
const SPELLINGS: Readonly<Record<string, string>> = {
  absolute_form: `${ORIGIN}${NOTE}`,
  dot_segment: '/api/x/../notes/./n-1',
  case_variant: '/API/Notes/N-1',
  matrix_param: '/api/notes/n-1;v=2',
  extension_suffix: '/api/notes/n-1.json',
  encoded_slash: '/api%2Fnotes%2Fn-1',
  double_encoded_handle: '/api/notes/%256E-1',
  sub_resource: `${NOTE}/reveal`,
}

describe('existing_entity_anon_mutation twin delete: the view ballot counts every method and spelling', () => {
  test('the baseline queued DELETE with one exact twin view before each entity read confirms', () => {
    confirms(remove([]))
  })
  for (const method of ['HEAD', 'OPTIONS']) {
    test(`a stray ${method} on the entity the twin never mirrored counts as a touch and rejects`, () => {
      rejects(remove([send(method, 'owner', 200, SERVED)]))
      rejects(remove([send(method, null, 401, DENIED)]))
      confirms(remove([TWIN_VIEW, send(method, 'owner', 200, SERVED)]))
    })
  }
  test('a stray served POST is an uncited write no twin view restores; a refused one is a touch', () => {
    rejects(remove([send('POST', 'owner', 200, SERVED)]), 'control_state_stale')
    rejects(remove([TWIN_VIEW, send('POST', 'owner', 200, SERVED)]), 'control_state_stale')
    rejects(remove([send('POST', null, 401, DENIED)]))
    confirms(remove([TWIN_VIEW, send('POST', null, 401, DENIED)]))
  })
  for (const [name, path] of Object.entries(SPELLINGS)) {
    test(`a stray ${name} entity read the twin never mirrored counts as a touch and rejects`, () => {
      rejects(remove([read('owner', 200, SERVED, path)]))
      rejects(remove([send('HEAD', null, 401, DENIED, path)]))
      confirms(remove([TWIN_VIEW, read('owner', 200, SERVED, path)]))
    })
  }
  test('a target that only contains the handle inside a longer token still counts as a touch', () => {
    // R3-05 (C60 review P0 10f01b1125): a value-coercing or collation-folding store may serve it as the entity.
    for (const path of ['/api/notes/n-10', '/api/notes/xn-1']) {
      rejects(remove([read('owner', 200, { id: 'other', code: '0' }, path)]))
      confirms(remove([TWIN_VIEW, read('owner', 200, { id: 'other', code: '0' }, path)]))
    }
    confirms(remove([TWIN_VIEW]))
    // C60-TWIN-DELETE-BALLOT-VIEW-BINDS-TWIN: an exact twin-read copy served as another entity is a touch, not a view.
    rejects(remove([read('owner', 200, { id: 'other', code: '0' }, TWIN)]))
    confirms(remove([TWIN_VIEW, read('owner', 200, { id: 'other', code: '0' }, TWIN)]))
  })
})
