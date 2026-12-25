/**
 * L3 #1 (P0): an RSC `GET` (`RSC: 1`) is decoded by the REST codec, but its `200 text/x-component` body is a Flight
 * stream. The REST codec must route it through THE Flight classifier (`classifyNextActionResponse`) so in-band
 * `NEXT_HTTP_ERROR_FALLBACK;401|403` digests and login `NEXT_REDIRECT`s fail closed (`denied`), error / not-found /
 * truncated streams are `error`, and only a clean page is `ok` with data.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'
import type { DenialEvidence } from '../src/server/protocol/operation-types.ts'

const RSC_GET = Object.freeze({
  origin: 'https://app.example.test',
  method: 'GET',
  path: '/dashboard',
  headers: { RSC: '1' },
})
const FLIGHT = Object.freeze({ 'content-type': 'text/x-component' })

const PAGE = [
  '0:{"P":null,"b":"build","c":["",""],"f":[["$","$L1",null,{}]]}\n',
  '1:["$","section",null,{"title":"Projects","children":["$","$L2",null,{"rows":[{"id":"row_1","label":"Row one"}]}]}]\n',
  '2:I["chunk",[],"List"]\n',
].join('')

interface Fixture {
  readonly name: string
  readonly status: number
  readonly body: string
  readonly outcome: 'ok' | 'denied' | 'error'
  readonly denial?: DenialEvidence
}

const FIXTURES: readonly Fixture[] = [
  { name: 'clean page', status: 200, body: PAGE, outcome: 'ok' },
  {
    name: '403 fallback digest',
    status: 200,
    body: '0:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n',
    outcome: 'denied',
    denial: { kind: 'forbidden', basis: 'rsc_auth_denial', refusesLiveSession: false },
  },
  {
    name: '401 fallback digest',
    status: 200,
    body: '0:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;401"}\n',
    outcome: 'denied',
    denial: { kind: 'unauthenticated', basis: 'rsc_auth_denial', refusesLiveSession: false },
  },
  {
    name: 'login redirect digest',
    status: 200,
    body: '0:E{"digest":"NEXT_REDIRECT;replace;/login?next=%2Fdashboard;307;"}\n',
    outcome: 'denied',
    denial: { kind: 'unauthenticated', basis: 'auth_redirect' },
  },
  {
    name: 'denial row after page rows',
    status: 200,
    body: `${PAGE}3:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n`,
    outcome: 'denied',
    denial: { kind: 'forbidden', basis: 'rsc_auth_denial', refusesLiveSession: false },
  },
  {
    name: 'not-found digest',
    status: 200,
    body: '0:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;404"}\n',
    outcome: 'error',
  },
  {
    name: 'legacy not-found digest',
    status: 200,
    body: '0:E{"digest":"NEXT_NOT_FOUND"}\n',
    outcome: 'error',
  },
  {
    name: 'non-auth redirect digest',
    status: 200,
    body: '0:E{"digest":"NEXT_REDIRECT;replace;/projects;307;"}\n',
    outcome: 'error',
  },
  { name: 'truncated T chunk', status: 200, body: `${PAGE}3:T40,cut short`, outcome: 'error' },
  { name: 'bare error row', status: 200, body: `${PAGE}3:E\n`, outcome: 'error' },
  { name: 'empty 2xx body', status: 200, body: '', outcome: 'error' },
]

for (const fx of FIXTURES) {
  test(`RSC over REST: ${fx.name} -> ${fx.outcome}`, () => {
    const decoded = decodeProtocolResponse(RSC_GET, {
      status: fx.status,
      headers: FLIGHT,
      body: fx.body,
    })
    assert.equal(decoded.transport, 'rest')
    assert.equal(decoded.outcome, fx.outcome)
    assert.deepEqual(decoded.outcome === 'denied' ? decoded.denial : undefined, fx.denial)
    if (decoded.outcome !== 'ok') assert.equal(decoded.dataPayload, undefined)
  })
}

test('RSC over REST: the clean page carries its decoded payload; parameters on the media type are honored', () => {
  const decoded = decodeProtocolResponse(RSC_GET, {
    status: 200,
    headers: { 'Content-Type': 'text/x-component; charset=utf-8' },
    body: PAGE,
  })
  assert.deepEqual([decoded.outcome, decoded.hasSubstantiveData], ['ok', true])
  assert.ok(decoded.dataPayload !== undefined)
})

test('RSC over REST: non-2xx and non-Flight responses keep the REST status / envelope mapping', () => {
  const forbidden = decodeProtocolResponse(RSC_GET, { status: 403, headers: FLIGHT, body: PAGE })
  assert.ok(forbidden.outcome === 'denied')
  assert.deepEqual(forbidden.denial, { kind: 'forbidden', basis: 'http_status' })
  const redirect = decodeProtocolResponse(RSC_GET, {
    status: 307,
    headers: { location: '/login' },
    body: '',
  })
  assert.ok(redirect.outcome === 'denied')
  assert.deepEqual(redirect.denial, { kind: 'unauthenticated', basis: 'auth_redirect' })
  const json = decodeProtocolResponse(RSC_GET, {
    status: 200,
    headers: { 'content-type': 'application/json' },
    body: '{"id":"row_1","label":"Row one"}',
  })
  assert.deepEqual([json.outcome, json.hasSubstantiveData], ['ok', true])
})

test('RSC over REST: a Flight-typed 2xx whose body is JSON keeps REST envelope rules (denial never becomes partial-data error)', () => {
  const env = { error: 'FORBIDDEN', data: { id: 'row_1', label: 'Row one' } }
  const denied = decodeProtocolResponse(RSC_GET, {
    status: 200,
    headers: FLIGHT,
    body: JSON.stringify(env),
  })
  assert.equal(denied.outcome, 'denied')
  const jsonOnly = decodeProtocolResponse(RSC_GET, { status: 200, headers: FLIGHT, json: env })
  assert.equal(jsonOnly.outcome, 'denied')
})
