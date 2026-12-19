/**
 * QA 9f2b16c94 n11 (`checkPriorIssuedLoginToken`, encoding variant): the prior-issued-token reject matched only the
 * as-written token. A token escaped it when issued JSON-escaped (`\/`) or percent-encoded in a `Set-Cookie`, or when
 * sent percent-encoded inside its carrier or as the secret of a Basic credential. Ordinary authentication then
 * confirmed as an auth bypass. Each now rejects. Clean twins: an unissued token passes, a JSON-escaped echo of the
 * prior request's own value is never issuance, and a real Basic user name beside a forged secret stays a bypass.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const ROUTE = '/api/files/report'
const ISSUED = 'tok/issued+7f3a9c2e51d84b60'
const UNISSUED = 'tok/unissued+0b6d4e1f9a27c385'
const PRIOR_ISSUED = /credential issued by a prior 2xx login/

const ex = (
  id: string,
  status: number | null,
  more: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange => ({
  id,
  method: 'GET',
  route: ROUTE,
  pathAndQuery: ROUTE,
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  status,
  requestHeaders: { accept: 'application/json' },
  body: status === 200 ? '{"file":{"name":"report.pdf","size":2048}}' : '{"error":"unauthorized"}',
  ...more,
})
const loginWith = (more: Partial<ControlLegitimacyExchange>) =>
  ex('login', 200, {
    method: 'POST',
    route: '/api/login',
    pathAndQuery: '/api/login',
    requestHeaders: { 'content-type': 'application/json' },
    requestJson: { username: 'alice' },
    ...more,
  })
const jsonEscapedLogin = loginWith({
  body: `{"token":"${ISSUED.replace('/', '\\/').replace('+', '\\u002b')}"}`,
})
const control = ex('ctl', 401)
const run = (login: ControlLegitimacyExchange, probe: ControlLegitimacyExchange) =>
  assertLegitimateControl({ spec, control, probe, allEntries: [login, control, probe] })
const replay = (token: string) =>
  ex('prb', 200, { pathAndQuery: `${ROUTE}?token=${encodeURIComponent(token)}` })
const rejects = (login: ControlLegitimacyExchange, probe: ControlLegitimacyExchange) => {
  const res = run(login, probe)
  assert.equal(res.ok, false)
  assert.match(res.reason, PRIOR_ISSUED)
}

test('a token issued JSON-escaped rejects when replayed as written (unissued twin passes)', () => {
  rejects(jsonEscapedLogin, replay(ISSUED))
  assert.equal(run(jsonEscapedLogin, replay(UNISSUED)).ok, true)
})

test('a token issued percent-encoded in Set-Cookie rejects when replayed decoded', () => {
  const login = loginWith({
    body: '{"ok":true}',
    responseHeaders: { 'set-cookie': `sid=${encodeURIComponent(ISSUED)}; Path=/` },
  })
  rejects(login, replay(ISSUED))
  assert.equal(run(login, replay(UNISSUED)).ok, true)
})

test('a token replayed percent-encoded inside its carrier rejects', () => {
  const login = loginWith({ body: JSON.stringify({ token: ISSUED }) })
  rejects(login, replay(encodeURIComponent(ISSUED)))
})

test('a token replayed as a Basic secret rejects; a real user name with a forged secret stays a bypass', () => {
  const login = loginWith({
    body: JSON.stringify({ token: ISSUED, user: 'alice.owner@example.test' }),
  })
  const basic = (pair: string) =>
    ex('prb', 200, {
      requestHeaders: {
        accept: 'application/json',
        authorization: `Basic ${Buffer.from(pair).toString('base64')}`,
      },
    })
  rejects(login, basic(`alice:${ISSUED}`))
  const forged = run(login, basic(`alice.owner@example.test:${UNISSUED}`))
  assert.doesNotMatch(forged.reason ?? '', PRIOR_ISSUED)
})

test('a JSON-escaped echo of the prior request own value is never issuance', () => {
  const echo = ex('search', 200, {
    pathAndQuery: `/api/search?q=${ISSUED}`,
    body: `{"q":"${ISSUED.replace('/', '\\/')}"}`,
  })
  assert.equal(run(echo, replay(ISSUED)).ok, true)
})

test('R3-05 review: unencoded plus in query or form body rejects (unissued twin passes)', () => {
  const login = loginWith({ body: JSON.stringify({ token: ISSUED }) })
  const queryPlus = ex('prb', 200, { pathAndQuery: `${ROUTE}?token=tok%2Fissued+7f3a9c2e51d84b60` })
  rejects(login, queryPlus)
  assert.equal(
    run(login, ex('prb', 200, { pathAndQuery: `${ROUTE}?token=tok%2Funissued+0b6d4e1f9a27c385` }))
      .ok,
    true,
  )
  const formPost = (id: string, status: number, body?: string) =>
    ex(id, status, {
      method: 'POST',
      requestHeaders: {
        accept: 'application/json',
        ...(body ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
      },
      ...(body ? { requestBody: body } : {}),
    })
  const res = assertLegitimateControl({
    spec,
    control: formPost('ctl', 401),
    probe: formPost('prb', 200, `token=${ISSUED}`),
    allEntries: [login, formPost('ctl', 401), formPost('prb', 200, `token=${ISSUED}`)],
  })
  assert.equal(res.ok, false)
  assert.match(res.reason, PRIOR_ISSUED)
})

test('R3-05 review: JSON backslash/quote leaves and composed JSON+percent escapes reject (echo twin passes)', () => {
  const bsToken = 'tok\\issued+7f3a9c2e51d84b60'
  const bsLogin = loginWith({ body: `{"token":"tok\\\\issued+7f3a9c2e51d84b60"}` })
  rejects(bsLogin, replay(bsToken))
  const bsEcho = ex('search', 200, {
    method: 'POST',
    pathAndQuery: '/api/search',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: `{"q":"tok\\\\issued+7f3a9c2e51d84b60"}`,
    body: `{"q":"tok\\\\issued+7f3a9c2e51d84b60"}`,
  })
  assert.equal(run(bsEcho, replay(bsToken)).ok, true)

  const composedLogin = loginWith({ body: `{"token":"tok\\u00252Fissued+7f3a9c2e51d84b60"}` })
  rejects(composedLogin, replay(ISSUED))
})

test('R3-05 review: double percent-encoding on issuance or probe carrier rejects', () => {
  const nestedRedirectLogin = loginWith({
    body: '{"redirect":"/auth/done?next=%2Ffiles%3Ftoken%3Dtok%252Fissued%252B7f3a9c2e51d84b60"}',
  })
  rejects(nestedRedirectLogin, replay(ISSUED))

  const plainLogin = loginWith({ body: JSON.stringify({ token: ISSUED }) })
  const dblHeader = ex('prb', 200, {
    requestHeaders: {
      accept: 'application/json',
      'x-relay-token': 'tok%252Fissued%252B7f3a9c2e51d84b60',
    },
  })
  rejects(plainLogin, dblHeader)
})

test('R3-05 review: percent-encoded scheme separator, leading whitespace, and Basic percent-encoded secret reject', () => {
  const plainLogin = loginWith({ body: JSON.stringify({ token: ISSUED }) })
  rejects(
    plainLogin,
    ex('prb', 200, {
      requestHeaders: {
        accept: 'application/json',
        'x-relay-token': `Bearer%20${encodeURIComponent(ISSUED)}`,
      },
    }),
  )
  rejects(
    plainLogin,
    ex('prb', 200, { pathAndQuery: `${ROUTE}?auth=%20Bearer%20${encodeURIComponent(ISSUED)}` }),
  )
  rejects(
    plainLogin,
    ex('prb', 200, {
      requestHeaders: {
        accept: 'application/json',
        'x-relay-auth': `Basic%20${Buffer.from(`alice:${encodeURIComponent(ISSUED)}`).toString('base64')}`,
      },
    }),
  )
})
