/**
 * systemic-aab8558b1b: the prior-issued-token veto of `auth_bypass` read only 2xx exchanges, so a token a login issued
 * in a `3xx` `Location` confirmed as a bypass when the probe replayed it. A redirect now issues credentials too, matched
 * as whole delimited values. TP twins: an unissued token, an unrelated redirect, an echo and a 4xx/5xx prior confirm.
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
const ENC = encodeURIComponent(ISSUED)

const ex = (
  id: string,
  status: number,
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
const login = (
  status: number,
  responseHeaders: Record<string, string>,
  more: Partial<ControlLegitimacyExchange> = {},
) =>
  ex('login', status, {
    method: 'POST',
    route: '/login',
    pathAndQuery: '/login',
    requestHeaders: { 'content-type': 'application/json' },
    requestJson: { username: 'alice' },
    responseHeaders,
    body: '',
    ...more,
  })
const control = ex('ctl', 401)
const replay = (token: string) =>
  ex('prb', 200, { pathAndQuery: `${ROUTE}?token=${encodeURIComponent(token)}` })
const withHeader = (name: string, value: string) =>
  ex('prb', 200, { requestHeaders: { accept: 'application/json', [name]: value } })
const run = (prior: ControlLegitimacyExchange, probe: ControlLegitimacyExchange) =>
  assertLegitimateControl({ spec, control, probe, allEntries: [prior, control, probe] })
const rejects = (prior: ControlLegitimacyExchange, probe: ControlLegitimacyExchange) => {
  const res = run(prior, probe)
  assert.equal(res.ok, false)
  assert.match(res.reason, /credential issued by a prior 3xx login/)
}
const confirms = (prior: ControlLegitimacyExchange, probe: ControlLegitimacyExchange) => {
  const res = run(prior, probe)
  assert.equal(res.ok, true, res.ok ? '' : res.reason)
}

for (const status of [301, 302, 303, 307, 308]) {
  test(`FP: a live token issued in a ${status} Location query rejects when replayed`, () => {
    rejects(login(status, { location: `/auth/done?token=${ENC}&lang=en` }), replay(ISSUED))
  })
}

test('FP: a token issued in any Location value position rejects', () => {
  const opaque = 'issued-7f3a9c2e51d84b60'
  for (const location of [
    `https://app-a.example.test/cb#access_token=${opaque}&token_type=bearer`,
    `https://app-a.example.test/magic/${opaque}`,
    `/magic/${opaque}/finish`,
    `/auth/done?next=${encodeURIComponent(`https://app-a.example.test/files?token=${opaque}`)}`,
  ]) {
    rejects(login(302, { Location: location }), replay(opaque))
  }
})

test('FP: a redirect-issued token pasted into a header rejects', () => {
  const prior = login(302, { location: `/auth/done?token=${ENC}` })
  rejects(prior, withHeader('x-relay-token', `Bearer ${ISSUED}`))
})

test('FP: a token a redirect issues in Set-Cookie, a token header or its JSON body rejects', () => {
  rejects(login(302, { location: '/', 'set-cookie': `sid=${ENC}; Path=/` }), replay(ISSUED))
  rejects(login(302, { location: '/', 'x-relay-token': ISSUED }), replay(ISSUED))
  rejects(
    login(303, { location: '/' }, { body: JSON.stringify({ token: ISSUED }) }),
    replay(ISSUED),
  )
})

test('TP: a token no prior 2xx or 3xx exchange issued still confirms', () => {
  confirms(login(302, { location: `/auth/done?token=${ENC}` }), replay(UNISSUED))
  confirms(login(200, {}, { body: JSON.stringify({ token: ISSUED }) }), replay(UNISSUED))
})

test('TP: an unrelated redirect Location still confirms', () => {
  confirms(login(302, { location: '/dashboard?lang=en' }), replay(UNISSUED))
  // The forged value is only part of a longer redirect value.
  confirms(login(302, { location: `/auth/done?state=${ENC}99` }), replay(ISSUED))
  confirms(login(302, { location: `/auth/done?state=x${ENC}` }), replay(ISSUED))
})

test('TP: a forged header naming where a redirect points still confirms', () => {
  const path = '/internal/reports'
  confirms(login(302, { location: path }), withHeader('x-original-url', path))
  confirms(
    login(302, { location: `https://app-a.example.test${path}` }),
    withHeader('x-original-url', path),
  )
  for (const location of ['https://app-a.example.test/home', '//app-a.example.test/home'])
    confirms(login(302, { location }), withHeader('x-relay-host', 'app-a.example.test'))
})

test('TP: a redirect echoing a value its own request sent never issued it', () => {
  const echo = login(302, { location: `/login?next=${ENC}` }, { pathAndQuery: `/go?next=${ENC}` })
  confirms(echo, replay(ISSUED))
})

test('TP: a 4xx or 5xx prior never issues a credential', () => {
  for (const status of [400, 401, 403, 404, 500, 503])
    confirms(login(status, { location: `/auth/done?token=${ENC}` }), replay(ISSUED))
})
