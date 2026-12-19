/**
 * The isolated-session exemption admits a session end only when the WHOLE request addresses the isolated session
 * itself: the whole path shape is single-session (no `-all` / bulk / teardown segment anywhere, no collection
 * `DELETE`), and every carrier — path segments before AND after the session segment, query, body and caller headers —
 * is proven against host custody (only the isolated session's own minted id is admitted; any sibling session /
 * principal id, unverified id or bulk selector fails closed). Clean twins: bare self-logout and own-session-id
 * revocation stay admitted on the isolated session, and the shared persona session stays denied.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker-types.ts'
import {
  sessionDestructiveLogoutDenial,
  shouldBlockSessionDestructiveLogout,
} from '../src/server/boundary/transport/session-destructive-path.ts'
import { SHARED_IMMUTABLE_ACCOUNT } from '../src/server/boundary/transport/broker-session-generations.ts'
import {
  DECLARED_ISOLATED_SESSION_END_CUSTODY,
  mintedSessionEndCustody,
  NO_SESSION_END_BODY,
  SHARED_SESSION_END_CUSTODY,
  type SessionEndCustody,
  sessionEndBodyOf,
} from '../src/server/boundary/transport/session-end-carriers.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'

const HANDLE = 'member_a'
/** The isolated session's own minted session id (its cookie value, as host custody holds it). */
const OWN_SID = 'iso_sid_3f2a9c7d1e5b'
/** The shared persona session's credential (host custody, never the isolated session's). */
const SHARED_SID = 'shared_sid_8c1d0e4f7a2b'
/** A sibling isolated session's credential registered in host custody. */
const SIBLING_SID = 'sibling_sid_6b9e2a5c0d3f'

const ISOLATED: SessionEndCustody = mintedSessionEndCustody({
  personaHandle: HANDLE,
  sessionHeaders: { Cookie: `sid=${OWN_SID}` },
  hostCustody: [
    { placeholder: '[redacted:shared]', value: SHARED_SID },
    { placeholder: '[redacted:sibling]', value: SIBLING_SID },
    { placeholder: '[redacted:own]', value: OWN_SID },
  ],
})

interface Carriers {
  readonly body?: string
  readonly headers?: Record<string, string>
}

const blocks = (
  session: SessionEndCustody,
  method: string,
  pathAndQuery: string,
  carriers: Carriers = {},
): boolean => {
  const headers = carriers.headers ?? {}
  return shouldBlockSessionDestructiveLogout({
    account: SHARED_IMMUTABLE_ACCOUNT,
    request: {
      pathAndQuery,
      body:
        carriers.body === undefined
          ? NO_SESSION_END_BODY
          : sessionEndBodyOf(carriers.body, headers, false),
      callerHeaders: headers,
    },
    method,
    allowSessionDestructive: false,
    hasAuthMutation: false,
    session,
  })
}

test('isolated session: account-wide / bulk / collection ends stay shielded', () => {
  for (const [method, path] of [
    ['POST', '/api/logout-all'],
    ['POST', '/api/auth/logout/all'],
    ['GET', '/auth/sign-out/all?next=/'],
    ['POST', '/api/auth/logout%2Fall'],
    ['DELETE', '/api/sessions/revoke-all'],
    ['POST', '/api/logout/revoke-all'],
    ['DELETE', '/api/sessions/delete-all-sessions'],
    ['DELETE', '/api/session/rotate-token'],
    ['DELETE', '/api/sessions/all'],
    ['DELETE', '/api/sessions-all'],
    ['DELETE', '/api/users/me/sessions'],
    ['DELETE', '/api/sessions/'],
    ['POST', '/all/sessions/logout'],
    ['DELETE', '/accounts/all/session'],
  ] as const) {
    assert.equal(blocks(ISOLATED, method, path), true, `${method} ${path} must stay shielded`)
    assert.equal(
      blocks(DECLARED_ISOLATED_SESSION_END_CUSTODY, method, path),
      true,
      `declared ${path}`,
    )
  }
})

test('isolated session: a sibling / unverified member after the session segment stays shielded', () => {
  for (const [method, path] of [
    ['DELETE', `/api/sessions/${SIBLING_SID}`],
    ['DELETE', `/api/sessions/${SHARED_SID}`],
    ['DELETE', '/api/sessions/42'],
    ['DELETE', '/api/sessions/current-other'],
    ['POST', `/api/logout/${SIBLING_SID}`],
    ['POST', `/api/logout;sid=${SIBLING_SID}`],
    ['DELETE', `/api/sessions/${OWN_SID}/../${SIBLING_SID}`],
  ] as const) {
    assert.equal(blocks(ISOLATED, method, path), true, `${method} ${path} must stay shielded`)
  }
})

test('isolated session: a sibling / principal id in a path segment BEFORE the session segment stays shielded', () => {
  for (const [method, path] of [
    ['POST', `/users/${SIBLING_SID}/sessions/logout`],
    ['POST', `/users/${SHARED_SID}/logout`],
    ['POST', '/users/42/sessions/logout'],
    ['POST', '/admin/users/42/logout'],
    ['DELETE', '/orgs/7c9e6679-7425-40de-944b-e07fc1f90ae7/members/17/session'],
    ['POST', `/u/${encodeURIComponent(SIBLING_SID)}/sign-out`],
    ['POST', '/accounts/0123456789abcdef0123/logout'],
  ] as const) {
    assert.equal(blocks(ISOLATED, method, path), true, `${method} ${path} must stay shielded`)
  }
})

test('isolated session: a sibling id or bulk selector in the query or body stays shielded', () => {
  const json = { 'content-type': 'application/json' }
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  for (const [method, path, carriers] of [
    ['POST', `/api/logout?session_id=${SIBLING_SID}`, {}],
    ['POST', '/api/logout?scope=all', {}],
    ['POST', '/api/logout?all', {}],
    ['DELETE', `/api/session?id=${SHARED_SID}`, {}],
    ['POST', '/api/logout', { body: JSON.stringify({ sessionId: SIBLING_SID }), headers: json }],
    ['POST', '/api/logout', { body: JSON.stringify({ everywhere: true }), headers: json }],
    ['POST', '/api/logout', { body: JSON.stringify({ userId: 42 }), headers: json }],
    [
      'POST',
      '/api/logout',
      { body: JSON.stringify({ ids: [OWN_SID, SIBLING_SID] }), headers: json },
    ],
    ['POST', '/api/logout', { body: `session=${SIBLING_SID}`, headers: form }],
    ['POST', '/api/logout', { body: 'scope=all', headers: form }],
    ['POST', '/api/logout', { body: '{"sessionId":', headers: json }],
    ['POST', '/api/logout', { body: `sid=${OWN_SID}`, headers: { 'content-type': 'text/plain' } }],
  ] as const) {
    assert.equal(
      blocks(ISOLATED, method, path, carriers),
      true,
      `${method} ${path} ${carriers.body ?? ''}`,
    )
  }
})

test('isolated session: a sibling / unverified session or principal selector in a custom header stays shielded', () => {
  const selectors: readonly Record<string, string>[] = [
    { 'X-Session-Id': SIBLING_SID },
    { 'X-Revoke-Session': SHARED_SID },
    { 'X-Target-Session': 'all' },
    { 'X-Target-User': '42' },
    { 'X-Session-Id': 'unverified-session-value' },
    { Cookie: `sid=${SIBLING_SID}` },
    { Referer: `https://app.example/sessions/${SIBLING_SID}` },
  ]
  for (const headers of selectors) {
    assert.equal(
      blocks(ISOLATED, 'POST', '/api/logout', { headers }),
      true,
      JSON.stringify(headers),
    )
  }
})

test('isolated session (clean twins): bare self-logout and own-session-id revocation stay admitted', () => {
  const standard = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
    'User-Agent': 'kovo-test',
    Origin: 'https://app.example',
    Referer: 'https://app.example/settings',
    'X-CSRF-Token': 'csrf-nonce-1',
  }
  for (const [method, path, carriers] of [
    ['POST', '/logout', {}],
    ['GET', '/auth/logout', {}],
    ['POST', '/api/auth/logout', { headers: standard }],
    ['POST', '/api/session/logout', {}],
    ['POST', '/users/sign_out.json', {}],
    ['DELETE', '/api/session', {}],
    ['DELETE', `/api/sessions/${OWN_SID}`, { headers: standard }],
    ['DELETE', `/api/sessions/${OWN_SID}/logout`, {}],
    ['POST', '/api/logout', { headers: { 'X-Session-Id': OWN_SID } }],
    ['POST', '/api/logout', { headers: { Cookie: `sid=${OWN_SID}` } }],
    ['POST', '/api/logout', { body: JSON.stringify({ sessionId: OWN_SID }), headers: standard }],
    ['POST', '/api/logout', { body: '{}', headers: standard }],
    ['DELETE', `/api/session?id=${OWN_SID}`, {}],
  ] as const) {
    assert.equal(
      blocks(ISOLATED, method, path, carriers),
      false,
      `${method} ${path} must stay admitted`,
    )
  }
})

test('shared persona session: self-logout and own-id revocation stay denied', () => {
  for (const [method, path] of [
    ['POST', '/logout'],
    ['POST', '/api/auth/logout'],
    ['DELETE', '/api/session'],
    ['DELETE', `/api/sessions/${SHARED_SID}`],
  ] as const) {
    assert.equal(blocks(SHARED_SESSION_END_CUSTODY, method, path), true, `${method} ${path}`)
  }
  const denial = sessionDestructiveLogoutDenial(
    { personaHandle: HANDLE, method: 'POST' },
    '/api/auth/logout',
    SHARED_SESSION_END_CUSTODY,
  )
  assert.equal(denial?.matchedRule, 'session_guard:authenticated_logout')
})

// --- Broker end to end: admission (declared) + exchange stage (minted custody) before the wire -------------------

const APP_ORIGIN = 'https://app.isolated-end.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const SHARED_TOKEN = 'shared_tok_aaaaaaaaaaaa'
const ISO_TOKEN = 'iso_tok_bbbbbbbbbbbb'

function harness() {
  const runId = `run-${randomUUID()}`
  const persona: ResolvedPersona = {
    id: `persona-${HANDLE}`,
    handle: HANDLE,
    roleLabel: 'member',
    originAllowlist: [APP_ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret: SHARED_TOKEN,
    canaryMarkers: [],
  }
  const grant: Grant = {
    origin: APP_ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === APP_ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => true,
    personas: new Map([[HANDLE, persona]]),
  }
  const wire: string[] = []
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async () => ({ headers: { Authorization: `Bearer ${ISO_TOKEN}` } }),
    transport: async url => {
      wire.push(`${url.pathname}${url.search}`)
      const hop = REDIRECTS.get(url.pathname)
      if (hop) return { status: 307, headers: { location: hop }, body: '' }
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
    },
  })
  const send = (req: Omit<BrokerHttpRequest, 'origin' | 'persona' | 'runId' | 'assignmentId'>) =>
    broker.executeHttp(
      { origin: APP_ORIGIN, persona: HANDLE, runId, assignmentId: 'a1', ...req },
      grant,
      AbortSignal.timeout(2_000),
    )
  return { wire, send, dispose: () => broker.disposeRun(runId) }
}

const PROVE_ROUND = { session: brokerSessionHandle('r1:9') } as const
/** Same-origin 307 hops the fake app answers with (method + body re-sent). */
const REDIRECTS = new Map([
  ['/hop/sibling', `/api/sessions/${SHARED_TOKEN}`],
  ['/hop/own', `/api/sessions/${ISO_TOKEN}`],
])

test('broker: sibling-addressed isolated ends are denied before the wire on every carrier', async t => {
  const h = harness()
  t.after(h.dispose)
  const denied: readonly Pick<BrokerHttpRequest, 'method' | 'pathAndQuery' | 'body' | 'headers'>[] =
    [
      { method: 'POST', pathAndQuery: `/users/${SHARED_TOKEN}/sessions/logout` },
      { method: 'POST', pathAndQuery: '/users/42/logout' },
      { method: 'DELETE', pathAndQuery: `/api/sessions/${SHARED_TOKEN}` },
      { method: 'POST', pathAndQuery: `/api/logout?session=${SHARED_TOKEN}` },
      { method: 'POST', pathAndQuery: '/api/logout', body: JSON.stringify({ all: true }) },
      { method: 'POST', pathAndQuery: '/api/logout', headers: { 'X-Session-Id': SHARED_TOKEN } },
      { method: 'POST', pathAndQuery: '/api/logout', headers: { 'X-Target-Session': 'other' } },
      { method: 'DELETE', pathAndQuery: '/api/sessions' },
    ]
  for (const req of denied) {
    await assert.rejects(h.send({ ...req, ...PROVE_ROUND }), BrokerDenied, JSON.stringify(req))
  }
  assert.deepEqual(h.wire, [], 'no sibling-addressed end reached the app')
})

test('broker: bare self-logout and own-session-id revocation reach the app on the isolated session', async t => {
  const h = harness()
  t.after(h.dispose)
  const reqs = [
    { method: 'POST', pathAndQuery: '/logout' },
    { method: 'POST', pathAndQuery: '/api/auth/logout', headers: { accept: 'application/json' } },
    { method: 'DELETE', pathAndQuery: `/api/sessions/${ISO_TOKEN}` },
    { method: 'POST', pathAndQuery: '/api/logout', headers: { 'X-Session-Id': ISO_TOKEN } },
  ] as const
  for (const req of reqs) assert.equal((await h.send({ ...req, ...PROVE_ROUND })).status, 200)
  assert.deepEqual(
    h.wire,
    reqs.map(req => req.pathAndQuery),
  )
  await assert.rejects(h.send({ method: 'POST', pathAndQuery: '/logout' }), BrokerDenied)
})

test('broker: a same-origin redirect into a sibling-addressed end is never followed; an own-id hop is', async t => {
  const h = harness()
  t.after(h.dispose)
  const sibling = await h.send({ method: 'DELETE', pathAndQuery: '/hop/sibling', ...PROVE_ROUND })
  assert.equal(sibling.status, 307, 'the 3xx stays the final recorded exchange')
  const own = await h.send({ method: 'DELETE', pathAndQuery: '/hop/own', ...PROVE_ROUND })
  assert.equal(own.status, 200)
  assert.deepEqual(h.wire, ['/hop/sibling', '/hop/own', `/api/sessions/${ISO_TOKEN}`])
})
