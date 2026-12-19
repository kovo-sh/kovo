/**
 * Rung-1 hermetic guard: the session-destructive shield admits a run-isolated persona session (a `kovo-run --prove`
 * round session) ending ONLY itself, and keeps every shared-session or account-wide session-destructive request denied
 * fail-closed before the wire.
 *
 * - isolated round session `GET /logout` / `DELETE /api/session` reaches the app on the isolated minted credential;
 * - the same logout on the shared persona session is `BrokerDenied` before the wire, with an accurate host fact (no
 *   nonexistent `ctx.prove.*` API);
 * - a declared isolated session whose isolated mint is unavailable rides the shared persona headers, so the
 *   post-resolution re-check still denies it (declared != effective isolation);
 * - `-all` session ends, token rotation and account teardown stay denied even from an isolated session.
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
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import {
  mintedSessionEndCustody,
  NO_SESSION_END_BODY,
  SHARED_SESSION_END_CUSTODY,
} from '../src/server/boundary/transport/session-end-carriers.ts'

const APP_ORIGIN = 'https://app.isolated-revocation.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const HANDLE = 'member_a'
const SHARED_TOKEN = 'shared_tok_aaaaaaaaaaaa'
const ISO_TOKEN = 'iso_tok_bbbbbbbbbbbb'

function harness(opts: { readonly mintIsolated: boolean }) {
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
  const wire: Array<{ path: string; auth: string }> = []
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    ...(opts.mintIsolated
      ? { mintIsolatedSession: async () => ({ headers: { Authorization: `Bearer ${ISO_TOKEN}` } }) }
      : {}),
    transport: async (url, _address, _signal, options) => {
      wire.push({ path: url.pathname, auth: options?.headers?.Authorization ?? '' })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
    },
  })
  const send = (req: Omit<BrokerHttpRequest, 'origin' | 'persona' | 'runId' | 'assignmentId'>) =>
    broker.executeHttp(
      { origin: APP_ORIGIN, persona: HANDLE, runId, assignmentId: 'a1', ...req },
      grant,
      AbortSignal.timeout(2_000),
    )
  return { broker, runId, wire, send, dispose: () => broker.disposeRun(runId) }
}

/** The minted isolated session's custody as the exchange stage builds it. */
const ISOLATED_CUSTODY = mintedSessionEndCustody({
  personaHandle: HANDLE,
  sessionHeaders: { Authorization: `Bearer ${ISO_TOKEN}` },
  hostCustody: [{ placeholder: '[redacted:shared]', value: SHARED_TOKEN }],
})

/** A prove round's session exactly as live egress hands it to the broker (`session: state.session` -> handle). */
const PROVE_ROUND = { session: brokerSessionHandle('r1:7') } as const

test('isolated prove round session: single-session logout and session DELETE reach the app', async t => {
  const h = harness({ mintIsolated: true })
  t.after(h.dispose)
  const logout = await h.send({ method: 'GET', pathAndQuery: '/auth/logout', ...PROVE_ROUND })
  assert.equal(logout.status, 200)
  const del = await h.send({ method: 'DELETE', pathAndQuery: '/api/session', ...PROVE_ROUND })
  assert.equal(del.status, 200)
  assert.deepEqual(h.wire, [
    { path: '/auth/logout', auth: `Bearer ${ISO_TOKEN}` },
    { path: '/api/session', auth: `Bearer ${ISO_TOKEN}` },
  ])
})

test('shared persona session: the same logout is denied before the wire with an accurate host fact', async t => {
  const h = harness({ mintIsolated: true })
  t.after(h.dispose)
  await assert.rejects(h.send({ method: 'GET', pathAndQuery: '/auth/logout' }), (e: unknown) => {
    assert.ok(e instanceof BrokerDenied)
    assert.doesNotMatch(e.message, /ctx\.prove/)
    assert.match(e.message, /kovo-run --prove/)
    return true
  })
  assert.deepEqual(h.wire, [], 'the shared-session logout never reached the app')
})

test('declared isolated session without an isolated mint rides shared headers and stays denied', async t => {
  const h = harness({ mintIsolated: false })
  t.after(h.dispose)
  await assert.rejects(
    h.send({ method: 'GET', pathAndQuery: '/auth/logout', ...PROVE_ROUND }),
    BrokerDenied,
  )
  assert.deepEqual(h.wire, [], 'the shared credential never hit the logout route')
})

test('account-wide session-destructive operations stay denied even from an isolated session', async t => {
  const h = harness({ mintIsolated: true })
  t.after(h.dispose)
  for (const pathAndQuery of [
    '/api/logout-all',
    '/api/tokens/revoke-token',
    '/settings/delete-account',
  ]) {
    await assert.rejects(
      h.send({ method: 'POST', pathAndQuery, body: '{}', ...PROVE_ROUND }),
      BrokerDenied,
      pathAndQuery,
    )
  }
  assert.deepEqual(h.wire, [])
})

test('shared predicate: isolation exempts only session-scoped ends, never opt-out-free shared sessions', () => {
  const block = (method: string, pathname: string, isolatedSession: boolean): boolean =>
    shouldBlockSessionDestructiveLogout({
      account: SHARED_IMMUTABLE_ACCOUNT,
      request: { pathAndQuery: pathname, body: NO_SESSION_END_BODY, callerHeaders: {} },
      method,
      allowSessionDestructive: false,
      hasAuthMutation: false,
      session: isolatedSession ? ISOLATED_CUSTODY : SHARED_SESSION_END_CUSTODY,
    })
  assert.equal(block('POST', '/auth/logout', true), false)
  assert.equal(block('GET', '/signout', true), false)
  assert.equal(block('DELETE', '/api/session', true), false)
  assert.equal(block('POST', '/auth/logout', false), true)
  assert.equal(block('DELETE', '/api/session', false), true)
  assert.equal(block('POST', '/api/logout-all', true), true)
  assert.equal(block('POST', '/api/sessions/revoke-all', true), true)
  assert.equal(block('POST', '/account/change-password', true), true)
  assert.equal(block('POST', '/api/keys/rotate-key', true), true)
  const shared = sessionDestructiveLogoutDenial(
    { personaHandle: HANDLE, method: 'POST' },
    '/logout',
    SHARED_SESSION_END_CUSTODY,
  )
  assert.equal(shared?.matchedRule, 'session_guard:authenticated_logout')
  assert.doesNotMatch(shared?.reason ?? '', /ctx\.prove/)
  const iso = { personaHandle: HANDLE, method: 'POST' }
  assert.equal(sessionDestructiveLogoutDenial(iso, '/logout', ISOLATED_CUSTODY), null)
  const rotation = sessionDestructiveLogoutDenial(iso, '/api/tokens/revoke-token', ISOLATED_CUSTODY)
  assert.equal(rotation?.matchedRule, 'session_guard:self_credential_rotation')
  assert.doesNotMatch(rotation?.reason ?? '', /ctx\.prove/)
})
