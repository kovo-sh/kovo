/**
 * Typed semantic protocol outcomes (C8-S2) for retest health and session expiry.
 *
 *   - GraphQL / tRPC `200` FORBIDDEN / UNAUTHENTICATED envelopes are denials (patched), never a served bypass;
 *   - a 302 to the auth target (codec-recognized or calibrated against the anon control) is a healed boundary;
 *   - 429 throttling is inconclusive, never fixed;
 *   - session expiry covers protocol UNAUTHENTICATED + SPA soft-200 login shells, never RBAC FORBIDDEN;
 *   - re-auth returns a typed `ReauthOutcome` instead of an erased `false`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { fingerprintLoginShell, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { detectSessionExpiry, poolRefreshToReauthOutcome } from '../src/server/boundary/auth/session-liveness.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { expiredAt, reauthSucceeded } from './helpers/refresh-trigger.ts'
import { ok } from '../src/server/core/fx/result.ts'

const ORIGIN = 'https://gql.example.test'
const GQL_PATH = '/graphql'
const GQL_REQ = { query: 'query Doc($id: ID!) { doc(id: $id) { id owner title } }', variables: { id: '42' }, operationName: 'Doc' }
const DOC = { data: { doc: { id: '42', owner: 'tenant-b', title: 'Quarterly plan' } } }
const gqlDenied = (code: string) => ({ data: { doc: null }, errors: [{ message: code === 'FORBIDDEN' ? 'Forbidden' : 'Not authenticated', path: ['doc'], extensions: { code } }] })

/* ───────────── Verify Fix predicate (GraphQL) ───────────── */

/** `controlStatus` 200 = denial carried only by the GraphQL envelope; 403 = GraphQL server that also sets the HTTP status. */
test('detectSessionExpiry: GraphQL/tRPC 200 UNAUTHENTICATED expires; FORBIDDEN (RBAC) never does', () => {
  const body = (j: unknown) => JSON.stringify(j)
  assert.deepEqual(detectSessionExpiry({ status: 200, body: body(gqlDenied('UNAUTHENTICATED')) }), { expired: true, reason: 'protocol_unauthenticated' })
  assert.equal(detectSessionExpiry({ status: 200, body: body(gqlDenied('FORBIDDEN')) }).expired, false)
  assert.equal(detectSessionExpiry({ status: 200, body: body(gqlDenied('UNAUTHENTICATED')), request: { method: 'POST', pathAndQuery: GQL_PATH, body: GQL_REQ } }).reason, 'protocol_unauthenticated')
  assert.equal(detectSessionExpiry({ status: 200, body: body({ error: { json: { message: 'x', code: -32001, data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } }) }).reason, 'protocol_unauthenticated')
  assert.equal(detectSessionExpiry({ status: 200, body: body(DOC) }).expired, false)
  assert.equal(detectSessionExpiry({ status: 200, body: body({ errors: ['not authenticated'], items: [1] }), request: { pathAndQuery: '/api/items' } }).expired, false, 'REST envelopes never trigger re-auth')
  assert.equal(detectSessionExpiry({ status: 401 }).reason, 'http_401')
  assert.equal(detectSessionExpiry({
    status: 302, headers: { location: '/login' }, requestOrigin: ORIGIN, loginUrl: `${ORIGIN}/login`,
  }).reason, 'login_redirect')
  assert.equal(detectSessionExpiry({ status: 403, body: 'role admin required' }).expired, false)
})

test('detectSessionExpiry: calibrated SPA soft-200 login shell triggers re-auth; the login page itself does not', () => {
  const shell = (nonce: string) => `<!doctype html><html><head><script nonce="${nonce}">window.__b="${nonce}"</script><title>Sign in</title></head><body><div id="root"></div><form action="/session"><input type="password" name="pw"><input type="hidden" name="csrf" value="${nonce}"></form></body></html>`
  const fp = fingerprintLoginShell(shell('aaa'))
  assert.ok(fp); assert.equal(fingerprintLoginShell(shell('bbb')), fp, 'nonce/csrf/inline-script churn normalizes away')
  assert.equal(detectSessionExpiry({ status: 200, body: shell('ccc'), loginShellFingerprint: fp, request: { pathAndQuery: '/app/settings' } }).reason, 'spa_login_shell')
  assert.equal(detectSessionExpiry({ status: 200, body: shell('ccc'), loginShellFingerprint: fp, loginUrl: 'https://gql.example.test/signin', requestOrigin: ORIGIN, request: { pathAndQuery: '/signin' } }).expired, false)
  assert.equal(
    detectSessionExpiry({ status: 200, body: shell('ddd'), request: { method: 'GET', pathAndQuery: '/api/me' } }).expired,
    false, 'an uncalibrated HTML form on a data route is insufficient',
  )
  assert.equal(detectSessionExpiry({ status: 200, body: shell('ddd'), request: { method: 'GET', pathAndQuery: '/settings/password' } }).expired, false, 'an uncalibrated HTML page with a password field is not expiry')
  assert.equal(detectSessionExpiry({ status: 200, body: '<!doctype html><html><body>dashboard</body></html>', loginShellFingerprint: fp }).expired, false)
})

test('requestReauthOutcome returns typed outcomes instead of an erased false', async () => {
  const mgr = new PersonaAuthManager()
  const allowlist = ['https://app.example.test']
  const session = (value: string) => ({ headerType: 'bearer', value, adapterUsed: 'json' }) as MintedPersonaSession
  try {
    assert.deepEqual(await mgr.requestReauthOutcome('ghost', expiredAt(1)), { kind: 'skipped', reason: 'no_handler' })
    const boom = Object.assign(new Error('secret-bearing message sk_live_abc'), { name: 'IdpTimeoutError' })
    mgr.registerSession('alice', { session: session('tok-a'), allowlist, refresh: async () => { throw boom } })
    const failed = await mgr.requestReauthOutcome('alice', expiredAt(1))
    assert.deepEqual(failed, { kind: 'failed', reason: 'refresh_failed' })
    assert.ok(!JSON.stringify(failed).includes('sk_live'), 'error messages never leak into the outcome')
    assert.deepEqual(await mgr.requestReauthOutcome('alice', expiredAt(1)), { kind: 'skipped', reason: 'paced' })
    assert.equal(await mgr.requestReauthOutcome('alice', expiredAt(1)).then(reauthSucceeded), false, 'reauthSucceeded derives from the typed outcome')
    mgr.registerSession('bob', { session: session('tok-b'), allowlist, refresh: async () => ok(session('tok-b2')) })
    assert.deepEqual(await mgr.requestReauthOutcome('bob', expiredAt(1)), { kind: 'refreshed' })
    const ac = new AbortController(); ac.abort()
    assert.deepEqual(await mgr.requestReauthOutcome('bob', expiredAt(2), undefined, ac.signal), { kind: 'skipped', reason: 'aborted' })
    assert.equal(reauthSucceeded(poolRefreshToReauthOutcome('already-fresh')), true)
    assert.deepEqual(poolRefreshToReauthOutcome('circuit-open'), { kind: 'skipped', reason: 'circuit_open' })
    assert.deepEqual(poolRefreshToReauthOutcome('failed'), { kind: 'failed', reason: 'refresh_failed' })
  } finally {
    mgr.stopAll()
  }
})

test('reauth has one authoritative path: no raw registerReauth handler side-channel survives', () => {
  const mgr = new PersonaAuthManager()
  try {
    for (const removed of ['registerReauth', 'importSession', 'bootstrapEphemeralRunSessions', 'withEphemeralRunSessions']) {
      assert.equal(removed in mgr, false, `${removed} was deleted with its zero-caller path`)
    }
  } finally {
    mgr.stopAll()
  }
})
