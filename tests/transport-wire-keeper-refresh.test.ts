/**
 * C75 M12 wire keeper refresh (in-process, no network): keeper-refresh suppression of a signed-out answer reads only
 * admission facts (`exchangeSessionEnd`): the caller's attested revocation opt-in (`allowSessionDestructive` ->
 * `callerRevocation`) only; a rotatable round lease's own logout re-mints like any other expiry. The wire fact
 * `exchangeSessionCookieEffect` (did the response clear the carried session cookie?) is NOT self-end evidence
 * (pmr-16ad1f63e3aa): a server that expired the session on its side deletes the stale cookie in the same login
 * redirect, so a shared persona's cookie-clearing signed-out answer still refreshes, whatever the path spells. The
 * strict RFC 9110 safe-method set of the principal shields keeps `QUERY` out.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import type { ReauthOutcome } from '../src/server/boundary/auth/session-liveness.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import type { CustodyExchange } from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  exchangeSessionEnd,
  sessionExpiryTrigger,
} from '../src/server/boundary/transport/persona-custody-host.ts'
import { exchangeSessionCookieEffect } from '../src/server/boundary/transport/persona-death-attribution.ts'
import { SAFE_METHODS } from '../src/server/boundary/transport/persona-self-principal.ts'
import {
  LAB_ORIGIN,
  labPersona,
  labTemplate,
  personaBrokerLab,
} from './helpers/persona-broker-lab.ts'
import { UNATTRIBUTED_GENERATION } from '../src/server/boundary/auth/persona-auth-types.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const RUN = 'run-wire-keeper-refresh'
const CLEARS_SID = { 'set-cookie': 'sid=; Max-Age=0; Path=/', location: '/login' }
const CLEARS_OTHER = { 'set-cookie': 'theme=; Max-Age=0; Path=/', location: '/login' }
const ROTATES_SID = { 'set-cookie': 'sid=a2; Path=/', location: '/login' }
const UNTOUCHED = { location: '/login' }
const REFRESH_FAILED: ReauthOutcome = { kind: 'failed', reason: 'refresh_failed' }

/** A cookie persona whose declared login page makes a `302` to it a signed-out answer (`login_redirect`). */
const alice: ResolvedPersona = {
  ...labPersona('alice', 'cookie', 'sid=a1'),
  loginConfig: {
    adapter: 'browser_session',
    email: 'alice@lab.test',
    loginUrl: `${LAB_ORIGIN}/login`,
  },
}

/** One persona exchange as the broker records it (for the pure wire-fact classifier). */
function exchange(path: string): CustodyExchange {
  return {
    ...{ runKey: RUN, personaKey: `${RUN}\0alice\0shared`, handle: 'alice', persona: alice },
    ...{ origin: LAB_ORIGIN, pathAndQuery: path, template: labTemplate(path), method: 'GET' },
    ...{
      mutating: false,
      status: 302,
      startedAt: 10,
      callerAuthHeaders: [],
      withheldAuthHeaders: [],
      declared: false,
    },
    wireCookies: { sent: new Map([['sid', 'a1']]), jarAdopts: false },
    servedGeneration: UNATTRIBUTED_GENERATION,
  }
}

/**
 * Send `path` through a fresh real broker whose app answers it with a signed-out `302` to `/login` carrying `headers`
 * (the login page itself answers `200`); returns how many broker-wide re-auths (shared persona) or isolated round
 * re-mints (rotatable round lease, `isolated`) the always-on sentinel ran.
 */
async function signedOutRefreshes(
  t: TestContext,
  path: string,
  headers: Record<string, string>,
  callerRevocation = false,
  isolated = false,
): Promise<number> {
  const counts = { reauth: 0, mints: 0 }
  const lab = personaBrokerLab(t, {
    personas: [alice],
    route: req =>
      req.pathname === '/login'
        ? { status: 200, headers: { 'content-type': 'text/html' }, body: '<form></form>' }
        : req.pathAndQuery === path
          ? { status: 302, headers: { 'content-type': 'text/html', ...headers }, body: '' }
          : { status: 200 },
    reauth: async () => (counts.reauth++, REFRESH_FAILED),
    mintIsolatedSession: async () => (
      counts.mints++,
      mintedLogin({ headers: { Cookie: 'sid=iso1' } })
    ),
  })
  await lab.send('alice', 'GET', path, {
    followRedirects: false,
    ...(callerRevocation ? { allowSessionDestructive: true } : {}),
    ...(isolated ? { session: brokerSessionHandle('r1:1') } : {}),
  })
  // The isolated round's first mint is its login, never a refresh.
  return isolated ? counts.mints - 1 : counts.reauth
}

test('a server-side expiry that clears the carried session cookie still refreshes (pmr-16ad1f63e3aa)', async t => {
  // Django-style: the stale session cookie is deleted (Max-Age=0) in the same 302 to the login page.
  for (const path of ['/api/feed', '/abmelden', '/se-deconnecter?next=/'])
    assert.equal(await signedOutRefreshes(t, path, CLEARS_SID), 1, path)
  assert.equal(
    await signedOutRefreshes(t, '/api/feed', CLEARS_SID, false, true),
    1,
    'isolated feed',
  )
})

test('a signed-out answer that leaves the carried session cookie alive still refreshes, whatever the path', async t => {
  for (const path of ['/abmelden', '/logout', '/api/feed'])
    for (const headers of [UNTOUCHED, CLEARS_OTHER, ROTATES_SID])
      assert.equal(
        await signedOutRefreshes(t, path, headers),
        1,
        `${path} ${JSON.stringify(headers)}`,
      )
})

test('a rotatable round lease ending its own session re-mints it, whatever the route spells', async t => {
  for (const path of ['/logout', '/abmelden'])
    for (const headers of [CLEARS_SID, UNTOUCHED])
      assert.equal(
        await signedOutRefreshes(t, path, headers, false, true),
        1,
        `${path} ${JSON.stringify(headers)}`,
      )
})

test('the wire fact is the exchange response clearing the cookie it SENT, path-independent', () => {
  for (const path of ['/abmelden', '/logout', '/api/feed'])
    assert.equal(exchangeSessionCookieEffect(exchange(path), CLEARS_SID), 'cleared', path)
  assert.equal(exchangeSessionCookieEffect(exchange('/abmelden'), CLEARS_OTHER), null)
  assert.equal(exchangeSessionCookieEffect(exchange('/abmelden'), ROTATES_SID), 'rewritten')
  assert.equal(exchangeSessionCookieEffect(exchange('/abmelden'), UNTOUCHED), null)
})

test('a caller-declared revocation suppresses keeper refresh with no cookie to clear (bearer / header logout)', async t => {
  for (const path of ['/logout', '/abmelden', '/api/tokens/revoke'])
    assert.equal(await signedOutRefreshes(t, path, UNTOUCHED, true), 0, path)
  assert.equal(
    await signedOutRefreshes(t, '/logout', UNTOUCHED, false),
    1,
    'no opt-in, no wire fact: refresh',
  )
})

test('exchangeSessionEnd: caller revocation, else none', () => {
  assert.equal(exchangeSessionEnd({ callerRevocation: true }), 'caller_revocation')
  assert.equal(exchangeSessionEnd({ callerRevocation: false }), 'none', 'no path vocabulary')
})

test('sessionExpiryTrigger suppresses only a signed-out answer the exchange ended itself', () => {
  assert.equal(sessionExpiryTrigger('login_redirect', 'caller_revocation'), null)
  assert.equal(sessionExpiryTrigger('login_redirect', 'none'), 'status')
  assert.equal(sessionExpiryTrigger('http_401', 'none'), 'status')
  assert.equal(sessionExpiryTrigger('http_401', 'caller_revocation'), 'status')
  assert.equal(sessionExpiryTrigger('rpc_login_redirect', 'caller_revocation'), 'soft200')
  assert.equal(sessionExpiryTrigger('spa_login_shell', 'none'), 'soft200')
})

test('the strict safe-method set of the principal shields excludes QUERY', () => {
  assert.deepEqual([...SAFE_METHODS].sort(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'])
  assert.equal(SAFE_METHODS.has('QUERY'), false)
})
