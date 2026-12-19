/**
 * C75 M12 wire keeper refresh (in-process, no network): keeper-refresh suppression of a signed-out answer reads only
 * admission facts (`exchangeSessionEnd`): the caller's attested revocation opt-in (`allowSessionDestructive` ->
 * `callerRevocation`) or a run-isolated session's own session-scoped end the shield admits without it. The wire fact
 * `exchangeSessionCookieEffect` (did the response clear the carried session cookie?) is NOT self-end evidence
 * (pmr-16ad1f63e3aa): a server that expired the session on its side deletes the stale cookie in the same login
 * redirect, so a shared persona's cookie-clearing signed-out answer still refreshes, whatever the path spells. The
 * strict RFC 9110 safe-method set the session shields share keeps `QUERY` out.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { PersonaSessionKeeper } from '../src/server/boundary/auth/session-liveness.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  exchangeSessionEnd,
  sessionExpiryTrigger,
} from '../src/server/boundary/transport/persona-custody-host.ts'
import { exchangeSessionCookieEffect } from '../src/server/boundary/transport/persona-death-attribution.ts'
import { runPersonaSessionSentinel } from '../src/server/boundary/transport/persona-session-sentinel.ts'
import {
  isSessionDestructiveRequest,
  SAFE_METHODS,
} from '../src/server/boundary/transport/session-destructive-vocabulary.ts'
import {
  NOT_RECOVERED,
  type PersonaRecoveryOutcome,
} from '../src/server/boundary/transport/broker-reauth-recovery.ts'

const ORIGIN = 'http://127.0.0.1:1'
const RUN = 'run-wire-keeper-refresh'
const SIGNED_OUT = { expired: true, reason: 'login_redirect', redirectTarget: '/login' } as const
const CLEARS_SID = { 'set-cookie': 'sid=; Max-Age=0; Path=/', location: '/login' }
const CLEARS_OTHER = { 'set-cookie': 'theme=; Max-Age=0; Path=/', location: '/login' }
const ROTATES_SID = { 'set-cookie': 'sid=a2; Path=/', location: '/login' }
const UNTOUCHED = { location: '/login' }

const persona = {
  id: 'p_alice',
  handle: 'alice',
  headerName: null,
  authKind: 'cookie',
  secret: 'sid=a1',
} as unknown as ResolvedPersona

function exchange(path: string): CustodyExchange {
  return {
    ...{ runKey: RUN, personaKey: `${RUN}\0alice\0shared`, handle: 'alice', persona },
    ...{ origin: ORIGIN, pathAndQuery: path, template: `${ORIGIN}\0${path}\0GET`, method: 'GET' },
    ...{ mutating: false, status: 302, startedAt: 10, callerAuthHeaders: [] },
    wireCookies: { sent: new Map([['sid', 'a1']]), jarAdopts: false },
  }
}

function fakeHost(): CustodyHost {
  return {
    probe: async () => 'inconclusive',
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    registerSecret: () => {},
    event: () => {},
    reauthSignal: () => new AbortController().signal,
    now: () => 20,
  }
}

/** Drive the always-on sentinel as the broker does on a signed-out `302`; counts broker-wide refreshes. */
async function signedOutRefreshes(
  path: string,
  headers: Record<string, string>,
  callerRevocation = false,
  isolated = false,
): Promise<number> {
  const refreshes = { count: 0 }
  await runPersonaSessionSentinel({
    ...{ keeper: new PersonaSessionKeeper({ now: () => 20 }), custody: new PersonaAuthCustody() },
    ...{ exchange: exchange(path), signal: SIGNED_OUT, isolated, callerRevocation },
    ...{ autoReauth: true, livenessProbe: false, personaHeaders: { Cookie: 'sid=a1' } },
    response: { headers, body: '', mediaType: 'text/html' },
    host: fakeHost(),
    refresh: async (): Promise<PersonaRecoveryOutcome> => (refreshes.count++, NOT_RECOVERED),
    clearJoinedJar: () => {},
    callerSignal: undefined,
  })
  return refreshes.count
}

test('a server-side expiry that clears the carried session cookie still refreshes (pmr-16ad1f63e3aa)', async () => {
  // Django-style: the stale session cookie is deleted (Max-Age=0) in the same 302 to the login page.
  for (const path of ['/api/feed', '/abmelden', '/se-deconnecter?next=/'])
    assert.equal(await signedOutRefreshes(path, CLEARS_SID), 1, path)
  assert.equal(await signedOutRefreshes('/api/feed', CLEARS_SID, false, true), 1, 'isolated feed')
})

test('a signed-out answer that leaves the carried session cookie alive still refreshes, whatever the path', async () => {
  for (const path of ['/abmelden', '/logout', '/api/feed'])
    for (const headers of [UNTOUCHED, CLEARS_OTHER, ROTATES_SID])
      assert.equal(await signedOutRefreshes(path, headers), 1, `${path} ${JSON.stringify(headers)}`)
})

test('an isolated session ending itself on an admitted session-scoped end never refreshes', async () => {
  for (const headers of [CLEARS_SID, UNTOUCHED])
    assert.equal(
      await signedOutRefreshes('/logout', headers, false, true),
      0,
      JSON.stringify(headers),
    )
})

test('the wire fact is the exchange response clearing the cookie it SENT, path-independent', () => {
  for (const path of ['/abmelden', '/logout', '/api/feed'])
    assert.equal(exchangeSessionCookieEffect(exchange(path), CLEARS_SID), 'cleared', path)
  assert.equal(exchangeSessionCookieEffect(exchange('/abmelden'), CLEARS_OTHER), null)
  assert.equal(exchangeSessionCookieEffect(exchange('/abmelden'), ROTATES_SID), 'rewritten')
  assert.equal(exchangeSessionCookieEffect(exchange('/abmelden'), UNTOUCHED), null)
})

test('a caller-declared revocation suppresses keeper refresh with no cookie to clear (bearer / header logout)', async () => {
  for (const path of ['/logout', '/abmelden', '/api/tokens/revoke'])
    assert.equal(await signedOutRefreshes(path, UNTOUCHED, true), 0, path)
  assert.equal(
    await signedOutRefreshes('/logout', UNTOUCHED, false),
    1,
    'no opt-in, no wire fact: refresh',
  )
})

test('exchangeSessionEnd: caller revocation, then an isolated own end, else none', () => {
  const end = (pathAndQuery: string, callerRevocation: boolean, isolated: boolean) =>
    exchangeSessionEnd({ callerRevocation, isolated, pathAndQuery, method: 'GET' })
  assert.equal(end('/api/feed', true, false), 'caller_revocation')
  assert.equal(end('/logout', false, true), 'isolated_own_end')
  assert.equal(end('/logout-all', false, true), 'none', 'a bulk end is never an isolated own end')
  assert.equal(end('/logout', false, false), 'none', 'a shared logout needs the opt-in')
  assert.equal(end('/api/feed', false, true), 'none')
})

test('sessionExpiryTrigger suppresses only a signed-out answer the exchange ended itself', () => {
  assert.equal(sessionExpiryTrigger('login_redirect', 'isolated_own_end'), null)
  assert.equal(sessionExpiryTrigger('clerk_signed_out', 'isolated_own_end'), null)
  assert.equal(sessionExpiryTrigger('login_redirect', 'caller_revocation'), null)
  assert.equal(sessionExpiryTrigger('clerk_signed_out', 'caller_revocation'), null)
  assert.equal(sessionExpiryTrigger('login_redirect', 'none'), 'status')
  assert.equal(sessionExpiryTrigger('http_401', 'isolated_own_end'), 'status')
  assert.equal(sessionExpiryTrigger('http_401', 'caller_revocation'), 'status')
  assert.equal(sessionExpiryTrigger('rpc_login_redirect', 'isolated_own_end'), 'soft200')
  assert.equal(sessionExpiryTrigger('spa_login_shell', 'none'), 'soft200')
})

test('the shared strict safe-method set excludes QUERY and keeps the pre-wire shield closed', () => {
  assert.deepEqual([...SAFE_METHODS].sort(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'])
  assert.equal(SAFE_METHODS.has('QUERY'), false)
  assert.equal(isSessionDestructiveRequest('/api/rotate-token', 'QUERY'), true)
  assert.equal(isSessionDestructiveRequest('/api/rotate-token', 'GET'), false)
  assert.equal(
    isSessionDestructiveRequest('/logout', 'GET'),
    true,
    'the pre-wire logout shield is intact',
  )
})
