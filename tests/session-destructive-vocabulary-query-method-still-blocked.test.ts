/**
 * The session-destructive vocabulary keeps its RFC 9110 safe-method set closed: the `QUERY` method (a body-carrying
 * read proposal) is NOT admitted as safe, so a `QUERY` to a credential / account teardown route stays destructive
 * exactly like `POST`, while `GET` / `HEAD` to the same route stay non-destructive.
 *
 * The one `-all` / `/all` structural bulk suffix: `SessionDestructiveClassification` separates a single-session end
 * from an account-wide teardown, and the credential / account teardown families stay blocked on every method but the
 * strict safe set.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classifySessionDestructiveRequest,
  isLogoutPath,
  isSessionDestructiveOperationText,
  isSessionDestructiveRequest,
  isSessionScopedEndRequest,
} from '../src/server/boundary/transport/session-destructive-vocabulary.ts'

test('QUERY to a teardown route stays session-destructive (never a safe method)', () => {
  for (const path of ['/api/rotate-token', '/account/delete-account', '/settings/reset-password']) {
    assert.equal(isSessionDestructiveRequest(path, 'QUERY'), true, `QUERY ${path}`)
    assert.equal(isSessionDestructiveRequest(path, 'query'), true, `query ${path}`)
    assert.equal(isSessionDestructiveRequest(path, 'POST'), true, `POST ${path}`)
    assert.equal(isSessionDestructiveRequest(path, 'GET'), false, `GET ${path}`)
    assert.equal(isSessionDestructiveRequest(path, 'HEAD'), false, `HEAD ${path}`)
  }
})

test('QUERY on the session resource and on logout stays destructive', () => {
  assert.equal(isSessionDestructiveRequest('/logout', 'QUERY'), true)
  assert.equal(
    isSessionDestructiveRequest('/api/sessions/all', 'QUERY'),
    false,
    'only DELETE ends a session resource',
  )
  assert.equal(isSessionDestructiveRequest('/api/sessions/all', 'DELETE'), true)
})

const kindOf = (path: string, method?: string): string =>
  classifySessionDestructiveRequest(path, method).kind

test('a single-session end and the session resource DELETE classify as single_session_end', () => {
  for (const [path, method] of [
    ['/logout', 'GET'],
    ['/auth/log-out', 'POST'],
    ['/Sign_Off.php', undefined],
    ['/api/logout;jsessionid=abc', 'GET'],
    ['/api/session', 'DELETE'],
    ['/sessions/current', 'DELETE'],
  ] as const) {
    assert.equal(kindOf(path, method), 'single_session_end', `${method ?? 'GET'} ${path}`)
    assert.equal(isSessionScopedEndRequest(path, method), true, `${method ?? 'GET'} ${path}`)
  }
})

test('the structural -all / /all bulk suffix classifies as account_wide_teardown', () => {
  for (const [path, method] of [
    ['/logout-all', 'GET'],
    ['/logoutAll', 'POST'],
    ['/sign_off_all', 'GET'],
    ['/logout%20all', 'GET'],
    ['/logout/all', 'GET'],
    ['/accounts/all/sessions/logout', 'GET'],
    ['/api/sessions_all', 'DELETE'],
    ['/api/sessions/all', 'DELETE'],
    ['/users/me/sessions', 'DELETE'],
  ] as const) {
    assert.equal(kindOf(path, method), 'account_wide_teardown', `${method} ${path}`)
    assert.equal(isSessionDestructiveRequest(path, method), true, `${method} ${path}`)
    assert.equal(isSessionScopedEndRequest(path, method), false, `${method} ${path}`)
  }
  assert.equal(isLogoutPath('/logout-all'), true)
  assert.equal(isLogoutPath('/logoutall'), true)
})

test('a malformed or foreign `all` suffix never forges a session term', () => {
  // Two separators, or a bare separator before `all`, is no session term and no bare bulk selector.
  assert.equal(isLogoutPath('/logout_-all'), false)
  assert.equal(kindOf('/api/-all', 'DELETE'), 'safe')
  assert.equal(kindOf('/install', 'POST'), 'safe')
  assert.equal(kindOf('/api/sessions/all', 'GET'), 'safe')
  assert.equal(kindOf('/api/sessions', 'POST'), 'safe')
})

test('Residual Heuristic (Debt): teardown families stay account_wide_teardown on state-changing methods', () => {
  for (const path of [
    '/api/revoke-all-sessions',
    '/api/rotate-key',
    '/settings/reset-mfa',
    '/org/delete-organization',
    '/billing/cancel-subscription',
    '/team/transfer-ownership',
  ]) {
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'QUERY']) {
      assert.equal(kindOf(path, method), 'account_wide_teardown', `${method} ${path}`)
    }
    assert.equal(kindOf(path, 'GET'), 'safe', `GET ${path}`)
  }
  assert.equal(isSessionDestructiveOperationText('Log out of all devices'), true)
  assert.equal(isSessionDestructiveOperationText('Transfer ownership'), true)
  assert.equal(isSessionDestructiveOperationText('View profile'), false)
})
