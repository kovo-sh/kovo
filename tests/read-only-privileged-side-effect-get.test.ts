/**
 * The persona-backed `readOnlyPrivileged` WireTap guard judges side-effecting GETs with the SHARED destructive-verb
 * predicate (`hasDestructiveActionToken`), never a private token list: credential rotation, account teardown, plan
 * cancellation and glued single-case compounds are denied, while plain reads and static assets keep passing (clean
 * twin). A session end is never read from a path spelling: only a wire-attested session-end route is refused.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { AuthCustodyRoute } from '../src/server/core/http/auth-custody-facts.ts'
import { evaluateReadOnlyPrivilegedGuard } from '../src/server/core/scope/policy.ts'

const ORIGIN = 'https://app-a.test'
const guard = (
  pathAndQuery: string,
  method = 'GET',
  sessionEndRoutes: readonly AuthCustodyRoute[] = [],
) =>
  evaluateReadOnlyPrivilegedGuard({
    method,
    origin: ORIGIN,
    pathAndQuery,
    sessionEndRoutes,
    readOperation: false,
  }).reason
const attested = (path: string, method = 'GET'): AuthCustodyRoute => ({
  origin: ORIGIN,
  method,
  path,
})

const SIDE_EFFECT_GETS = [
  '/api/keys/regenerate',
  '/account/deactivate',
  '/subscription/cancel',
  '/api/users/deleteuser',
  '/api/tokens/rotate',
  '/admin/tenants/7/suspend',
  '/api/cache/purge',
  '/api/orders/9/refund',
  '/api/sessions/terminate',
  '/api/items?action=destroy',
  '/api/tokens/revokeAll',
  '/admin/users/7?action=impersonate',
]

const SESSION_END_GETS = [
  '/logout',
  '/account/signOut',
  '/auth/log-out',
  '/auth/sign_off',
  '/api/session/logout.php',
  '/api/logoutAll',
  '/auth?action=logout',
]

const READS = [
  '/api/users?sort=name',
  '/api/me',
  '/api/projects/7/members',
  '/assets/reset.css',
  '/static/app.js',
  '/api/catalog/outlets',
  '/api/blog/outline',
  '/api/reports/summary?page=2',
]

describe('readOnlyPrivileged side-effect GET guard', () => {
  for (const path of SIDE_EFFECT_GETS) {
    test(`denies ${path}`, () => assert.equal(guard(path), 'privileged_side_effect_get'))
  }
  for (const path of SESSION_END_GETS) {
    test(`session end ${path}: refused only once the wire attested its route`, () => {
      const bare = path.split('?')[0]!
      assert.equal(guard(path, 'GET', [attested(bare)]), 'privileged_side_effect_get')
      assert.equal(guard(path, 'HEAD', [attested(bare)]), 'privileged_side_effect_get')
      assert.equal(guard(path, 'GET', [attested(bare, 'POST')]), guard(path), 'method-qualified')
      assert.equal(
        guard(path, 'GET', [{ ...attested(bare), origin: 'https://app-b.test' }]),
        guard(path),
        'origin-qualified',
      )
    })
  }
  for (const path of READS) {
    test(`clean twin: allows ${path}`, () => {
      assert.equal(guard(path), null)
    })
  }
  test('session-end spellings no longer refuse an unattested read (no URL wordlist)', () => {
    for (const path of [
      '/api/catalog/logoff-codes',
      '/logout',
      '/account/signOut',
      '/api/users/doLogout',
    ])
      assert.equal(guard(path), null, path)
  })
  test('an attested session-end route never refuses a sibling path or a non-session-end read', () => {
    const routes = [attested('/account/sign-out')]
    assert.equal(guard('/account/sign-out?next=/', 'GET', routes), 'privileged_side_effect_get')
    assert.equal(guard('/account/sign-out.css', 'GET', routes), null)
    assert.equal(guard('/api/catalog/logoff-codes', 'GET', routes), null)
  })
  test('mutations stay privileged_mutation', () => {
    assert.equal(guard('/api/users', 'POST'), 'privileged_mutation')
  })
})
