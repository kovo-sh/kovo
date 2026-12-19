/**
 * The persona-backed `readOnlyPrivileged` WireTap guard judges side-effecting GETs with the SHARED destructive-verb
 * predicate (`hasDestructiveActionToken`) plus the session-end vocabulary (`session-destructive-vocabulary.ts`), never
 * a private token list: credential rotation, account teardown, plan cancellation and glued single-case compounds are
 * denied, while plain reads and static assets keep passing (clean twin).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { evaluateReadOnlyPrivilegedGuard } from '../src/server/core/scope/policy.ts'
import {
  isLogoutPath,
  isSessionDestructiveOperationText,
} from '../src/server/boundary/transport/session-destructive-vocabulary.ts'

const guard = (pathAndQuery: string, method = 'GET') =>
  evaluateReadOnlyPrivilegedGuard({ method, pathAndQuery, readOperation: false }).reason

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
    test(`denies session end ${path} (agrees with the shared session-end vocabulary)`, () => {
      assert.equal(guard(path), 'privileged_side_effect_get')
      const [p, q] = path.split('?')
      assert.ok(isLogoutPath(p!) || isSessionDestructiveOperationText(q ?? ''), path)
    })
  }
  for (const path of READS) {
    test(`clean twin: allows ${path}`, () => {
      assert.equal(guard(path), null)
      assert.equal(isLogoutPath(path), false)
    })
  }
  test('camel-joined session end stays denied at base-guard breadth (/doLogout, /userSignOut)', () => {
    for (const path of ['/api/users/doLogout', '/auth/userSignOut', '/session?op=forceLogoff']) {
      assert.equal(guard(path), 'privileged_side_effect_get', path)
    }
  })
  test('mutations stay privileged_mutation', () => {
    assert.equal(guard('/api/users', 'POST'), 'privileged_mutation')
  })
})
