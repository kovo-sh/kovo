/**
 * Broker path shield and browser `safe_interactive` guard read ONE session-destructive vocabulary: every operation the
 * broker protects as a state-changing path segment, the browser protects as a body operation name (and vice versa),
 * including the families that used to live on only one side (ownership transfer / plan cancellation vs token / key
 * rotation) and the session-end / session-deletion routes neither caught (`/logoff`, `/logout-all`,
 * `DELETE /api/session`). Benign operations stay admitted on both sides.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { harvestDestructiveReason } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { shouldBlockSessionDestructiveLogout } from '../src/server/boundary/transport/session-destructive-path.ts'
import { SHARED_IMMUTABLE_ACCOUNT } from '../src/server/boundary/transport/broker-session-generations.ts'
import {
  NO_SESSION_END_BODY,
  SHARED_SESSION_END_CUSTODY,
} from '../src/server/boundary/transport/session-end-carriers.ts'

const APP = 'https://app.example.test'

/** Broker verdict for a persona-authenticated request (no isolation / revocation opt-in). */
const brokerBlocks = (method: string, path: string): boolean =>
  shouldBlockSessionDestructiveLogout({
    account: SHARED_IMMUTABLE_ACCOUNT,
    request: { pathAndQuery: path, body: NO_SESSION_END_BODY, callerHeaders: {} },
    method,
    allowSessionDestructive: false,
    hasAuthMutation: false,
    session: SHARED_SESSION_END_CUSTODY,
  })
/** Browser verdict for the same operation: a REST request, or a GraphQL mutation / JSON-RPC body naming it. */
const browserBlocks = (method: string, path: string, operation: string): boolean =>
  harvestDestructiveReason({ method, url: new URL(`${APP}${path}`) }) !== null ||
  harvestDestructiveReason({
    method: 'POST',
    url: new URL(`${APP}/graphql`),
    body: JSON.stringify({
      operationName: operation,
      query: `mutation ${operation} { ${operation} }`,
    }),
  }) !== null ||
  harvestDestructiveReason({
    method: 'POST',
    url: new URL(`${APP}/rpc`),
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: operation }),
  }) !== null

const CASES: ReadonlyArray<
  readonly [method: string, path: string, operation: string, destructive: boolean]
> = [
  ['POST', '/auth/logout', 'logout', true],
  ['POST', '/api/sign-out', 'signOut', true],
  ['POST', '/logoff', 'logOff', true],
  ['POST', '/api/logout-all', 'logoutAll', true],
  ['DELETE', '/api/session', 'deleteSession', true],
  ['POST', '/api/tokens/revoke-token', 'revokeToken', true],
  ['POST', '/api/keys/rotate-key', 'rotateKey', true],
  ['POST', '/account/change-password', 'changePassword', true],
  ['POST', '/account/reset-mfa', 'resetMfa', true],
  ['POST', '/settings/delete-account', 'deleteAccount', true],
  ['POST', '/orgs/42/deactivate-org', 'deactivateOrg', true],
  ['POST', '/billing/cancel-subscription', 'cancelSubscription', true],
  ['POST', '/teams/7/transfer-ownership', 'transferOwnership', true],
  ['POST', '/security/revoke-all', 'revokeAll', true],
  ['POST', '/api/projects', 'createProject', false],
  ['POST', '/api/invites', 'inviteTeammate', false],
  ['PATCH', '/api/settings', 'updateSettings', false],
  ['POST', '/api/logouts-report', 'exportReport', false],
]

test('broker and browser session-destructive predicates agree on every case', () => {
  for (const [method, path, operation, destructive] of CASES) {
    assert.equal(brokerBlocks(method, path), destructive, `broker ${method} ${path}`)
    assert.equal(
      browserBlocks(method, path, operation),
      destructive,
      `browser ${method} ${path} / ${operation}`,
    )
  }
})

test('broker method semantics: session end on any method, teardown only on state-changing methods', () => {
  assert.equal(brokerBlocks('GET', '/logout-all'), true)
  assert.equal(brokerBlocks('GET', '/logoff'), true)
  assert.equal(brokerBlocks('GET', '/settings/delete-account'), false)
  assert.equal(brokerBlocks('GET', '/api/session'), false)
  assert.equal(brokerBlocks('POST', '/api/session'), false, 'creating a session is not destructive')
  assert.equal(brokerBlocks('DELETE', '/api/sessions/current'), true)
})
