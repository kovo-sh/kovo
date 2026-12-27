// @kernel @fixes C70-W1-D-VOLATILE-KEY-K2-MOVE
/**
 * C70-W1-D (R3-05): `isVolatileStateKey` lives in the import-free k2 leaf `kernel/support/volatile-state-keys.ts`.
 * Pins: genuine wire/timestamp/etag/nonce/trace metadata keys are volatile; role, tenant, balance, status, and other
 * domain or security state keys (in any camel, kebab, or snake spelling) are never volatile, so they are never dropped
 * from a readback state fingerprint.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { isCapabilityMintReadback } from '../src/server/kernel/oracles/effect-typing.ts'
import { readbackStateFingerprint } from '../src/server/kernel/support/json-leaves.ts'
import { isVolatileStateKey, snakeKey } from '../src/server/kernel/support/volatile-state-keys.ts'

const VOLATILE = [
  'updated_at',
  'createdAt',
  'last-seen',
  'timestamp',
  'ts',
  'expires_in',
  'expiresAt',
  'iat',
  'nbf',
  'exp',
  'ttl',
  'etag',
  'eTag',
  'version',
  'rev',
  'revision',
  'nonce',
  'jti',
  'sid',
  'csrf_token',
  'xsrfToken',
  'request_id',
  'traceId',
  'span_id',
  'correlation-id',
  'session_id',
  'latency_ms',
  'duration',
  'uptime',
  'build',
]

/** The literal keys the deleted `STATE_PRESERVE_KEY_RE` guarded: each must stay non-volatile on its own. */
const STATE_KEYS = [
  'role',
  'roles',
  'permission',
  'permissions',
  'scope',
  'scopes',
  'tenant',
  'tenant_id',
  'org',
  'org_id',
  'organization_id',
  'workspace_id',
  'user_id',
  'account_id',
  'wallet_id',
  'owner',
  'owner_id',
  'balance',
  'balance_cents',
  'amount',
  'amount_cents',
  'credits',
  'funds',
  'status',
  'state',
  'verified',
  'active',
  'revoked',
  'admin',
  'is_admin',
  'email',
  'plan',
  'tier',
  'entitlements',
  'members',
  'entries',
  'records',
  'items',
  'payouts',
  'orders',
  'secrets',
]

const camel = (k: string): string => k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase())

test('wire/timestamp/etag/nonce/trace metadata keys are volatile', () => {
  for (const k of VOLATILE) assert.equal(isVolatileStateKey(k), true, k)
})

test('role/tenant/balance/status state keys are never volatile in any spelling', () => {
  for (const k of STATE_KEYS)
    for (const spelling of [k, camel(k), k.replace(/_/g, '-'), k.toUpperCase(), ` ${k} `])
      assert.equal(isVolatileStateKey(spelling), false, spelling)
})

test('token-bounded: a volatile word embedded in a domain token never makes the key volatile', () => {
  for (const k of [
    'statement',
    'category',
    'stage',
    'datum',
    'timeline_role',
    'exporter',
    'nonces_owner',
    'revenue',
  ])
    assert.equal(isVolatileStateKey(k), false, k)
})

test('empty and whitespace keys are not volatile (fail closed)', () => {
  for (const k of ['', '   ', '-']) assert.equal(isVolatileStateKey(k), false, JSON.stringify(k))
})

test('snakeKey normalizes camel, kebab, and spaced keys', () => {
  assert.equal(snakeKey('updatedAt'), 'updated_at')
  assert.equal(snakeKey(' last-seen '), 'last_seen')
  assert.equal(snakeKey('Trace Id'), 'trace_id')
})

test('R3-05 review pin: family-3 fingerprint and effect-typing mint readback strip volatile keys only', () => {
  const base = {
    org: 'org-a',
    role: 'member',
    owner_id: '11111111-1111-4111-8111-111111111111',
    updated_at: '2026-01-01T00:00:00Z',
    request_id: 'req-1',
  }
  assert.equal(
    readbackStateFingerprint({ json: base }),
    readbackStateFingerprint({
      json: { ...base, updated_at: '2026-01-02T00:00:00Z', request_id: 'req-2' },
    }),
  )
  assert.notEqual(
    readbackStateFingerprint({ json: base }),
    readbackStateFingerprint({
      json: { ...base, owner_id: '22222222-2222-4222-8222-222222222222' },
    }),
  )
  const mint = {
    method: 'POST',
    status: 201,
    route: '/api/grants',
    json: { grant_id: 'gr_1', scopes: ['read'], updated_at: '2026-01-01T00:00:00Z' },
  }
  assert.equal(
    isCapabilityMintReadback(
      {
        method: 'GET',
        status: 200,
        route: '/api/grants/gr_1',
        json: { grant_id: 'gr_1', scopes: ['read'], updated_at: '2026-01-02T00:00:00Z' },
      },
      [mint],
    ),
    true,
  )
  assert.equal(
    isCapabilityMintReadback(
      {
        method: 'GET',
        status: 200,
        route: '/api/grants/gr_1',
        json: {
          grant_id: 'gr_1',
          scopes: ['read'],
          owner_id: '11111111-1111-4111-8111-111111111111',
        },
      },
      [mint],
    ),
    false,
  )
})
