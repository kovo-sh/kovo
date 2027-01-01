/**
 * Blindspot Audit #1 regressions (P0-1, P1-3, P1-4):
 * - refresh verify path never falls back to `loginUrl`; a login-page verification never reports `alive`;
 * - prior expired wire bearers / un-re-observed CSRF headers never shadow fresh storage tokens on refresh;
 * - a refreshed session that 401s before any success counts toward the pool circuit breaker.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { resolveRefreshVerifyPath } from '../src/server/boundary/auth/browser-session-auth-refresh.ts'
import { BrowserSessionRefreshBlockedError } from '../src/server/boundary/auth/browser-session-auth-types.ts'
import { mergeRefreshObservedHeaders } from '../src/server/boundary/auth/auth-wire-observer.ts'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import {
  classifyAuthState,
  classifyLivenessProbe,
  PersonaSessionKeeper,
} from '../src/server/boundary/auth/session-liveness.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'
import { expiredAt, PERIODIC } from './helpers/refresh-trigger.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { observedOnRefresh } from './helpers/refresh-observed-headers.ts'
import { ok } from '../src/server/core/fx/result.ts'

const APP = requireCanonicalOrigin('https://app.example.test')
const API = 'https://api.example.test'
const NOW_MS = 1_800_000_000_000

function jwt(claims: Record<string, unknown>): string {
  const seg = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg(claims)}.c2ln`
}

const isVerifyPathRequired = (err: unknown) =>
  err instanceof BrowserSessionRefreshBlockedError && err.code === 'VERIFY_PATH_REQUIRED'

test('refresh verify path: explicit, else same-origin calibration URL, else typed VERIFY_PATH_REQUIRED', () => {
  const calibration = {
    url: `${APP}/account/home?tab=1`,
    expectedStatus: 200,
    anonymousStatus: 302,
    authenticatedBodyFp: 'fp',
  }
  assert.equal(resolveRefreshVerifyPath('/me', calibration, APP), '/me')
  assert.equal(resolveRefreshVerifyPath(undefined, calibration, APP), '/account/home?tab=1')
  assert.throws(() => resolveRefreshVerifyPath(undefined, calibration, API), isVerifyPathRequired)
  assert.throws(() => resolveRefreshVerifyPath(undefined, undefined, APP), isVerifyPathRequired)
  assert.throws(() => resolveRefreshVerifyPath('   ', undefined, APP), isVerifyPathRequired)
})

test('refresh with only a loginUrl fails closed before launching Chromium (never verifies on the login page)', async () => {
  let launched = false
  await assert.rejects(
    refreshBrowserSessionForTest({
      storageState: { cookies: [], origins: [] },
      targetOrigin: APP,
      loginUrl: `${APP}/login`,
      launchBrowser: async () => {
        launched = true
        throw new Error('must not launch')
      },
      resolveHost: async () => ['93.184.216.34'],
    }),
    isVerifyPathRequired,
  )
  assert.equal(launched, false)
})

test('a verification path that matches loginUrl is inconclusive, never alive', () => {
  const inconclusive = { status: 'inconclusive', reason: 'incomplete_evidence' }
  const body = '<html><main>Welcome back</main></html>'
  assert.deepEqual(
    classifyAuthState({
      status: 200,
      body,
      verificationPath: '/login',
      loginUrl: `${APP}/login`,
      requestOrigin: APP,
    }),
    inconclusive,
  )
  // Calibrated 2xx on the login route still cannot prove the session alive; relative loginUrl too.
  assert.deepEqual(
    classifyLivenessProbe(
      { status: 200, body, finalUrl: `${APP}/login` },
      {
        verifyMethod: 'GET',
        verifyPath: '/login',
        loginUrl: '/login',
        requestOrigin: APP,
        expectedStatus: 200,
      },
    ),
    inconclusive,
  )
  // A distinct verification route is unaffected.
  assert.deepEqual(
    classifyLivenessProbe(
      { status: 200, body, finalUrl: `${APP}/dashboard` },
      {
        verifyMethod: 'GET',
        verifyPath: '/dashboard',
        loginUrl: `${APP}/login`,
        requestOrigin: APP,
      },
    ),
    { status: 'alive' },
  )
})

test('refresh merge drops prior expired JWT bearers so the fresh storage token wins', () => {
  const dead = jwt({ sub: 'u1', exp: NOW_MS / 1000 - 60 })
  const live = jwt({ sub: 'u1', exp: NOW_MS / 1000 + 600 })
  const fresh = jwt({ sub: 'u1', exp: NOW_MS / 1000 + 900 })
  const seen: Array<Record<string, string> | undefined> = []
  const merged = mergeRefreshObservedHeaders({
    targetOrigin: APP,
    nowMs: NOW_MS,
    priorObservedHeaders: { Authorization: `Bearer ${dead}`, 'x-access-token': live },
    freshByOrigin: new Map(),
    storageJwt: prior => {
      seen.push(prior)
      return fresh
    },
  })
  assert.deepEqual(
    seen,
    [{ 'x-access-token': live }],
    'storage fallback sees only the non-expired prior bearer',
  )
  assert.deepEqual(merged.observedHeaders, {
    'x-access-token': live,
    Authorization: `Bearer ${fresh}`,
  })

  // Per-origin buckets: the dead target bearer is dropped; a sibling origin's live bearer survives.
  const perOrigin = mergeRefreshObservedHeaders({
    targetOrigin: APP,
    nowMs: NOW_MS,
    priorObservedHeadersByOrigin: {
      [APP]: { Authorization: `Bearer ${dead}` },
      [API]: { Authorization: `Bearer ${live}` },
    },
    freshByOrigin: new Map(),
    storageJwt: prior => (prior && Object.keys(prior).length ? null : fresh),
  })
  assert.deepEqual(perOrigin.observedHeadersByOrigin, {
    [APP]: { Authorization: `Bearer ${fresh}` },
    [API]: { Authorization: `Bearer ${live}` },
  })
  // Opaque prior bearers carry no expiry evidence and are kept.
  const opaque = mergeRefreshObservedHeaders({
    targetOrigin: APP,
    nowMs: NOW_MS,
    priorObservedHeaders: { Authorization: 'Bearer opaque_abcdef' },
    freshByOrigin: new Map(),
    storageJwt: () => null,
  })
  assert.deepEqual(opaque.observedHeaders, { Authorization: 'Bearer opaque_abcdef' })
})

test('refresh merge drops prior CSRF headers the refresh did not re-observe', () => {
  const merged = mergeRefreshObservedHeaders({
    targetOrigin: APP,
    nowMs: NOW_MS,
    priorObservedHeaders: { 'X-CSRF-Token': 'csrf_old', 'x-xsrf-token': 'xsrf_old' },
    priorObservedHeadersByOrigin: {
      [APP]: { 'X-CSRF-Token': 'csrf_old' },
      [API]: { 'x-xsrf-token': 'xsrf_old' },
    },
    freshByOrigin: observedOnRefresh(APP, [`${APP}/home`, { 'x-csrf-token': 'csrf_new' }]),
    storageJwt: () => null,
  })
  // The re-observed CSRF header comes back fresh (no stale case-variant twin); the un-re-observed one is gone.
  assert.deepEqual(merged.observedHeaders, { 'x-csrf-token': 'csrf_new' })
  assert.deepEqual(merged.observedHeadersByOrigin?.[APP], { 'x-csrf-token': 'csrf_new' })
  assert.deepEqual(merged.observedHeadersByOrigin?.[API], {})
})

function deadRefreshPool(now: () => number) {
  const pool = new PersonaSessionPool({
    minRefreshIntervalMs: 5_000,
    failureBackoffBaseMs: 1_000,
    failureBackoffMaxMs: 1_000,
    circuitBreakerThreshold: 3,
    circuitBreakerOpenMs: 60_000,
    now,
  })
  let upstream = 0
  const session = (value: string): MintedPersonaSession => ({
    headerType: 'bearer',
    value,
    adapterUsed: 'json',
  })
  pool.register('alice', {
    session: session('tok_0'),
    allowlist: [APP],
    refresh: async () => ok(session(`tok_${++upstream}`)),
  })
  return { pool, upstream: () => upstream }
}

test('a refreshed session rejected before any success backs off and eventually opens the circuit', async () => {
  let now = 1_000_000
  const { pool, upstream } = deadRefreshPool(() => now)
  const clone = pool.clone('alice')
  assert.ok(clone)
  const scheduledRefresh = () => pool.refresh('alice', PERIODIC)

  assert.equal(await clone.reportUnauthorized(), 'refreshed')
  for (let attempts = 1; attempts < 3; attempts += 1) {
    now += 6_000 // Past the post-refresh pacing window.
    assert.equal(await clone.reportUnauthorized(), 'paced')
    assert.equal(await scheduledRefresh(), 'paced')
    now += 999
    assert.equal(await clone.reportUnauthorized(), 'paced')
    assert.equal(upstream(), attempts)
    now += 1
    assert.equal(await clone.reportUnauthorized(), 'refreshed')
  }

  now += 6_000
  assert.equal(await clone.reportUnauthorized(), 'circuit-open')
  assert.equal(await scheduledRefresh(), 'circuit-open')
  assert.equal(upstream(), 3, 'the dead-refresh loop stops after the breaker threshold')
})

test('noteSuccess on the current generation resets the dead-refresh streak; stale generations are ignored', async () => {
  let now = 1_000_000
  const { pool, upstream } = deadRefreshPool(() => now)
  for (let i = 0; i < 10; i += 1) {
    assert.equal(await pool.refresh('alice', expiredAt(pool.generation('alice'))), 'refreshed')
    assert.equal(pool.noteSuccess('alice', pool.generation('alice') - 1), false)
    assert.equal(pool.noteSuccess('alice', pool.generation('alice')), true)
    now += 6_000
  }
  assert.equal(upstream(), 10, 'sessions that prove themselves keep refreshing normally')
  // A forced periodic refresh is not an unauthorized report and is never charged.
  for (let i = 0; i < 5; i += 1) {
    assert.equal(await pool.refresh('alice', PERIODIC), 'refreshed')
    now += 6_000
  }
})

test('the session keeper failure streak survives a refresh and resets only on an observed success', async () => {
  const keeper = new PersonaSessionKeeper({ now: () => 0 })
  assert.equal(keeper.gate('run\0alice', '/a', 'status').consecutive, 1)
  await keeper.refresh('run\0alice', async () => ({ ok: true }), undefined)
  assert.equal(keeper.gate('run\0alice', '/a', 'status').consecutive, 2)
  keeper.noteSuccess('run\0alice', '/a')
  assert.equal(keeper.gate('run\0alice', '/a', 'status').consecutive, 1)
})

const bearer = (value: string): MintedPersonaSession => ({
  headerType: 'bearer',
  value,
  adapterUsed: 'json',
})

test('re-registering a handle replaces the renewer, tenant, and listener; never mints the prior identity', async () => {
  const pool = new PersonaSessionPool({ minRefreshIntervalMs: 0 })
  pool.register('alice', {
    session: bearer('tok_old_identity'),
    allowlist: [APP],
    tenantId: 'tenant-old',
    refresh: async () => ok(bearer('tok_old_identity_refreshed')),
    onRefreshError: () =>
      assert.fail('the prior identity listener must not survive re-registration'),
  })
  pool.register('alice', { session: bearer('tok_new_identity'), allowlist: [APP] })
  assert.equal(pool.tenantId('alice'), null)
  assert.equal(
    await pool.refresh('alice', expiredAt(2)),
    'unknown',
    'no renewer registered for the new identity',
  )
  assert.equal(pool.session('alice')?.value, 'tok_new_identity')
})

test('unscoped handles that spell a run-scoped label never resolve another run entry', () => {
  const pool = new PersonaSessionPool()
  pool.register('alice', { session: bearer('tok_run_b_alice'), allowlist: [APP] }, 'run-b')
  assert.equal(pool.has('run-b:alice'), false)
  assert.equal(pool.clone('run-b:alice'), null)
  pool.register('run-b:alice', { session: bearer('tok_unscoped'), allowlist: [APP] })
  assert.equal(
    pool.session('alice', 'run-b')?.value,
    'tok_run_b_alice',
    'no key collision overwrite',
  )
  assert.equal(pool.session('run-b:alice')?.value, 'tok_unscoped')
})

test('disposed clones and clones of an unregistered run fail closed (no credential after teardown)', async () => {
  const pool = new PersonaSessionPool()
  pool.register(
    'alice',
    { session: bearer('tok_run_a'), allowlist: [APP], refresh: async () => ok(bearer('x')) },
    'run-a',
  )
  const worker = pool.clone('alice', 'w1', 'run-a')
  const sibling = pool.clone('alice', 'w2', 'run-a')
  assert.ok(worker && sibling)
  assert.equal(worker.headersFor(APP)?.['Authorization'], 'Bearer tok_run_a')
  sibling.dispose()
  assert.equal(sibling.headersFor(APP), null)
  assert.equal(worker.headersFor(APP)?.['Authorization'], 'Bearer tok_run_a', 'siblings unaffected')
  pool.unregisterRun('run-a')
  assert.equal(worker.headersFor(APP), null)
  assert.deepEqual(worker.cookiesFor(APP), [])
  assert.equal(worker.storageFor(APP), null)
  assert.equal(
    await worker.reportUnauthorized(),
    'unknown',
    'a torn-down clone never drives a refresh',
  )
})
