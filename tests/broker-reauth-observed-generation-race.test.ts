/**
 * Broker re-auth stale-generation dedup: the custody's heal clock, then the pool generation the request carried. Two requests depart under credential generation N; A's 401 refreshes
 * N -> N+1 (the custody records the heal). B's slower 401 was SENT before that heal: it is stale-generation evidence
 * and retries once on N+1 without a second upstream re-login (custody `stale_generation_retry`, or — when B's send
 * and the heal share a clock tick — the pool's `'already-fresh'` for the older generation B carried).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import type { PersonaSessionRefreshOutcome } from '../src/server/boundary/auth/persona-auth-types.ts'
import { poolRefreshToReauthOutcome } from '../src/server/boundary/auth/session-liveness.ts'
import { expiredAt } from './helpers/refresh-trigger.ts'
import { ok } from '../src/server/core/fx/result.ts'

const APP_ORIGIN = 'https://app.observed-gen-race.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const HANDLE = 'member_a'

function tokenSession(token: string): MintedPersonaSession {
  return { headerType: 'bearer', value: token, adapterUsed: 'json' } as MintedPersonaSession
}

/** Persona whose session reads live through one shared pool clone (models the run-session persona clone). */
function setup() {
  const pool = new PersonaSessionPool({ minRefreshIntervalMs: 5_000 })
  let mints = 0
  pool.register(HANDLE, {
    session: tokenSession('tok_gen1_aaaaaaaa'),
    allowlist: [APP_ORIGIN],
    refresh: async () => ok(tokenSession(`tok_gen${++mints + 1}_bbbbbbbb`)),
  })
  const clone = pool.clone(HANDLE)!
  const header = (): string => clone.headersFor(APP_ORIGIN)?.['Authorization'] ?? ''
  const persona: ResolvedPersona = {
    id: `persona-${HANDLE}`,
    handle: HANDLE,
    roleLabel: 'member:tenant-a',
    originAllowlist: [APP_ORIGIN],
    authKind: 'login',
    headerName: 'Authorization',
    secret: 'pw',
    canaryMarkers: [],
    session: {
      headerType: 'bearer',
      adapterUsed: 'json',
      get value() {
        return header().replace(/^Bearer /, '')
      },
      get generation() {
        return clone.servedGeneration
      },
    },
  }
  const grant: Grant = {
    origin: APP_ORIGIN,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === APP_ORIGIN,
    audit: () => {},
    personas: new Map([[HANDLE, persona]]),
  }
  return { pool, grant }
}

test(
  'slow sibling 401 sent under gen N retries as already-fresh after a fast sibling refreshed to N+1',
  { timeout: 2_000 },
  async t => {
    const { pool, grant } = setup()
    const outcomes: PersonaSessionRefreshOutcome[] = []
    let staleArrivals = 0
    let releaseSecondStale!: () => void
    const secondStaleHeld = new Promise<void>(resolve => (releaseSecondStale = resolve))
    let releaseFirstStale!: () => void
    const bothDeparted = new Promise<void>(resolve => (releaseFirstStale = resolve))
    const sentTokens: string[] = []
    const unauthorized = {
      status: 401,
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }

    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDR],
      reauth: async (handle, runId, _origin, options) => {
        const outcome = await pool.refresh(handle, options.trigger, runId, options)
        outcomes.push(outcome)
        return poolRefreshToReauthOutcome(outcome)
      },
      transport: async (_url, _address, _signal, options) => {
        const headers = options?.headers ?? {}
        const auth =
          Object.entries(headers).find(([k]) => k.toLowerCase() === 'authorization')?.[1] ?? ''
        sentTokens.push(auth.includes('gen1') ? 'gen1' : 'fresh')
        if (!auth.includes('gen1')) {
          releaseSecondStale() // A's retry on the refreshed credential hit the wire: N+1 is now served
          return {
            status: 200,
            headers: { 'content-type': 'application/json' },
            body: '{"ok":true}',
          }
        }
        staleArrivals += 1
        if (staleArrivals === 1) {
          await bothDeparted // A's 401 waits until B departed under the same stale gen N
          return unauthorized
        }
        releaseFirstStale()
        await secondStaleHeld // B's 401 is slow: it lands after A refreshed and re-synced the clone
        return unauthorized
      },
    })
    t.after(() => broker.closeTransport())

    const req: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: APP_ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/me',
      persona: HANDLE,
    }
    const [a, b] = await Promise.all([
      broker.executeHttp(req, grant, AbortSignal.timeout(1_500)),
      broker.executeHttp(req, grant, AbortSignal.timeout(1_500)),
    ])

    assert.equal(a.status, 200, 'fast sibling retries on the refreshed credential')
    assert.equal(
      b.status,
      200,
      'slow sibling is not surfaced as a spurious stale-credential denial',
    )
    assert.equal(outcomes[0], 'refreshed', 'the fast sibling re-logs in once')
    assert.ok(
      outcomes.slice(1).every(o => o === 'already-fresh'),
      `the stale sibling never triggers a second re-login: ${outcomes.join(',')}`,
    )
    if (outcomes.length === 1)
      assert.equal(broker.personaAuthCounters('default').stale_gen_retried, 1)
    assert.equal(pool.refreshCount(HANDLE), 1, 'exactly one upstream re-login')
    assert.equal(pool.generation(HANDLE), 2)
    assert.deepEqual(
      sentTokens.filter(s => s === 'fresh').length,
      2,
      'both retries ride the N+1 credential',
    )
  },
)

test(
  'a 401 on the latest credential inside minRefreshIntervalMs never re-logs in (no IdP thrash)',
  { timeout: 2_000 },
  async t => {
    const { pool, grant } = setup()
    assert.equal(await pool.refresh(HANDLE, expiredAt(1)), 'refreshed')
    const outcomes: PersonaSessionRefreshOutcome[] = []
    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDR],
      reauth: async (handle, runId, _origin, { trigger }) => {
        const outcome = await pool.refresh(handle, trigger, runId)
        outcomes.push(outcome)
        return poolRefreshToReauthOutcome(outcome)
      },
      transport: async () => ({
        status: 401,
        headers: { 'content-type': 'application/json' },
        body: '{}',
      }),
    })
    t.after(() => broker.closeTransport())
    const res = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/me',
        persona: HANDLE,
      },
      grant,
      AbortSignal.timeout(1_500),
    )
    assert.equal(res.status, 401)
    assert.deepEqual(
      outcomes,
      ['paced'],
      'the refreshed credential itself was rejected: paced, never reported fresh',
    )
    assert.equal(pool.refreshCount(HANDLE), 1)
  },
)

function deferredRefreshPool() {
  const pool = new PersonaSessionPool({ minRefreshIntervalMs: 0 })
  let release: (session: MintedPersonaSession | null) => void = () =>
    assert.fail('refresh not started')
  let calls = 0
  pool.register(
    HANDLE,
    {
      session: tokenSession('tok_gen1_aaaaaaaa'),
      allowlist: [APP_ORIGIN],
      refresh: () => {
        calls += 1
        return new Promise((resolve, reject) => {
          release = session =>
            session ? resolve(ok(session)) : reject(new Error('The renewal stored no session.'))
        })
      },
    },
    'run-r',
  )
  return { pool, release: (s: MintedPersonaSession | null) => release(s), calls: () => calls }
}

test('an in-flight refresh settling after rotate() never overwrites the rotated credential', async () => {
  const { pool, release } = deferredRefreshPool()
  const pending = pool.refresh(HANDLE, expiredAt(1), 'run-r')
  const rotatedGen = pool.rotate(HANDLE, tokenSession('tok_adopted_cccccccc'), 'run-r')
  release(tokenSession('tok_stale_refresh_dddd'))
  assert.equal(await pending, 'already-fresh', 'caller retries on the rotated credential')
  assert.equal(pool.session(HANDLE, 'run-r')?.value, 'tok_adopted_cccccccc')
  assert.equal(pool.generation(HANDLE, 'run-r'), rotatedGen)
  assert.equal(pool.refreshCount(HANDLE, 'run-r'), 0)
})

test('a superseded in-flight refresh failure is not charged to the rotated credential', async () => {
  const { pool, release, calls } = deferredRefreshPool()
  const pending = pool.refresh(HANDLE, expiredAt(1), 'run-r')
  const gen = pool.rotate(HANDLE, tokenSession('tok_adopted_cccccccc'), 'run-r')!
  release(null)
  assert.equal(await pending, 'already-fresh')
  const next = pool.refresh(HANDLE, expiredAt(gen), 'run-r')
  assert.equal(calls(), 2, 'no backoff charged: the rotated credential refreshes immediately')
  release(tokenSession('tok_gen3_eeeeeeee'))
  assert.equal(await next, 'refreshed')
})

test('an in-flight refresh settling after the run is unregistered commits nothing', async () => {
  const { pool, release } = deferredRefreshPool()
  const clone = pool.clone(HANDLE, 'w1', 'run-r')!
  const pending = clone.reportUnauthorized()
  pool.unregisterRun('run-r')
  release(tokenSession('tok_after_teardown_ff'))
  assert.equal(await pending, 'unknown')
  assert.equal(clone.headersFor(APP_ORIGIN), null)
  assert.equal(pool.has(HANDLE, 'run-r'), false)
})
