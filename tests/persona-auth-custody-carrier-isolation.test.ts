/**
 * C-LIVENESS-CARRIER (in-process, no network): a script-set credential header (an `X-API-Key` override probing an
 * API-key carrier on a cookie persona) answers for the caller's credential, never the persona's vault session. Its
 * `401` never re-fences, refreshes, re-mints, confirms death or quarantines another persona's mutation, and its `2xx`
 * never becomes the persona's liveness template. A `401` on the persona's own unmodified vault session on an
 * auth-gated liveness route still confirms death, blames the cross-persona mutation and re-mints.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { PersonaSessionKeeper } from '../src/server/boundary/auth/session-liveness.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
  type PersonaReauth,
  type RunPersonaCustodyBinding,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import { runPersonaSessionSentinel } from '../src/server/boundary/transport/persona-session-sentinel.ts'
import {
  NOT_RECOVERED,
  type PersonaRecoveryOutcome,
} from '../src/server/boundary/transport/broker-reauth-recovery.ts'

const ORIGIN = 'http://127.0.0.1:1'
const RUN = 'run-carrier-isolation'
const NO_HEADERS = { headers: {}, body: '', mediaType: 'application/json' }
const EXPIRED = { expired: true, reason: 'http_401' } as const
const OK_SIGNAL = { expired: false, reason: null } as const

const cookiePersona = (handle: string): ResolvedPersona =>
  ({
    id: `p_${handle}`,
    handle,
    headerName: null,
    authKind: 'cookie',
    secret: `sessionid=${handle}-s1`,
  }) as unknown as ResolvedPersona

type Verdict = 'alive' | 'dead' | 'drifted' | 'inconclusive'
function fakeHost(verdicts: Verdict[] = []) {
  let clock = 0
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const probed: string[] = []
  const host: CustodyHost = {
    probe: async liveness => {
      probed.push(liveness.template)
      return verdicts.shift() ?? 'inconclusive'
    },
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    reauthSignal: () => new AbortController().signal,
    now: () => clock,
  }
  const kinds = () => events.map(e => e.kind)
  return { host, events, probed, kinds, set: (ms: number) => void (clock = ms) }
}

function exchange(
  p: ResolvedPersona,
  x: { template: string; status: number; startedAt: number; method?: string },
  callerAuthHeaders: readonly string[] = [],
): CustodyExchange {
  const handle = String((p as { handle: string }).handle)
  const method = x.method ?? 'GET'
  return {
    ...{ runKey: RUN, personaKey: `${RUN}\0${handle}\0shared`, handle, persona: p },
    ...{ origin: ORIGIN, pathAndQuery: x.template, template: x.template, method },
    ...{ mutating: method !== 'GET', status: x.status, startedAt: x.startedAt },
    ...{ wireCookies: { sent: new Map(), jarAdopts: false }, callerAuthHeaders },
  }
}

/** Run-bound re-mint ADT for `handle` (counts every mint) + a pool that carries no clones. */
function bindRemint(custody: PersonaAuthCustody, handle: string) {
  const mints = { count: 0 }
  const reauth: PersonaReauth = {
    kind: 'remint',
    mint: async () => ({ secret: `sessionid=${handle}-s${(mints.count += 1) + 1}` }),
  }
  const pool = { has: () => false } as unknown as RunPersonaCustodyBinding['pool']
  custody.bindings.set(RUN, { reauth: new Map([[handle, reauth]]), pool })
  return mints
}

/** Drive the always-on sentinel exactly as the broker does (refresh = broker-wide re-auth, counted). */
async function sentinel(
  custody: PersonaAuthCustody,
  keeper: PersonaSessionKeeper,
  x: CustodyExchange,
  host: CustodyHost,
  refreshes: { count: number },
) {
  const p = x.persona as unknown as { secret: string }
  return runPersonaSessionSentinel({
    ...{ keeper, custody, exchange: x, signal: x.status === 401 ? EXPIRED : OK_SIGNAL },
    ...{ lease: null, callerRevocation: false, autoReauth: true, livenessProbe: false },
    response: NO_HEADERS,
    personaHeaders: { Cookie: p.secret },
    host,
    refresh: async (): Promise<PersonaRecoveryOutcome> => (refreshes.count++, NOT_RECOVERED),
    clearJoinedJar: () => {},
    callerSignal: undefined,
  })
}

test('a script-set X-API-Key 401 never kills the cookie session or quarantines another persona POST', async () => {
  const alice = cookiePersona('alice')
  const bob = cookiePersona('bob')
  const custody = new PersonaAuthCustody()
  const keeper = new PersonaSessionKeeper()
  const mints = bindRemint(custody, 'alice')
  const refreshes = { count: 0 }
  const h = fakeHost()
  const media = { template: '/api/v1/media', method: 'GET' }
  // Alice's vault cookie authenticates `/api/me`; the script's key authenticates `/api/v1/media` once.
  await sentinel(
    custody,
    keeper,
    exchange(alice, { template: '/api/me', status: 200, startedAt: 10 }),
    h.host,
    refreshes,
  )
  const keyOk = exchange(alice, { ...media, status: 200, startedAt: 20 }, ['x-api-key'])
  await sentinel(custody, keeper, keyOk, h.host, refreshes)
  h.set(30)
  const bobPost = { template: '/api/items', method: 'POST', status: 201, startedAt: 30 }
  await sentinel(custody, keeper, exchange(bob, bobPost), h.host, refreshes)
  h.set(40)
  // The script now probes the same route with a revoked key: 401 on Alice's exchange.
  const keyDenied = exchange(alice, { ...media, status: 401, startedAt: 40 }, ['x-api-key'])
  const result = await sentinel(custody, keeper, keyDenied, h.host, refreshes)

  assert.equal(result, null, 'no recovery: the override 401 is the script evidence, never retried')
  assert.equal(refreshes.count, 0, 'no broker-wide re-auth storm')
  assert.equal(mints.count, 0, 'no re-mint of the vault cookie session')
  assert.deepEqual(h.probed, [], 'no liveness probe, no promotion of the overridden route')
  assert.ok(h.kinds().includes('broker.persona_auth.caller_carrier_rejected'))
  for (const kind of [
    'broker.persona_dead',
    'broker.persona_auth.degraded',
    'broker.session_self_brick_quarantined',
  ])
    assert.ok(!h.kinds().includes(kind), `${kind} must not fire`)
  const hop = (handle: string, method: string, template: string) => ({
    ...{ runKey: RUN, handle, isolated: false, method, template, pathname: template },
    ...{ lane: null, origin: 'http://127.0.0.1:1' },
  })
  assert.equal(
    custody.preWireDenial(hop('bob', 'POST', '/api/items'), {}, 50),
    null,
    'bob POST not quarantined',
  )
  assert.equal(
    custody.preWireDenial(hop('alice', 'GET', '/api/me'), {}, 50),
    null,
    'alice not fenced',
  )
  assert.equal(
    (alice as unknown as { secret: string }).secret,
    'sessionid=alice-s1',
    'vault cookie untouched',
  )
  custody.disposeRun(RUN)
})

test('a caller-override 2xx never becomes the persona liveness template', async () => {
  const alice = cookiePersona('alice')
  const custody = new PersonaAuthCustody()
  const h = fakeHost(['alive'])
  // The override GET is Alice's FIRST 2xx GET: pre-fix it became the liveness template the vault cookie cannot pass.
  custody.observe(
    exchange(alice, { template: '/api/v1/media', status: 200, startedAt: 10 }, ['x-api-key']),
    NO_HEADERS,
    h.host,
  )
  custody.observe(
    exchange(alice, { template: '/api/me', status: 200, startedAt: 20 }),
    NO_HEADERS,
    h.host,
  )
  const vault401 = exchange(alice, { template: '/api/feed', status: 401, startedAt: 30 })
  const result = await custody.recover(
    vault401,
    { Cookie: 'sessionid=alice-s1' },
    undefined,
    false,
    h.host,
  )
  assert.equal(result.kind === 'recovered', false)
  assert.deepEqual(h.probed, ['/api/me'], 'only the vault-proven route is the liveness template')
  assert.ok(!h.kinds().includes('broker.persona_dead'))
  custody.disposeRun(RUN)
})

test('a real 401 on the unmodified vault session still confirms death, blames the mutation and re-mints', async () => {
  const alice = cookiePersona('alice')
  const bob = cookiePersona('bob')
  const custody = new PersonaAuthCustody()
  const keeper = new PersonaSessionKeeper()
  const mints = bindRemint(custody, 'alice')
  const refreshes = { count: 0 }
  const h = fakeHost()
  await sentinel(
    custody,
    keeper,
    exchange(alice, { template: '/api/me', status: 200, startedAt: 10 }),
    h.host,
    refreshes,
  )
  h.set(20)
  const bobPost = { template: '/api/items', method: 'POST', status: 201, startedAt: 20 }
  await sentinel(custody, keeper, exchange(bob, bobPost), h.host, refreshes)
  h.set(30)
  // The vault cookie itself is rejected on the auth-gated liveness route: the session is dead.
  const dead = exchange(alice, { template: '/api/me', status: 401, startedAt: 30 })
  const result = await sentinel(custody, keeper, dead, h.host, refreshes)

  assert.equal(
    result?.kind === 'recovered',
    true,
    'the re-minted cookie session rebuilds the persona headers',
  )
  assert.deepEqual(result, { kind: 'recovered', rebuilt: { Cookie: 'sessionid=alice-s2' } })
  assert.equal(mints.count, 1)
  assert.equal(refreshes.count, 0, 'a run-bound re-mint ADT replaces the broker-wide refresh')
  assert.ok(!h.kinds().includes('broker.persona_auth.caller_carrier_rejected'))
  const quarantine = h.events.find(e => e.kind === 'broker.session_self_brick_quarantined')
  assert.equal(quarantine?.detail.blamedPersona, 'bob')
  assert.ok(custody.selfBrickDenial(`${RUN}\0bob\0shared`, 'POST', '/api/items'))
  custody.disposeRun(RUN)
})
