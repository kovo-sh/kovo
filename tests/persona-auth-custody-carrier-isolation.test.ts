/**
 * C-LIVENESS-CARRIER (in-process real `RequestBroker`, table-driven transport, no network): a script-set credential
 * header (an `X-API-Key` override probing an API-key carrier on a cookie persona) answers for the caller's credential,
 * never the persona's vault session. Its `401` never re-fences, refreshes, re-mints, confirms death or quarantines
 * another persona's mutation, and its `2xx` never becomes the persona's liveness template. A `401` on the persona's
 * own unmodified vault session on an auth-gated liveness route still confirms death, blames the cross-persona
 * mutation and re-mints.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker-types.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import type { PersonaReauth } from '../src/server/boundary/transport/persona-auth-custody.ts'

const ORIGIN = 'https://app.carrier-isolation.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const GOOD_KEY = 'key_good_aaaaaaaaaaaa'
const REVOKED_KEY = 'key_revoked_bbbbbbbbbbbb'
/** A distinct send-time ms between steps (cross-persona blame orders a mutation after the last success). */
const tick = () => new Promise<void>(r => setTimeout(r, 3))

const cookiePersona = (handle: string): ResolvedPersona => ({
  id: `p_${handle}`,
  handle,
  roleLabel: handle,
  originAllowlist: [ORIGIN],
  authKind: 'cookie',
  headerName: null,
  secret: `sessionid=${handle}-s1`,
  canaryMarkers: [],
})

/**
 * Real broker over a table-driven app: the `sessionid` cookie authenticates every route but `/api/v1/media`, which
 * only an `X-API-Key` authenticates (`GOOD_KEY` 200, anything else 401); `/api/feed` is restricted (always 401).
 * `remint` binds a run-bound re-mint ADT for alice (real session pool); the broker-wide `reauth` only counts.
 */
function harness(opts: { remint: boolean }) {
  const runId = `run-carrier-isolation-${randomUUID()}`
  const valid = new Set(['sessionid=alice-s1', 'sessionid=bob-s1'])
  const counts = { mints: 0, refreshes: 0 }
  const wire: Array<{ method: string; path: string; cookie: string; key: string }> = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage: SecondOrderStore = {
    insertSecondOrderCanary: () => assert.fail('no canary'),
    event: (_run: string | null, kind: string, _msg: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail: detail ?? {} }),
  }
  const alice = cookiePersona('alice')
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 500,
    canRead: o => o === ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([
      ['alice', alice],
      ['bob', cookiePersona('bob')],
    ]),
  }
  const json = { 'content-type': 'application/json' }
  const broker = new RequestBroker({
    storage,
    resolve: async () => [PUBLIC_ADDR],
    reauth: async () => {
      counts.refreshes += 1
      return { kind: 'skipped', reason: 'no_handler' }
    },
    transport: async (url, _address, _signal, options) => {
      const headers = Object.fromEntries(
        Object.entries(options?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
      )
      const cookie = /sessionid=[\w-]+/.exec(headers.cookie ?? '')?.[0] ?? ''
      const key = headers['x-api-key'] ?? ''
      const method = options?.method ?? 'GET'
      wire.push({ method, path: url.pathname, cookie, key })
      const deny = { status: 401, headers: json, body: '{"error":"unauthenticated"}' }
      if (url.pathname === '/api/v1/media')
        return key === GOOD_KEY ? { status: 200, headers: json, body: '{"media":[]}' } : deny
      if (url.pathname === '/api/feed' || !valid.has(cookie)) return deny
      return { status: method === 'POST' ? 201 : 200, headers: json, body: '{"ok":true}' }
    },
  })
  let unbind = () => {}
  if (opts.remint) {
    const reauth: PersonaReauth = {
      kind: 'remint',
      mint: async () => {
        const secret = `sessionid=alice-s${(counts.mints += 1) + 1}`
        valid.add(secret)
        return { secret }
      },
    }
    unbind = broker.bindRunPersonaCustody(runId, {
      reauth: new Map([['alice', reauth]]),
      pool: new PersonaSessionPool(),
    })
  }
  const send = (
    persona: string,
    method: BrokerHttpRequest['method'],
    pathAndQuery: string,
    headers?: Record<string, string>,
  ) =>
    broker.executeHttp(
      {
        ...{
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null } as const,
          origin: ORIGIN,
          persona,
          runId,
          method,
          pathAndQuery,
        },
        ...(method === 'POST' ? { body: '{"name":"item"}' } : {}),
        ...(headers || method === 'POST' ? { headers: { ...json, ...headers } } : {}),
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  const kinds = () => events.map(e => e.kind)
  return {
    alice,
    valid,
    counts,
    wire,
    events,
    kinds,
    send,
    dispose: () => (unbind(), broker.disposeRun(runId)),
  }
}

test('a script-set X-API-Key 401 never kills the cookie session or quarantines another persona POST', async t => {
  const h = harness({ remint: true })
  t.after(h.dispose)
  // Alice's vault cookie authenticates `/api/me`; the script's key authenticates `/api/v1/media` once.
  assert.equal((await h.send('alice', 'GET', '/api/me')).status, 200)
  assert.equal(
    (await h.send('alice', 'GET', '/api/v1/media', { 'X-API-Key': GOOD_KEY })).status,
    200,
  )
  await tick()
  assert.equal((await h.send('bob', 'POST', '/api/items')).status, 201)
  await tick()
  // The script now probes the same route with a revoked key: 401 on Alice's exchange.
  const mark = h.wire.length
  const res = await h.send('alice', 'GET', '/api/v1/media', { 'X-API-Key': REVOKED_KEY })

  assert.equal(res.status, 401, 'the override 401 is the script evidence')
  assert.deepEqual(
    h.wire.slice(mark).map(w => `${w.method} ${w.path}`),
    ['GET /api/v1/media'],
    'never retried, no liveness probe, no promotion of the overridden route',
  )
  assert.equal(h.counts.refreshes, 0, 'no broker-wide re-auth storm')
  assert.equal(h.counts.mints, 0, 'no re-mint of the vault cookie session')
  assert.ok(h.kinds().includes('broker.persona_auth.caller_carrier_rejected'))
  for (const kind of [
    'broker.persona_dead',
    'broker.persona_auth.degraded',
    'broker.session_self_brick_quarantined',
  ])
    assert.ok(!h.kinds().includes(kind), `${kind} must not fire`)
  assert.equal((await h.send('bob', 'POST', '/api/items')).status, 201, 'bob POST not quarantined')
  assert.equal((await h.send('alice', 'GET', '/api/me')).status, 200, 'alice not fenced')
  assert.equal(h.alice.secret, 'sessionid=alice-s1', 'vault cookie untouched')
})

test('a caller-override 2xx never becomes the persona liveness template', async t => {
  const h = harness({ remint: false })
  t.after(h.dispose)
  // The override GET is Alice's FIRST 2xx GET: pre-fix it became the liveness template the vault cookie cannot pass.
  assert.equal(
    (await h.send('alice', 'GET', '/api/v1/media', { 'X-API-Key': GOOD_KEY })).status,
    200,
  )
  assert.equal((await h.send('alice', 'GET', '/api/me')).status, 200)
  const mark = h.wire.length
  assert.equal((await h.send('alice', 'GET', '/api/feed')).status, 401)
  assert.deepEqual(
    h.wire
      .slice(mark)
      .filter(w => w.cookie !== '' && w.path !== '/api/feed')
      .map(w => w.path),
    ['/api/me'],
    'only the vault-proven route is the liveness template',
  )
  assert.ok(!h.kinds().includes('broker.persona_dead'))
  assert.equal(h.alice.secret, 'sessionid=alice-s1')
})

test('a real 401 on the unmodified vault session still confirms death, blames the mutation and re-mints', async t => {
  const h = harness({ remint: true })
  t.after(h.dispose)
  assert.equal((await h.send('alice', 'GET', '/api/me')).status, 200)
  await tick()
  assert.equal((await h.send('bob', 'POST', '/api/items')).status, 201)
  await tick()
  // The vault cookie itself is rejected on the auth-gated liveness route: the session is dead.
  h.valid.delete('sessionid=alice-s1')
  const res = await h.send('alice', 'GET', '/api/me')

  assert.equal(
    res.status,
    200,
    'the re-minted cookie session rebuilds the persona headers and retries',
  )
  assert.equal(h.alice.secret, 'sessionid=alice-s2')
  assert.equal(h.wire.at(-1)?.cookie, 'sessionid=alice-s2', 'the retry rode the re-minted cookie')
  assert.equal(h.counts.mints, 1)
  assert.equal(h.counts.refreshes, 0, 'a run-bound re-mint ADT replaces the broker-wide refresh')
  assert.ok(!h.kinds().includes('broker.persona_auth.caller_carrier_rejected'))
  const quarantine = h.events.find(e => e.kind === 'broker.session_self_brick_quarantined')
  assert.equal(quarantine?.detail.blamedPersona, 'bob')
  const before = h.wire.length
  await assert.rejects(
    h.send('bob', 'POST', '/api/items'),
    (e: unknown) => e instanceof BrokerDenied && /^Quarantined: POST /.test(e.message),
  )
  assert.equal(h.wire.length, before, 'the quarantined mutation never reaches the wire')
})
