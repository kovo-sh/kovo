/**
 * Rotation escrow is principal-bound (Rung-1, in-process real `RequestBroker` + table-driven transport, no network): a
 * `2xx` persona mutation response may carry ANOTHER principal's credential (an admin's `POST /api/users` receives the
 * new user's token) and a liveness probe is status-only, so the escrow only ever stores a JWT whose decoded `sub` /
 * `iss` claims match the persona's live JWT. The app accepts every token it issued, so an escrowed foreign token WOULD
 * answer the liveness probe alive.
 *
 * - foreign `sub`: never escrowed, never probed, never adopted — recovery re-mints (or degrades) instead.
 * - clean twin: a same-`sub` rotated JWT is still escrowed and adopted after confirmed session death.
 * - opaque live credential: no structural principal proof, nothing escrowed, recovery degrades.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import type { PersonaReauth } from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  carrierRotationCandidates,
  personaCredentialCarrier,
} from '../src/server/boundary/transport/persona-credential-carrier.ts'

const ORIGIN = 'https://app.escrow-principal.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const ADOPTED = 'auth.rotation_escrow_adopted'
const DEGRADED = 'broker.persona_auth.degraded'
const STATIC: PersonaReauth = { kind: 'static_unrecoverable', reason: 'static bearer' }

const b64u = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwt = (claims: Record<string, unknown>): string =>
  `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ ...claims, jti: randomBytes(8).toString('hex') })}.` +
  randomBytes(24).toString('base64url')

const bearerPersona = (secret: string): ResolvedPersona => ({
  id: 'p_admin',
  handle: 'admin',
  roleLabel: 'admin',
  originAllowlist: [ORIGIN],
  authKind: 'bearer',
  headerName: null,
  secret,
  canaryMarkers: [],
})

const jsonResponse = (body: unknown) => ({
  headers: {},
  body: JSON.stringify(body),
  mediaType: 'application/json',
})

/**
 * Real broker bound to the run's persona custody (`reauth` + a real session pool) over a table-driven app: every token
 * the app issued is accepted; `POST <mutation>` answers `201 { id: 7, token: issued }` and accepts `issued`.
 */
function harness(p: ResolvedPersona, reauth: PersonaReauth) {
  const runId = `run-escrow-principal-${randomUUID()}`
  const valid = new Set([p.secret])
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const wire: Array<{ method: string; path: string; token: string }> = []
  const storage: SecondOrderStore = {
    insertSecondOrderCanary: () => assert.fail('no canary'),
    event: (_run: string | null, kind: string, _msg: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail: detail ?? {} }),
  }
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 500,
    canRead: o => o === ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([['admin', p]]),
  }
  let issued = ''
  const json = { 'content-type': 'application/json' }
  const broker = new RequestBroker({
    storage,
    resolve: async () => [PUBLIC_ADDR],
    transport: async (url, _address, _signal, options) => {
      const token = /^Bearer (\S+)$/.exec(options?.headers?.Authorization ?? '')?.[1] ?? ''
      const method = options?.method ?? 'GET'
      wire.push({ method, path: url.pathname, token })
      if (!valid.has(token))
        return { status: 401, headers: json, body: '{"error":"unauthenticated"}' }
      if (method === 'POST') {
        valid.add(issued)
        return { status: 201, headers: json, body: JSON.stringify({ id: 7, token: issued }) }
      }
      return { status: 200, headers: json, body: '{"ok":true}' }
    },
  })
  const unbind = broker.bindRunPersonaCustody(runId, {
    reauth: new Map([['admin', reauth]]),
    pool: new PersonaSessionPool(),
  })
  const send = (method: 'GET' | 'POST', pathAndQuery: string) =>
    broker.executeHttp(
      {
        ...{
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null } as const,
          origin: ORIGIN,
          persona: 'admin',
          runId,
          method,
          pathAndQuery,
        },
        ...(method === 'POST' ? { body: '{"name":"new-user"}', headers: json } : {}),
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  /**
   * Liveness GET 200, then a `2xx` mutation whose response carries `token`; the persona's own credential is revoked
   * and `GET /api/orders` answers 401, confirming death on the liveness route. Returns the final response.
   */
  const escrowThenDie = async (mutation: string, token: string) => {
    assert.equal((await send('GET', '/api/me')).status, 200)
    issued = token
    assert.equal((await send('POST', mutation)).status, 201)
    valid.delete(p.secret)
    const mark = wire.length
    const res = await send('GET', '/api/orders')
    const probes = wire.slice(mark).filter(w => w.path === '/api/me' && w.token !== '')
    return { res, probes }
  }
  const kinds = () => events.map(e => e.kind)
  return { valid, escrowThenDie, kinds, dispose: () => (unbind(), broker.disposeRun(runId)) }
}

test('foreign-sub JWT from an admin mutation is never adopted; recovery re-mints the admin instead', async t => {
  const admin = jwt({ sub: 'admin-1', iss: 'loopback' })
  const foreign = jwt({ sub: 'user-42', iss: 'loopback' })
  const p = bearerPersona(admin)
  const carrier = personaCredentialCarrier(p)
  assert.ok(carrier)
  assert.deepEqual(carrierRotationCandidates(carrier, jsonResponse({ token: foreign })), [])

  const fresh = jwt({ sub: 'admin-1', iss: 'loopback' })
  let h: ReturnType<typeof harness> | undefined
  const remint: PersonaReauth = {
    kind: 'remint',
    mint: async () => {
      h?.valid.add(fresh) // the app's login issued the fresh credential
      return { secret: fresh }
    },
  }
  h = harness(p, remint)
  t.after(h.dispose)
  // The app accepts the foreign token: it would answer `alive` and be adopted had it been escrowed.
  const { res, probes } = await h.escrowThenDie('/api/users', foreign)
  assert.deepEqual(
    probes.map(w => w.token),
    [admin],
    'only the liveness death probe ran; no escrow candidate was probed',
  )
  assert.ok(!h.kinds().includes(ADOPTED))
  assert.equal(res.status, 200, 'the request retried on the re-minted admin credential')
  assert.equal(p.secret, fresh)

  const unrecoverable = bearerPersona(jwt({ sub: 'admin-1', iss: 'loopback' }))
  const original = unrecoverable.secret
  const dead = harness(unrecoverable, STATIC)
  t.after(dead.dispose)
  const out = await dead.escrowThenDie('/api/users', foreign)
  assert.equal(out.res.status, 401)
  assert.deepEqual(
    out.probes.map(w => w.token),
    [original],
  )
  assert.ok(!dead.kinds().includes(ADOPTED))
  assert.ok(dead.kinds().includes(DEGRADED))
  assert.equal(unrecoverable.secret, original, 'the persona never runs as the other user')
})

test('clean twin: a same-sub rotated JWT is still escrowed and adopted after confirmed death', async t => {
  const admin = jwt({ sub: 'admin-1', iss: 'loopback' })
  const rotated = jwt({ sub: 'admin-1', iss: 'loopback' })
  const p = bearerPersona(admin)
  const h = harness(p, STATIC)
  t.after(h.dispose)
  const { res, probes } = await h.escrowThenDie('/api/users', rotated)
  assert.deepEqual(
    probes.map(w => w.token),
    [admin, rotated],
  )
  assert.equal(res.status, 200, 'the request retried on the adopted rotation')
  assert.equal(h.kinds().filter(k => k === ADOPTED).length, 1)
  assert.equal(p.secret, rotated)
})

test('principal binding: issuer mismatch, missing sub and undecodable claims are not escrowable', () => {
  const admin = jwt({ sub: 'admin-1', iss: 'loopback' })
  const carrier = personaCredentialCarrier(bearerPersona(`Bearer ${admin}`))
  assert.ok(carrier)
  const otherIssuer = jwt({ sub: 'admin-1', iss: 'elsewhere' })
  const noIssuer = jwt({ sub: 'admin-1' })
  const noSub = jwt({ iss: 'loopback' })
  const garbled = `${b64u({ alg: 'HS256' })}.${'A'.repeat(24)}.${'B'.repeat(24)}`
  for (const token of [otherIssuer, noIssuer, noSub, garbled])
    assert.deepEqual(carrierRotationCandidates(carrier, jsonResponse({ token })), [], token)
  // A live JWT without a principal claim cannot bind anything either.
  const anonymous = personaCredentialCarrier(bearerPersona(`Bearer ${jwt({ scope: 'x' })}`))
  assert.ok(anonymous)
  assert.deepEqual(
    carrierRotationCandidates(anonymous, jsonResponse({ token: jwt({ scope: 'x' }) })),
    [],
  )
})

test('opaque live credential: nothing is escrowed and recovery degrades instead of adopting', async t => {
  const opaque = randomBytes(24).toString('hex')
  const p = bearerPersona(opaque)
  const issued = randomBytes(24).toString('hex')
  const carrier = personaCredentialCarrier(p)
  assert.ok(carrier)
  assert.deepEqual(carrierRotationCandidates(carrier, jsonResponse({ token: issued })), [])
  const h = harness(p, STATIC)
  t.after(h.dispose)
  const { res, probes } = await h.escrowThenDie('/api/account/regenerate', issued)
  assert.equal(res.status, 401)
  assert.deepEqual(
    probes.map(w => w.token),
    [opaque],
  )
  assert.ok(!h.kinds().includes(ADOPTED))
  assert.ok(h.kinds().includes(DEGRADED))
  assert.equal(p.secret, opaque)
})
