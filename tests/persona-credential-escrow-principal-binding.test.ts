/**
 * Rotation escrow is principal-bound (Rung-1, in-process, no network): a `2xx` persona mutation response may carry
 * ANOTHER principal's credential (an admin creating a user receives the new user's token) and a liveness probe is
 * status-only, so the escrow only ever stores a JWT whose decoded `sub` / `iss` claims match the persona's live JWT.
 *
 * - foreign `sub`: never escrowed, never probed, never adopted — recovery re-mints (or degrades) instead.
 * - clean twin: a same-`sub` rotated JWT is still escrowed and adopted after confirmed session death.
 * - opaque live credential: no structural principal proof, nothing escrowed, recovery degrades.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
  type PersonaReauth,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  carrierRotationCandidates,
  personaCredentialCarrier,
} from '../src/server/boundary/transport/persona-credential-carrier.ts'

const ORIGIN = 'http://127.0.0.1:1'
const RUN = 'run-escrow-principal'
const ADOPTED = 'auth.rotation_escrow_adopted'
const DEGRADED = 'broker.persona_auth.degraded'

const b64u = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwt = (claims: Record<string, unknown>): string =>
  `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ ...claims, jti: randomBytes(8).toString('hex') })}.` +
  randomBytes(24).toString('base64url')

const bearerPersona = (secret: string): ResolvedPersona =>
  ({
    id: 'p_admin',
    handle: 'admin',
    roleLabel: 'admin',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret,
    canaryMarkers: [],
  }) as ResolvedPersona

type Verdict = 'alive' | 'dead' | 'drifted' | 'inconclusive'
function fakeHost(verdicts: Verdict[]) {
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const probes: Array<string | null> = []
  const host: CustodyHost = {
    probe: async (_liveness, headers) => {
      probes.push(headers ? JSON.stringify(headers) : null)
      return verdicts.shift() ?? 'inconclusive'
    },
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    reauthSignal: () => new AbortController().signal,
    now: () => 10_000,
  }
  return { host, probes, kinds: () => events.map(e => e.kind) }
}

function exchange(
  p: ResolvedPersona,
  opts: { template: string; status: number; startedAt: number; method?: string },
): CustodyExchange {
  const method = opts.method ?? 'GET'
  return {
    runKey: RUN,
    personaKey: `${RUN}\0admin\0shared`,
    handle: 'admin',
    persona: p,
    origin: ORIGIN,
    pathAndQuery: opts.template,
    template: opts.template,
    method,
    mutating: method !== 'GET',
    status: opts.status,
    startedAt: opts.startedAt,
    wireCookies: { sent: new Map(), jarAdopts: false },
    callerAuthHeaders: [],
  }
}

const NO_RESPONSE = { headers: {}, body: '', mediaType: 'application/json' }
const jsonResponse = (body: unknown) => ({
  headers: {},
  body: JSON.stringify(body),
  mediaType: 'application/json',
})

/** Liveness GET 200, then a `2xx` mutation whose response carries `issued`; then a 401 confirms death. */
async function escrowThenDie(
  p: ResolvedPersona,
  issued: string,
  reauth: PersonaReauth,
  verdicts: Verdict[],
) {
  const custody = new PersonaAuthCustody()
  const fake = fakeHost(verdicts)
  custody.observe(
    exchange(p, { template: '/api/me', status: 200, startedAt: 1 }),
    NO_RESPONSE,
    fake.host,
  )
  custody.observe(
    exchange(p, { template: '/api/users', status: 201, startedAt: 2, method: 'POST' }),
    jsonResponse({ id: 7, token: issued }),
    fake.host,
  )
  const headers = { Authorization: p.secret }
  const out = await custody.recover(
    exchange(p, { template: '/api/orders', status: 401, startedAt: 3 }),
    headers,
    reauth,
    false,
    fake.host,
  )
  return { out, ...fake }
}

test('foreign-sub JWT from an admin mutation is never adopted; recovery re-mints the admin instead', async () => {
  const admin = jwt({ sub: 'admin-1', iss: 'loopback' })
  const foreign = jwt({ sub: 'user-42', iss: 'loopback' })
  const p = bearerPersona(`Bearer ${admin}`)
  const carrier = personaCredentialCarrier(p)
  assert.ok(carrier)
  assert.deepEqual(carrierRotationCandidates(carrier, jsonResponse({ token: foreign })), [])

  const fresh = jwt({ sub: 'admin-1', iss: 'loopback' })
  const reauth: PersonaReauth = { kind: 'remint', mint: async () => ({ secret: fresh }) }
  // A second `alive` verdict would adopt the foreign token if it had been escrowed.
  const { out, probes, kinds } = await escrowThenDie(p, foreign, reauth, ['dead', 'alive'])
  assert.equal(
    probes.length,
    1,
    'only the liveness death probe ran; no escrow candidate was probed',
  )
  assert.ok(!kinds().includes(ADOPTED))
  assert.deepEqual(out, { kind: 'recovered', rebuilt: { Authorization: `Bearer ${fresh}` } })
  assert.equal(p.secret, `Bearer ${fresh}`)

  const unrecoverable = bearerPersona(`Bearer ${admin}`)
  const dead = await escrowThenDie(
    unrecoverable,
    foreign,
    { kind: 'static_unrecoverable', reason: 'static bearer' },
    ['dead', 'alive'],
  )
  assert.equal(dead.out.kind === 'recovered', false)
  assert.ok(!dead.kinds().includes(ADOPTED))
  assert.ok(dead.kinds().includes(DEGRADED))
  assert.equal(unrecoverable.secret, `Bearer ${admin}`, 'the persona never runs as the other user')
})

test('clean twin: a same-sub rotated JWT is still escrowed and adopted after confirmed death', async () => {
  const admin = jwt({ sub: 'admin-1', iss: 'loopback' })
  const rotated = jwt({ sub: 'admin-1', iss: 'loopback' })
  const p = bearerPersona(`Bearer ${admin}`)
  const { out, probes, kinds } = await escrowThenDie(
    p,
    rotated,
    { kind: 'static_unrecoverable', reason: 'static bearer' },
    ['dead', 'alive'],
  )
  assert.equal(probes.length, 2)
  assert.deepEqual(out, { kind: 'recovered', rebuilt: { Authorization: `Bearer ${rotated}` } })
  assert.equal(kinds().filter(k => k === ADOPTED).length, 1)
  assert.equal(p.secret, `Bearer ${rotated}`)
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

test('opaque live credential: nothing is escrowed and recovery degrades instead of adopting', async () => {
  const opaque = randomBytes(24).toString('hex')
  const p = bearerPersona(opaque)
  const issued = randomBytes(24).toString('hex')
  const carrier = personaCredentialCarrier(p)
  assert.ok(carrier)
  assert.deepEqual(carrierRotationCandidates(carrier, jsonResponse({ token: issued })), [])
  const custody = new PersonaAuthCustody()
  const fake = fakeHost(['dead', 'alive'])
  custody.observe(
    exchange(p, { template: '/api/me', status: 200, startedAt: 1 }),
    NO_RESPONSE,
    fake.host,
  )
  custody.observe(
    exchange(p, { template: '/api/account/regenerate', status: 200, startedAt: 2, method: 'POST' }),
    jsonResponse({ token: issued }),
    fake.host,
  )
  const out = await custody.recover(
    exchange(p, { template: '/api/orders', status: 401, startedAt: 3 }),
    { Authorization: `Bearer ${opaque}` },
    { kind: 'static_unrecoverable', reason: 'static bearer' },
    false,
    fake.host,
  )
  assert.equal(out.kind === 'recovered', false)
  assert.equal(fake.probes.length, 1)
  assert.ok(!fake.kinds().includes(ADOPTED))
  assert.ok(fake.kinds().includes(DEGRADED))
  assert.equal(p.secret, opaque)
})
