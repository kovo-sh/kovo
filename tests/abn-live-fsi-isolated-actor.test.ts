/**
 * Strict round-isolated provenance for a forced-session-invalidation (FSI) actor's logout: a `kovo-run --prove` round
 * that rides its OWN minted isolated login generation may end that session carrying a selector value its own login
 * response handed it (a refresh / storage token, `loginResponseValues`), or an unverified JWT (`alg: none` or a dummy
 * signature) whose `sub` is
 * the principal id that login's own minted JWT attests. Everything else stays denied before the wire: a sibling session
 * id, an arbitrary unattested value, a sibling round's login value, a shared vault persona logout, `{all:true}`, a
 * foreign principal id, and any JWT arm whose principal collides with a shared persona's principal.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker-types.ts'
import {
  brokerSessionHandle,
  type IsolatedPersonaSession,
} from '../src/server/broker-session-isolation.ts'

const APP_ORIGIN = 'https://app.fsi-actor.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const HANDLE = 'member_a'
const ISO_PRINCIPAL = 'usr_iso_7f3a91c2'

const b64 = (doc: object): string => Buffer.from(JSON.stringify(doc)).toString('base64url')
/** A server-minted (signed shape) JWT; the signature bytes are opaque to the broker. */
const signedJwt = (claims: object): string =>
  `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(claims)}.${Buffer.from('sig-bytes-0123456789').toString('base64url')}`
/** An unsigned (`alg: none`) compact JWT: empty signature segment. */
const unsignedJwt = (claims: object, alg = 'none'): string =>
  `${b64({ alg, typ: 'JWT' })}.${b64(claims)}.`

/** Login `n`'s own minted bearer JWT and the values only its own login response produced. */
const login = (n: number) => ({
  token: signedJwt({ sub: n === 1 ? ISO_PRINCIPAL : `usr_sibling_${n}`, sid: `login-${n}` }),
  refresh: `refresh_tok_login_${n}_9c2e`,
  observedSid: `obs_sid_login_${n}_4b7d`,
})

function harness(sharedSecret = 'shared_tok_aaaaaaaaaaaa', mintable = true) {
  const runId = `run-${randomUUID()}`
  const persona: ResolvedPersona = {
    ...{ id: `persona-${HANDLE}`, handle: HANDLE, roleLabel: 'member' },
    ...{ originAllowlist: [APP_ORIGIN], authKind: 'bearer', headerName: null },
    ...{ secret: sharedSecret, canaryMarkers: [] },
  }
  const grant: Grant = {
    ...{ origin: APP_ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50 },
    ...{ canRead: o => o === APP_ORIGIN, audit: () => {}, isStateChangeApproved: () => true },
    personas: new Map([[HANDLE, persona]]),
  }
  const wire: string[] = []
  let logins = 0
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async (): Promise<IsolatedPersonaSession | null> => {
      if (!mintable) return null // unisolatable: the request rides the shared vault persona session
      const minted = login(++logins)
      return {
        headers: { Authorization: `Bearer ${minted.token}` },
        loginResponseValues: [minted.token, minted.refresh, minted.observedSid],
      }
    },
    transport: async url => {
      wire.push(`${url.pathname}${url.search}`)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
    },
  })
  const send = (
    assignmentId: string,
    req: Omit<BrokerHttpRequest, 'origin' | 'persona' | 'runId' | 'assignmentId'>,
  ) =>
    broker.executeHttp(
      { origin: APP_ORIGIN, persona: HANDLE, runId, assignmentId, ...req },
      grant,
      AbortSignal.timeout(2_000),
    )
  return { wire, send, dispose: () => broker.disposeRun(runId) }
}

const ROUND = { session: brokerSessionHandle('r1:9') } as const
const SIBLING_ROUND = { session: brokerSessionHandle('r2:9') } as const
const own = login(1)
const sibling = login(2)

test('admitted: hint-free isolated logout and own-login values / own-principal unsigned JWT', async t => {
  const h = harness()
  t.after(h.dispose)
  const json = { 'content-type': 'application/json' }
  const reqs: readonly Pick<BrokerHttpRequest, 'method' | 'pathAndQuery' | 'body' | 'headers'>[] = [
    { method: 'POST', pathAndQuery: '/auth/logout' },
    { method: 'POST', pathAndQuery: `/auth/logout?sid=${own.observedSid}` },
    {
      method: 'POST',
      pathAndQuery: '/auth/logout',
      body: JSON.stringify({ refresh: own.refresh }),
      headers: json,
    },
    { method: 'DELETE', pathAndQuery: `/api/sessions/${own.observedSid}` },
    { method: 'POST', pathAndQuery: `/auth/logout?token=${unsignedJwt({ sub: ISO_PRINCIPAL })}` },
    {
      method: 'POST',
      pathAndQuery: `/auth/logout?token=${unsignedJwt({ sub: ISO_PRINCIPAL }, 'None')}`,
    },
    // A dummy-signature JWT naming the own principal: the host never verifies signatures, so it is judged like `alg: none`.
    { method: 'POST', pathAndQuery: `/auth/logout?token=${signedJwt({ sub: ISO_PRINCIPAL })}` },
    { method: 'POST', pathAndQuery: '/auth/logout', headers: { 'X-Session-Token': own.refresh } },
  ]
  for (const req of reqs) {
    const res = await h.send('a1', { ...req, ...ROUND })
    assert.equal(res.status, 200, JSON.stringify(req))
  }
  assert.deepEqual(
    h.wire,
    reqs.map(req => req.pathAndQuery),
  )
})

test('denied (0 FP): sibling / arbitrary / foreign-principal / bulk carriers never reach the wire', async t => {
  const h = harness()
  t.after(h.dispose)
  // The actor round mints login 1; the sibling round then mints login 2, whose values are host custody of the run.
  assert.equal(
    (await h.send('a1', { method: 'GET', pathAndQuery: '/api/me', ...ROUND })).status,
    200,
  )
  assert.equal(
    (await h.send('a2', { method: 'GET', pathAndQuery: '/api/me', ...SIBLING_ROUND })).status,
    200,
  )
  const denied: readonly Pick<BrokerHttpRequest, 'method' | 'pathAndQuery' | 'body' | 'headers'>[] =
    [
      { method: 'POST', pathAndQuery: '/auth/logout?sid=sibling_sess_cccccccc' },
      { method: 'POST', pathAndQuery: '/auth/logout?sid=unattested_value_77aa' },
      { method: 'POST', pathAndQuery: `/auth/logout?sid=${sibling.observedSid}` },
      { method: 'POST', pathAndQuery: `/auth/logout?refresh=${sibling.refresh}` },
      { method: 'POST', pathAndQuery: `/auth/logout?sid=${own.observedSid}&all=true` },
      { method: 'POST', pathAndQuery: '/auth/logout?sid=shared_tok_aaaaaaaaaaaa' },
      { method: 'POST', pathAndQuery: '/api/logout', body: JSON.stringify({ all: true }) },
      { method: 'POST', pathAndQuery: '/users/42/logout' },
      { method: 'POST', pathAndQuery: `/api/logout-all?sid=${own.observedSid}` },
      {
        method: 'POST',
        pathAndQuery: '/auth/logout',
        headers: { 'X-Session-Id': sibling.observedSid },
      },
      {
        method: 'POST',
        pathAndQuery: `/auth/logout?token=${unsignedJwt({ sub: 'usr_other_0001' })}`,
      },
      {
        method: 'POST',
        pathAndQuery: `/auth/logout?token=${unsignedJwt({ sub: 'usr_sibling_2' })}`,
      },
      {
        method: 'POST',
        pathAndQuery: `/auth/logout?token=${unsignedJwt({ sub: ISO_PRINCIPAL, sid: sibling.observedSid })}`,
      },
    ]
  for (const req of denied) {
    await assert.rejects(h.send('a1', { ...req, ...ROUND }), BrokerDenied, JSON.stringify(req))
  }
  assert.deepEqual(h.wire, ['/api/me', '/api/me'], 'no denied end reached the app')
  // Clean twin: the actor's own login value is still admitted after the sibling minted.
  const res = await h.send('a1', {
    method: 'POST',
    pathAndQuery: `/auth/logout?sid=${own.observedSid}`,
    ...ROUND,
  })
  assert.equal(res.status, 200)
})

test('denied: the shared vault persona session and an unisolatable persona never log out', async t => {
  const h = harness()
  t.after(h.dispose)
  // The round's isolated login exists, but the request rides the SHARED persona session (no round session).
  assert.equal(
    (await h.send('a1', { method: 'GET', pathAndQuery: '/api/me', ...ROUND })).status,
    200,
  )
  for (const pathAndQuery of ['/auth/logout', `/auth/logout?sid=${own.observedSid}`])
    await assert.rejects(h.send('a1', { method: 'POST', pathAndQuery }), BrokerDenied, pathAndQuery)
  const u = harness(undefined, false)
  t.after(u.dispose)
  for (const pathAndQuery of ['/auth/logout', `/auth/logout?sid=${own.observedSid}`])
    await assert.rejects(
      u.send('a1', { method: 'POST', pathAndQuery, ...ROUND }),
      BrokerDenied,
      pathAndQuery,
    )
  assert.deepEqual(h.wire, ['/api/me'])
  assert.deepEqual(u.wire, [])
})

test('denied: an unsigned JWT whose principal collides with the shared vault persona principal', async t => {
  // The shared persona's own credential attests the SAME principal: a principal-addressed end could reach it.
  const h = harness(signedJwt({ sub: ISO_PRINCIPAL, sid: 'shared-login' }))
  t.after(h.dispose)
  const token = unsignedJwt({ sub: ISO_PRINCIPAL })
  await assert.rejects(
    h.send('a1', { method: 'POST', pathAndQuery: `/auth/logout?token=${token}`, ...ROUND }),
    BrokerDenied,
  )
  // The round's own login value is still proven (it collides with no foreign custody value).
  const res = await h.send('a1', {
    method: 'POST',
    pathAndQuery: `/auth/logout?sid=${own.observedSid}`,
    ...ROUND,
  })
  assert.equal(res.status, 200)
  assert.deepEqual(h.wire, [`/auth/logout?sid=${own.observedSid}`])
})
