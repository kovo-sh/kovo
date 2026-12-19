/**
 * Forced-session-invalidation (FSI) subject `sub`: an actor round riding its OWN isolated login generation may end a
 * session with an unsigned `alg: none` JWT whose `sub` is the principal id attested by ANOTHER persona's isolated login
 * generation cached under the SAME round session key and origin (the round-owned FSI subject). Fail-closed twins: a
 * subject minted only in a sibling round, a subject principal that collides with a shared vault persona principal, the
 * shared vault persona's own principal, and an arbitrary sibling session id all stay denied before the wire.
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

const APP_ORIGIN = 'https://app.fsi-subject.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const ACTOR = 'admin_a'
const SUBJECT = 'member_b'
const ACTOR_PRINCIPAL = 'usr_actor_1a2b3c4d'
const SUBJECT_PRINCIPAL = 'usr_subject_5e6f7a8b'
const SHARED_PRINCIPAL = 'usr_shared_9c0d1e2f'

const b64 = (doc: object): string => Buffer.from(JSON.stringify(doc)).toString('base64url')
const signedJwt = (claims: object): string =>
  `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(claims)}.${Buffer.from('sig-bytes-0123456789').toString('base64url')}`
const unsignedJwt = (claims: object): string =>
  `${b64({ alg: 'none', typ: 'JWT' })}.${b64(claims)}.`

function persona(handle: string, secret: string): ResolvedPersona {
  return {
    ...{ id: `persona-${handle}`, handle, roleLabel: handle },
    ...{ originAllowlist: [APP_ORIGIN], authKind: 'bearer', headerName: null },
    ...{ secret, canaryMarkers: [] },
  }
}

function harness(opts: { readonly subjectSharedSecret: string }) {
  const runId = `run-${randomUUID()}`
  const grant: Grant = {
    ...{ origin: APP_ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50 },
    ...{ canRead: o => o === APP_ORIGIN, audit: () => {}, isStateChangeApproved: () => true },
    personas: new Map([
      [ACTOR, persona(ACTOR, 'shared_actor_tok_aaaaaaaa')],
      [SUBJECT, persona(SUBJECT, opts.subjectSharedSecret)],
    ]),
  }
  const wire: string[] = []
  let logins = 0
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async (input): Promise<IsolatedPersonaSession | null> => {
      const n = ++logins
      const sub = input.personaHandle === ACTOR ? ACTOR_PRINCIPAL : SUBJECT_PRINCIPAL
      const token = signedJwt({ sub, sid: `login-${n}` })
      return {
        headers: { Authorization: `Bearer ${token}` },
        loginResponseValues: [token, `refresh_tok_login_${n}_9c2e`],
      }
    },
    transport: async url => {
      wire.push(`${url.pathname}${url.search}`)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
    },
  })
  const send = (
    handle: string,
    session: string,
    req: Pick<BrokerHttpRequest, 'method' | 'pathAndQuery'>,
  ) =>
    broker.executeHttp(
      {
        ...{ origin: APP_ORIGIN, persona: handle, runId, assignmentId: `a-${session}` },
        ...{ session: brokerSessionHandle(session), ...req },
      },
      grant,
      AbortSignal.timeout(2_000),
    )
  return { wire, send, dispose: () => broker.disposeRun(runId) }
}

const ME = { method: 'GET', pathAndQuery: '/api/me' } as const
const logoutWith = (token: string) =>
  ({ method: 'POST', pathAndQuery: `/auth/logout?token=${token}` }) as const

test('admitted: alg:none JWT naming the same-round isolated subject generation principal', async t => {
  const h = harness({ subjectSharedSecret: 'shared_subject_tok_bbbbbbbb' })
  t.after(h.dispose)
  assert.equal((await h.send(SUBJECT, 'r1:9', ME)).status, 200)
  assert.equal((await h.send(ACTOR, 'r1:9', ME)).status, 200)
  const end = logoutWith(unsignedJwt({ sub: SUBJECT_PRINCIPAL }))
  assert.equal((await h.send(ACTOR, 'r1:9', end)).status, 200)
  assert.deepEqual(h.wire, ['/api/me', '/api/me', end.pathAndQuery])
})

test('denied: subject minted only in a sibling round, and arbitrary sibling session ids', async t => {
  const h = harness({ subjectSharedSecret: 'shared_subject_tok_bbbbbbbb' })
  t.after(h.dispose)
  assert.equal((await h.send(SUBJECT, 'r2:9', ME)).status, 200)
  assert.equal((await h.send(ACTOR, 'r1:9', ME)).status, 200)
  for (const req of [
    logoutWith(unsignedJwt({ sub: SUBJECT_PRINCIPAL })),
    logoutWith(unsignedJwt({ sub: 'usr_other_0001' })),
    { method: 'POST', pathAndQuery: '/auth/logout?sid=sibling_sess_cccccccc' } as const,
  ])
    await assert.rejects(h.send(ACTOR, 'r1:9', req), BrokerDenied, req.pathAndQuery)
  assert.deepEqual(h.wire, ['/api/me', '/api/me'])
})

test('denied: subject principal colliding with a shared vault persona, and the shared persona principal', async t => {
  // The subject's SHARED vault credential attests the same principal its isolated login attests.
  const h = harness({ subjectSharedSecret: signedJwt({ sub: SUBJECT_PRINCIPAL, sid: 'shared' }) })
  t.after(h.dispose)
  assert.equal((await h.send(SUBJECT, 'r1:9', ME)).status, 200)
  assert.equal((await h.send(ACTOR, 'r1:9', ME)).status, 200)
  await assert.rejects(
    h.send(ACTOR, 'r1:9', logoutWith(unsignedJwt({ sub: SUBJECT_PRINCIPAL }))),
    BrokerDenied,
  )
  const s = harness({ subjectSharedSecret: signedJwt({ sub: SHARED_PRINCIPAL, sid: 'shared' }) })
  t.after(s.dispose)
  assert.equal((await s.send(SUBJECT, 'r1:9', ME)).status, 200)
  assert.equal((await s.send(ACTOR, 'r1:9', ME)).status, 200)
  await assert.rejects(
    s.send(ACTOR, 'r1:9', logoutWith(unsignedJwt({ sub: SHARED_PRINCIPAL }))),
    BrokerDenied,
  )
  // Clean twin: the same-round subject principal is still admitted beside the shared persona.
  const ok = logoutWith(unsignedJwt({ sub: SUBJECT_PRINCIPAL }))
  assert.equal((await s.send(ACTOR, 'r1:9', ok)).status, 200)
  assert.deepEqual(h.wire, ['/api/me', '/api/me'])
  assert.deepEqual(s.wire, ['/api/me', '/api/me', ok.pathAndQuery])
})
