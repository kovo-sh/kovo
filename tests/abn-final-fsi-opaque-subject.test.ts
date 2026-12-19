/**
 * FSI subject on opaque isolated sessions: both isolated login generations ride OPAQUE bearer tokens; the subject's own
 * login response hands it an `id_token` whose `sub` is an INTEGER principal id. An actor round riding its own isolated
 * generation may end a session with an unverified JWT (`alg: none`, or `RS256` / `HS256` with a dummy signature the host
 * never verifies) whose string or integer `sub` equals that same-round subject principal. Fail-closed twins: a shared
 * vault persona `sub` (string and integer) on either carrier, an arbitrary `sub`, a sibling-round subject, and an
 * arbitrary sibling session id (`inv:unproven_member_always_denied`) all stay denied before the wire.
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

const APP_ORIGIN = 'https://opaque-session-app.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const ACTOR = 'admin_a'
const SUBJECT = 'member_b'
const SUBJECT_PRINCIPAL = 4217
const SHARED_PRINCIPAL = 9001

const b64 = (doc: object): string => Buffer.from(JSON.stringify(doc)).toString('base64url')
const dummySig = Buffer.from('dummy-signature-bytes').toString('base64url')
const jwt = (alg: string, claims: object): string =>
  `${b64({ alg, typ: 'JWT' })}.${b64(claims)}.${alg === 'none' ? '' : dummySig}`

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
      const opaque = `opaque_sess_${input.personaHandle}_${n}_7f3a9c`
      const idToken =
        input.personaHandle === SUBJECT
          ? [jwt('RS256', { sub: SUBJECT_PRINCIPAL, nonce: `n-${n}` })]
          : []
      return { headers: { Authorization: `Bearer ${opaque}` }, loginResponseValues: idToken }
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
  ({ method: 'POST', pathAndQuery: `/auth/logout?id_token_hint=${token}` }) as const

test('admitted: unverified RS256 / HS256 / alg:none JWT naming the opaque same-round subject (int or string sub)', async t => {
  const h = harness({ subjectSharedSecret: 'shared_subject_tok_bbbbbbbb' })
  t.after(h.dispose)
  assert.equal((await h.send(SUBJECT, 'r1:9', ME)).status, 200)
  assert.equal((await h.send(ACTOR, 'r1:9', ME)).status, 200)
  const ends = [
    logoutWith(jwt('RS256', { sub: SUBJECT_PRINCIPAL })),
    logoutWith(jwt('HS256', { sub: String(SUBJECT_PRINCIPAL) })),
    logoutWith(jwt('none', { sub: String(SUBJECT_PRINCIPAL) })),
    logoutWith(jwt('none', { sub: SUBJECT_PRINCIPAL })),
  ]
  for (const end of ends) assert.equal((await h.send(ACTOR, 'r1:9', end)).status, 200)
  assert.deepEqual(h.wire, ['/api/me', '/api/me', ...ends.map(e => e.pathAndQuery)])
})

test('denied: arbitrary sub, non-safe-integer sub, sibling-round subject and sibling session id', async t => {
  const h = harness({ subjectSharedSecret: 'shared_subject_tok_bbbbbbbb' })
  t.after(h.dispose)
  assert.equal((await h.send(SUBJECT, 'r2:9', ME)).status, 200)
  assert.equal((await h.send(SUBJECT, 'r1:9', ME)).status, 200)
  assert.equal((await h.send(ACTOR, 'r1:9', ME)).status, 200)
  assert.equal((await h.send(ACTOR, 'r3:9', ME)).status, 200)
  const denied: Array<[string, Pick<BrokerHttpRequest, 'method' | 'pathAndQuery'>]> = [
    ['r1:9', logoutWith(jwt('RS256', { sub: 77 }))],
    ['r1:9', logoutWith(jwt('none', { sub: 'usr_other_0001' }))],
    ['r1:9', logoutWith(jwt('RS256', { sub: SUBJECT_PRINCIPAL + 0.5 }))],
    ['r3:9', logoutWith(jwt('RS256', { sub: SUBJECT_PRINCIPAL }))],
    ['r1:9', { method: 'POST', pathAndQuery: '/auth/logout?sid=sibling_sess_cccccccc' }],
  ]
  for (const [session, req] of denied)
    await assert.rejects(
      h.send(ACTOR, session, req),
      BrokerDenied,
      `${session} ${req.pathAndQuery}`,
    )
  assert.deepEqual(h.wire, ['/api/me', '/api/me', '/api/me', '/api/me'])
})

test('denied: shared vault persona sub (string and integer) on unverified RS256 and alg:none', async t => {
  // The subject's SHARED vault credential attests SHARED_PRINCIPAL (an integer `sub`).
  const h = harness({ subjectSharedSecret: jwt('RS256', { sub: SHARED_PRINCIPAL, sid: 'shared' }) })
  t.after(h.dispose)
  assert.equal((await h.send(SUBJECT, 'r1:9', ME)).status, 200)
  assert.equal((await h.send(ACTOR, 'r1:9', ME)).status, 200)
  for (const sub of [SHARED_PRINCIPAL, String(SHARED_PRINCIPAL)])
    for (const alg of ['RS256', 'none'])
      await assert.rejects(
        h.send(ACTOR, 'r1:9', logoutWith(jwt(alg, { sub }))),
        BrokerDenied,
        `${alg} ${typeof sub}`,
      )
  // Subject principal smuggling the shared principal in another claim: denied.
  await assert.rejects(
    h.send(
      ACTOR,
      'r1:9',
      logoutWith(jwt('RS256', { sub: SUBJECT_PRINCIPAL, uid: SHARED_PRINCIPAL })),
    ),
    BrokerDenied,
  )
  // Clean twin: the same-round subject principal is still admitted beside the shared persona.
  const ok = logoutWith(jwt('RS256', { sub: SUBJECT_PRINCIPAL }))
  assert.equal((await h.send(ACTOR, 'r1:9', ok)).status, 200)
  assert.deepEqual(h.wire, ['/api/me', '/api/me', ok.pathAndQuery])
})

test('denied: subject integer principal colliding with the shared vault persona principal', async t => {
  const h = harness({ subjectSharedSecret: jwt('HS256', { sub: String(SUBJECT_PRINCIPAL) }) })
  t.after(h.dispose)
  assert.equal((await h.send(SUBJECT, 'r1:9', ME)).status, 200)
  assert.equal((await h.send(ACTOR, 'r1:9', ME)).status, 200)
  for (const alg of ['RS256', 'none'])
    await assert.rejects(
      h.send(ACTOR, 'r1:9', logoutWith(jwt(alg, { sub: SUBJECT_PRINCIPAL }))),
      BrokerDenied,
    )
  assert.deepEqual(h.wire, ['/api/me', '/api/me'])
})

/**
 * Truly JWT-free opaque subject (R2): every login hands only an opaque bearer token (`loginResponseValues: []`), and the
 * subject's principal id is attested ONLY by a `/me`-style JSON read-back on the round's isolated generations (no JWT /
 * `id_token` anywhere in any login or read-back). The shared vault sessions read `/api/me` too, attesting the shared
 * personas' own principal ids; those (and anything foreign) must never be admitted.
 */
const ACTOR_ROUND_PRINCIPAL = 5100
const SHARED_ACTOR_PRINCIPAL = 'usr_shared_admin_77'
const OPAQUE_SHARED_SUBJECT = 'shared_subject_opaque_bbbbbbbb'

function opaqueHarness() {
  const runId = `run-${randomUUID()}`
  const grant: Grant = {
    ...{ origin: APP_ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50 },
    ...{ canRead: o => o === APP_ORIGIN, audit: () => {}, isStateChangeApproved: () => true },
    personas: new Map([
      [ACTOR, persona(ACTOR, 'shared_actor_opaque_aaaaaaaa')],
      [SUBJECT, persona(SUBJECT, OPAQUE_SHARED_SUBJECT)],
    ]),
  }
  const identities = new Map<string, number | string>([
    ['Bearer shared_actor_opaque_aaaaaaaa', SHARED_ACTOR_PRINCIPAL],
    [`Bearer ${OPAQUE_SHARED_SUBJECT}`, SHARED_PRINCIPAL],
  ])
  const wire: Array<{ readonly path: string; readonly body: string }> = []
  let logins = 0
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async (input): Promise<IsolatedPersonaSession | null> => {
      const opaque = `opaque_sess_${input.personaHandle}_${++logins}_7f3a9c`
      const principal = input.personaHandle === SUBJECT ? SUBJECT_PRINCIPAL : ACTOR_ROUND_PRINCIPAL
      identities.set(`Bearer ${opaque}`, principal)
      return { headers: { Authorization: `Bearer ${opaque}` }, loginResponseValues: [] }
    },
    transport: async (url, _address, _signal, options) => {
      const auth = Object.entries(options?.headers ?? {}).find(
        ([k]) => k.toLowerCase() === 'authorization',
      )
      const id = url.pathname === '/api/me' ? identities.get(auth?.[1] ?? '') : undefined
      const body = id === undefined ? '{"ok":true}' : JSON.stringify({ id, role: `role-${id}` })
      assert.ok(!/eyJ/.test(body), 'read-back carries no JWT')
      wire.push({ path: `${url.pathname}${url.search}`, body: options?.body ?? '' })
      return { status: 200, headers: { 'content-type': 'application/json' }, body }
    },
  })
  const send = (
    handle: string,
    session: string | null,
    req: Pick<BrokerHttpRequest, 'method' | 'pathAndQuery'>,
  ) =>
    broker.executeHttp(
      {
        ...{ origin: APP_ORIGIN, persona: handle, runId, assignmentId: `a-${session ?? 'shared'}` },
        ...(session === null ? {} : { session: brokerSessionHandle(session) }),
        ...req,
      },
      grant,
      AbortSignal.timeout(2_000),
    )
  return { wire, send, dispose: () => broker.disposeRun(runId) }
}

/** Shared vault reads + the round's isolated generations' `/api/me` read-backs (the only principal attestation). */
async function attestOpaqueRound(
  h: ReturnType<typeof opaqueHarness>,
  round: string,
): Promise<void> {
  assert.equal((await h.send(ACTOR, null, ME)).status, 200)
  assert.equal((await h.send(SUBJECT, null, ME)).status, 200)
  assert.equal((await h.send(SUBJECT, round, ME)).status, 200)
  assert.equal((await h.send(ACTOR, round, ME)).status, 200)
}

test('admitted: JWT-free opaque login + /me read-back; unverified logout JWT naming the subject (int or string sub)', async t => {
  const h = opaqueHarness()
  t.after(h.dispose)
  await attestOpaqueRound(h, 'r1:9')
  const reads = h.wire.length
  const ends = [
    logoutWith(jwt('RS256', { sub: SUBJECT_PRINCIPAL })),
    logoutWith(jwt('HS256', { sub: String(SUBJECT_PRINCIPAL) })),
    logoutWith(jwt('none', { sub: SUBJECT_PRINCIPAL })),
  ]
  for (const end of ends)
    assert.equal((await h.send(ACTOR, 'r1:9', end)).status, 200, end.pathAndQuery)
  assert.deepEqual(
    h.wire.slice(reads).map(w => w.path),
    ends.map(e => e.pathAndQuery),
  )
})

test('denied: opaque round admits no shared persona sub, sibling sid, arbitrary or sibling-round sub', async t => {
  const h = opaqueHarness()
  t.after(h.dispose)
  await attestOpaqueRound(h, 'r1:9')
  assert.equal((await h.send(SUBJECT, 'r2:9', ME)).status, 200)
  const reads = h.wire.length
  const denied: Array<[string, Pick<BrokerHttpRequest, 'method' | 'pathAndQuery'>]> = [
    ['r1:9', logoutWith(jwt('RS256', { sub: SHARED_PRINCIPAL }))],
    ['r1:9', logoutWith(jwt('none', { sub: String(SHARED_PRINCIPAL) }))],
    ['r1:9', logoutWith(jwt('HS256', { sub: SHARED_ACTOR_PRINCIPAL }))],
    ['r1:9', logoutWith(jwt('RS256', { sub: SUBJECT_PRINCIPAL, uid: SHARED_PRINCIPAL }))],
    ['r1:9', logoutWith(jwt('RS256', { sub: 77 }))],
    ['r1:9', logoutWith(jwt('none', { sub: 'usr_other_0001' }))],
    ['r3:9', logoutWith(jwt('RS256', { sub: SUBJECT_PRINCIPAL }))],
    ['r1:9', { method: 'POST', pathAndQuery: '/auth/logout?sid=sibling_sess_cccccccc' }],
  ]
  for (const [session, req] of denied)
    await assert.rejects(
      h.send(ACTOR, session, req),
      BrokerDenied,
      `${session} ${req.pathAndQuery}`,
    )
  assert.deepEqual(h.wire.slice(reads), [], 'zero bytes on the wire for every denied end')
})

/** A compact JWS whose claims body is the raw JSON text `claimsJson` (duplicate keys preserved verbatim). */
const rawJwt = (alg: string, claimsJson: string): string =>
  `${b64({ alg, typ: 'JWT' })}.${Buffer.from(claimsJson).toString('base64url')}.${alg === 'none' ? '' : dummySig}`

test('denied: duplicate JSON keys in the JWS claims body never erase a shared principal (0 bytes on wire)', async t => {
  const h = opaqueHarness()
  t.after(h.dispose)
  await attestOpaqueRound(h, 'r1:9')
  const reads = h.wire.length
  for (const alg of ['RS256', 'none'])
    for (const claims of [
      `{"sub":${SHARED_PRINCIPAL},"sub":${SUBJECT_PRINCIPAL}}`,
      `{"sub":${SUBJECT_PRINCIPAL},"uid":${SHARED_PRINCIPAL},"uid":1}`,
      // Keys that only collide after JSON escape decoding.
      `{"sub":${SHARED_PRINCIPAL},"s\\u0075b":${SUBJECT_PRINCIPAL}}`,
      `{"\\u0073ub":${SHARED_PRINCIPAL},"sub":${SUBJECT_PRINCIPAL}}`,
      `{"sub":${SUBJECT_PRINCIPAL},"uid":${SHARED_PRINCIPAL},"\\u0075id":1}`,
    ])
      await assert.rejects(
        h.send(ACTOR, 'r1:9', logoutWith(rawJwt(alg, claims))),
        BrokerDenied,
        `${alg} ${claims}`,
      )
  assert.deepEqual(h.wire.slice(reads), [])
  // Clean twin: the same subject principal without duplicate keys is admitted.
  const ok = logoutWith(rawJwt('RS256', `{"sub":${SUBJECT_PRINCIPAL}}`))
  assert.equal((await h.send(ACTOR, 'r1:9', ok)).status, 200)
  assert.deepEqual(
    h.wire.slice(reads).map(w => w.path),
    [ok.pathAndQuery],
  )
})
