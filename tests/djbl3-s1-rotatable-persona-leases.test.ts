/**
 * DJ-BL3 S1 (real in-process `RequestBroker` + real custody, a table-driven app transport and a real `127.0.0.1`
 * form-login server for round logins, < 1s): rotatable per-round persona leases replace the session-destructive path
 * vocabulary.
 *
 * TP-1 (`variant_arm`):
 *  - an `admin_mutation` state-changing hop naming an ACTIVE prove lease's wire-attested own principal id is refused
 *    before the wire (`lane_isolation`);
 *  - a rotatable round lease whose own session dies on an arbitrary non-English route (`/abmelden`) re-mints ONCE and
 *    the retry never re-mints again;
 *  - a shared persona's cookie kill that a broker-wide re-auth silently healed (`noteRefreshed`) quarantines the route
 *    for every shared persona (`broker.session_route_quarantined`).
 * CT-1 (`clean_twin_negative_control`): an admin `GET`, an admin write to an unrelated principal, a released round and
 * a non-admin lane are admitted; a refresh with no cookie kill quarantines nothing; the half-open degraded fence lets
 * exactly ONE probe out and re-arms; a disposed run ignores late lease updates.
 * Resume: a run sealed again under a disposed id records its leases and session-ending rounds again, and a release the
 * disposed session still held ends none of them.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { ReauthOutcome } from '../src/server/boundary/auth/session-liveness.ts'
import { egressUniverseOf } from '../src/server/core/ids/exchange-universe.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { PersonaAuthCustody } from '../src/server/boundary/transport/persona-auth-custody.ts'
import type { PersonaLane } from '../src/server/boundary/transport/persona-round-lease.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import {
  type LabWireRequest,
  type LabWireReply,
  labPersona,
  labTemplate,
  personaBrokerLab,
  tick,
} from './helpers/persona-broker-lab.ts'
import { loopbackLoginApp } from './helpers/persona-loopback-login-lab.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const ORIGIN = 'http://127.0.0.1:1'
const RUN = 'run-djbl3-s1'
const PRINCIPAL_A_ID = 'pa-7f3a9c2e'
const PRINCIPAL_B_ID = 'pb-1d4e8b60'
const INTERVAL = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
const CLEARED = { 'set-cookie': 'sid=; Max-Age=0; Path=/' }
const REFRESHED: ReauthOutcome = { kind: 'refreshed' }
const ROUND = { session: brokerSessionHandle('r1:1') }

const noTruncation = { event: () => assert.fail('no truncation') }

const hop = (lane: PersonaLane | null, method: string, path: string, handle = 'admin') => ({
  ...{ runKey: RUN, handle, lane, isolated: false, method, origin: ORIGIN },
  universe: egressUniverseOf(null),
  ...{ template: `${ORIGIN}\0${path}\0${method}`, pathname: path },
})

/** `principal_a` and `principal_b` read the caller-relative identity route: each own id is wire-attested. */
function attestedCustody(): PersonaAuthCustody {
  const custody = new PersonaAuthCustody()
  for (const [handle, id] of [
    ['principal_a', PRINCIPAL_A_ID],
    ['principal_b', PRINCIPAL_B_ID],
  ] as const)
    custody.selfPrincipals.observe(
      { runKey: RUN, handle, origin: ORIGIN, pathAndQuery: '/api/me', method: 'GET', status: 200 },
      { body: JSON.stringify({ id, username: handle }), mediaType: 'application/json' },
      noTruncation,
    )
  return custody
}

const proveLease = (custody: PersonaAuthCustody, handle = 'principal_a', roundKey = 'r1:1') =>
  custody.leases.acquire({
    ...{ runKey: RUN, lane: 'prove', handle, assignmentId: 'w1', roundKey, origin: ORIGIN },
    isolatedKey: `session:w1:${roundKey}`,
  })

describe('variant_arm: Tier A lane isolation', () => {
  test('an admin_mutation write naming an active prove persona principal is denied LANE_ISOLATION', () => {
    const custody = attestedCustody()
    proveLease(custody)
    for (const method of ['PATCH', 'POST', 'DELETE', 'QUERY']) {
      const denial = custody.preWireDenial(
        hop('admin_mutation', method, `/api/users/${PRINCIPAL_A_ID}`),
        {},
        0,
      )
      assert.equal(denial?.code, 'lane_isolation', method)
      assert.match(denial?.message ?? '', /^LANE_ISOLATION: /, method)
      assert.match(denial?.message ?? '', /persona "principal_a"/, method)
    }
    // Anonymous admin setup hops (no persona) are lane-isolated too.
    const anon = { ...hop('admin_mutation', 'PATCH', `/api/users/${PRINCIPAL_A_ID}`), handle: null }
    assert.match(custody.preWireDenial(anon, {}, 0)?.message ?? '', /^LANE_ISOLATION: /)
    custody.disposeRun(RUN)
  })
})

describe('clean_twin_negative_control: Tier A lane isolation', () => {
  test('admin GET, an unrelated principal, other lanes and a released round are admitted', () => {
    const custody = attestedCustody()
    proveLease(custody)
    const target = `/api/users/${PRINCIPAL_A_ID}`
    assert.equal(custody.preWireDenial(hop('admin_mutation', 'GET', target), {}, 0), null)
    // principal_b is attested but holds no active prove lease.
    const other = hop('admin_mutation', 'PATCH', `/api/users/${PRINCIPAL_B_ID}`)
    assert.equal(custody.preWireDenial(other, {}, 0), null)
    for (const lane of ['prove', 'explore', null] as const)
      assert.equal(
        custody.preWireDenial(hop(lane, 'PATCH', target, 'principal_b'), {}, 0),
        null,
        String(lane),
      )
    // Another origin's prove lease never fences this origin.
    const elsewhere = { ...hop('admin_mutation', 'PATCH', target), origin: 'http://127.0.0.1:2' }
    assert.equal(custody.preWireDenial(elsewhere, {}, 0), null)
    // Round end releases the lease: the same admin write is admitted again.
    assert.equal(custody.leases.release(RUN, 'r1:1'), 1)
    assert.equal(custody.preWireDenial(hop('admin_mutation', 'PATCH', target), {}, 0), null)
    custody.disposeRun(RUN)
  })
})

/**
 * The real round login: one form `POST /login` against the `127.0.0.1` login server (counted there); the session
 * cookie its `Set-Cookie` mints is the isolated round's credential.
 */
async function realRoundLogin(origin: string): Promise<{ headers: Record<string, string> }> {
  const res = await fetch(`${origin}/login`, {
    method: 'POST',
    body: new URLSearchParams({ username: 'alice@lab.test', password: 'loopback-pass-1' }),
    redirect: 'manual',
  })
  const cookie = res.headers.getSetCookie()[0]?.split(';')[0]
  assert.ok(cookie?.startsWith('sid='), 'the login server minted a session cookie')
  return { headers: { Cookie: cookie } }
}

/**
 * The app: every live `sid` authenticates (`200`); `/abmelden` is where a ROUND session dies (`401`) and where a
 * shared session's cookie is cleared (kill). `singleSession` = each round login evicts the persona's shared session.
 * A broker-wide re-auth revives the persona's shared session.
 */
async function leaseLab(t: TestContext, o: { readonly singleSession: boolean }) {
  const logins = { posts: 0 }
  const loginOrigin = await loopbackLoginApp(t, () => void logins.posts++)
  const live = new Set(['principal_a-1', 'principal_b-1'])
  let roundSid = ''
  const route = (req: LabWireRequest): LabWireReply => {
    const sid = /(?:^|;\s*)sid=([^;]*)/.exec(req.cookie)?.[1] ?? ''
    const round = sid !== '' && sid === roundSid
    if (!round && !live.has(sid)) return { status: 401 }
    if (req.pathname !== '/abmelden') return { status: 200 }
    if (round) return { status: 401 }
    live.delete(sid)
    return { status: 200, headers: CLEARED }
  }
  const reauths: string[] = []
  const lab = personaBrokerLab(t, {
    personas: [
      labPersona('principal_a', 'cookie', 'sid=principal_a-1'),
      labPersona('principal_b', 'cookie', 'sid=principal_b-1'),
    ],
    route,
    mintIsolatedSession: async ({ personaHandle }) => {
      const minted = await realRoundLogin(loginOrigin)
      roundSid = minted.headers.Cookie?.slice('sid='.length) ?? ''
      if (o.singleSession) live.delete(`${personaHandle}-1`)
      return mintedLogin(minted)
    },
    reauth: async handle => {
      reauths.push(handle)
      live.add(`${handle}-1`)
      return REFRESHED
    },
  })
  const get = async (persona: string, path: string, extras = {}) => {
    const res = await lab.send(persona, 'GET', path, extras)
    await tick()
    return res.status
  }
  /** The server ends `handle`'s shared session on its side (no cookie cleared on the wire). */
  const revoke = (handle: string) => void live.delete(`${handle}-1`)
  return { ...lab, logins, reauths, get, revoke }
}

describe('variant_arm: rotatable lease re-mint + shared cookie-kill quarantine', () => {
  test('a rotatable lease dying on a non-English route re-mints once; the retry never loops', async t => {
    const lab = await leaseLab(t, { singleSession: false })
    assert.equal(await lab.get('principal_a', '/api/items', ROUND), 200)
    assert.equal(lab.logins.posts, 1, 'the round logged in once')
    const mark = lab.mark()
    assert.equal(await lab.get('principal_a', '/abmelden', ROUND), 401)
    assert.equal(lab.logins.posts, 2, 'one fresh login generation')
    // The broker retried once with the fresh login and auto re-auth spent: a second death never re-mints again.
    assert.deepEqual(
      lab.credentialedSince(mark).filter(p => p === '/abmelden'),
      ['/abmelden', '/abmelden'],
    )
    assert.equal(await lab.get('principal_a', '/api/items', ROUND), 200)
    assert.equal(lab.logins.posts, 2, 'never loops')
    assert.deepEqual(lab.reauths, [], 'a round re-mint never runs the shared persona re-auth')
  })

  test('a shared cookie kill that a broker re-auth silently healed quarantines the route', async t => {
    const lab = await leaseLab(t, { singleSession: false })
    assert.equal(await lab.get('principal_a', '/api/me'), 200)
    assert.equal(await lab.get('principal_a', '/abmelden'), 200)
    assert.equal(
      await lab.get('principal_a', '/api/feed'),
      200,
      'the broker-wide re-auth healed it',
    )
    assert.deepEqual(lab.reauths, ['principal_a'])
    const routes = lab.events('broker.session_route_quarantined')
    assert.equal(routes.length, 1)
    assert.equal(routes[0]?.detail.template, labTemplate('/abmelden'))
    // Every shared persona is refused the killing route before the wire; an isolated session is not.
    const mark = lab.mark()
    await assert.rejects(lab.send('principal_b', 'GET', '/abmelden'), (e: unknown) => {
      assert.ok(e instanceof BrokerDenied)
      assert.match(e.message, /^Quarantined: GET /)
      return true
    })
    assert.deepEqual(lab.wire.slice(mark), [], 'refused before the wire')
    await lab.get('principal_b', '/abmelden', ROUND)
    assert.ok(
      lab.credentialedSince(mark).includes('/abmelden'),
      'the isolated round reached the app',
    )
  })
})

describe('clean_twin_negative_control: rotation, refresh, fence and disposal', () => {
  test('a fixed pair never re-mints; a refresh with no cookie kill quarantines nothing', async t => {
    const lab = await leaseLab(t, { singleSession: true })
    assert.equal(await lab.get('principal_a', '/api/me'), 200)
    // The round login evicts the shared session: the broker's ONE sibling-mint liveness GET pins a fixed pair.
    assert.equal(await lab.get('principal_a', '/api/items', ROUND), 200)
    const classified = lab.find('broker.persona_session_concurrency_classified')
    assert.equal(classified?.detail.mode, 'single_session')
    assert.equal(await lab.get('principal_a', '/abmelden', ROUND), 401)
    assert.equal(lab.logins.posts, 1, 'a single-session pair never logs in under its sibling')
    // Shared persona: a plain 401 healed by re-auth, no cookie kill before it.
    assert.equal(await lab.get('principal_b', '/api/me'), 200)
    lab.revoke('principal_b')
    assert.equal(await lab.get('principal_b', '/api/feed'), 200, 'healed by the re-auth')
    assert.deepEqual(lab.reauths, ['principal_b'])
    assert.equal(lab.count('broker.session_route_quarantined'), 0)
    const mark = lab.mark()
    assert.equal(await lab.get('principal_b', '/api/feed'), 200)
    assert.deepEqual(lab.credentialedSince(mark), ['/api/feed'], 'never quarantined')
  })

  test('the half-open degraded fence admits exactly ONE probe per interval and re-arms', async t => {
    // No re-auth handler: a confirmed death of the static cookie persona is unrecoverable (degraded).
    const session = { alive: true }
    const lab = personaBrokerLab(t, {
      personas: [labPersona('principal_a', 'cookie', 'sid=principal_a-1')],
      route: req => ({ status: session.alive && req.cookie === 'sid=principal_a-1' ? 200 : 401 }),
    })
    await lab.send('principal_a', 'GET', '/api/me')
    await tick()
    session.alive = false
    assert.equal((await lab.send('principal_a', 'GET', '/api/feed')).status, 401)
    assert.equal(lab.count('broker.persona_auth.degraded'), 1)
    /** Two concurrent sends: how many reached the app vs were fenced `persona_degraded` before the wire. */
    const burst = async () => {
      const mark = lab.mark()
      const settled = await Promise.allSettled([
        lab.send('principal_a', 'GET', '/api/items'),
        lab.send('principal_a', 'GET', '/api/items'),
      ])
      const fenced = settled.filter(
        r =>
          r.status === 'rejected' &&
          r.reason instanceof BrokerDenied &&
          r.reason.reasonCode === 'persona_degraded',
      ).length
      const sent = lab.credentialedSince(mark).filter(p => p === '/api/items').length
      return { sent, fenced }
    }
    assert.deepEqual(await burst(), { sent: 0, fenced: 2 }, 'fenced inside the interval')
    lab.advance(INTERVAL)
    assert.deepEqual(
      await burst(),
      { sent: 1, fenced: 1 },
      'the ONE half-open probe; its sibling fenced',
    )
    assert.deepEqual(await burst(), { sent: 0, fenced: 2 }, 're-armed')
    lab.advance(INTERVAL)
    assert.deepEqual(
      await burst(),
      { sent: 1, fenced: 1 },
      'the next interval admits the next single probe',
    )
  })

  test('a disposed run ignores late lease acquires and fixed-pair pins', () => {
    const custody = new PersonaAuthCustody()
    const registry = custody.leases
    const lease = registry.acquire({
      ...{ runKey: RUN, lane: 'prove', handle: 'principal_a', assignmentId: 'w1' },
      ...{ roundKey: 'r1:1', origin: ORIGIN, isolatedKey: 'session:w1:r1:1' },
    })
    assert.deepEqual([...registry.activeProofHandles(RUN, ORIGIN)], ['principal_a'])
    custody.disposeRun(RUN)
    assert.equal(registry.lease(lease.id), null)
    const late = registry.acquire({ ...lease })
    assert.equal(late.id, lease.id, 'the late hop still gets its typed lease')
    assert.equal(
      registry.activeProofHandles(RUN, ORIGIN).size,
      0,
      'but the registry never retains it',
    )
    registry.pinFixedPair(RUN, 'unisolatable')
    assert.deepEqual(registry.tierOf(RUN), { kind: 'lane_isolated' })
    assert.equal(registry.release(RUN, 'r1:1'), 0)
    registry.openSessionEndingRound(RUN, new Set(['principal_a']))
    assert.equal(registry.sessionEndingShared(RUN).size, 0)
  })
})

describe('a run resumed under its disposed id (real broker)', () => {
  const OWN_ID: Record<string, string> = {
    'sid=principal_a-1': PRINCIPAL_A_ID,
    'sid=principal_b-1': PRINCIPAL_B_ID,
  }
  const resumableLab = (t: TestContext) => {
    let logins = 0
    const lab = personaBrokerLab(t, {
      personas: [
        labPersona('principal_a', 'cookie', 'sid=principal_a-1'),
        labPersona('principal_b', 'cookie', 'sid=principal_b-1'),
      ],
      route: req => ({
        status: 200,
        body: JSON.stringify(req.pathname === '/api/me' ? { id: OWN_ID[req.cookie] } : {}),
      }),
      mintIsolatedSession: async () =>
        mintedLogin({ headers: { Cookie: `sid=round-${++logins}` } }),
    })
    /** One session's start: its first hop seals the run, and both personas read their own id. */
    const start = async () => {
      for (const persona of ['principal_a', 'principal_b'])
        await lab.send(persona, 'GET', '/api/me')
    }
    const patch = (id: string, extras = {}) =>
      lab.send('principal_b', 'PATCH', `/api/users/${id}`, extras)
    return { ...lab, start, patch }
  }
  const refusedAs = (reason: RegExp) => (e: unknown) => {
    assert.ok(e instanceof BrokerDenied, String(e))
    assert.match(e.message, reason)
    return true
  }

  test('its prove leases fence admin writes again, until their round ends', async t => {
    const lab = resumableLab(t)
    await lab.start()
    await lab.send('principal_a', 'GET', '/api/items', ROUND)
    lab.broker.disposeRun(lab.runId)

    await lab.start()
    const admin = { lane: 'admin_mutation' as const }
    assert.equal((await lab.patch(PRINCIPAL_A_ID, admin)).status, 200, 'no old lease survives')
    const next = brokerSessionHandle('r2:1')
    await lab.send('principal_a', 'GET', '/api/items', { session: next })
    lab.broker.releaseRoundSessionJar(lab.runId, ROUND.session)
    const mark = lab.mark()
    await assert.rejects(lab.patch(PRINCIPAL_A_ID, admin), refusedAs(/^LANE_ISOLATION: /))
    assert.equal(lab.mark(), mark, 'refused before the wire')
    assert.equal((await lab.patch('pc-52ab90f1', admin)).status, 200, 'another principal')
    lab.broker.releaseRoundSessionJar(lab.runId, next)
    assert.equal((await lab.patch(PRINCIPAL_A_ID, admin)).status, 200)
  })

  test('its session-ending rounds shield again; a release from before the disposal ends none', async t => {
    const lab = resumableLab(t)
    const shared = new Set(['principal_a'])
    await lab.start()
    const releaseOld = lab.broker.openSessionEndingRound(lab.runId, shared)
    lab.broker.disposeRun(lab.runId)

    await lab.start()
    assert.equal((await lab.patch(PRINCIPAL_A_ID)).status, 200, 'no old round survives')
    const release = lab.broker.openSessionEndingRound(lab.runId, shared)
    releaseOld()
    await assert.rejects(lab.patch(PRINCIPAL_A_ID), refusedAs(/^SESSION_ENDING_SHARED_PRINCIPAL: /))
    release()
    assert.equal((await lab.patch(PRINCIPAL_A_ID)).status, 200)
  })
})
