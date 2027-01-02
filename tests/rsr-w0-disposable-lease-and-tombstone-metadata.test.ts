/**
 * RSR-W0 P1 #5 / #6 / #8 (non-kernel, Rung-1 < 5s, defensive clean-twin QA over the real run-scoped prove host core).
 *
 *  - `kovo.users.disposable()` (`prove-disposable-pool.ts`): round 1 and round 2 lease different host-minted
 *    identities (R1 -> R2 rotation), round end retires the lease (its watched run secrets are released), and a `429`
 *    on a flow step carrying a lease excludes it: its placeholder then refuses the carrier (`secret_retired`, zero
 *    hops) and the next call leases a fresh identity.
 *  - `ephemeralEmail` / `ephemeralPassword` mints: substituted only in header / body carriers (a URL placeholder fails
 *    `secret_in_url` with zero hops), masked out of the handshake ledger, and watched via `watchRunSecret`
 *    (`ephemeral_credential`) while the round is open.
 *  - Round-end tombstones keep `tenant` / `role` / `fingerprint` / `creationSeq`: a run fact a tombstoned host sign-in
 *    rode projects into `priorRunGrants` with its real tenant (never `tenant: null`); a re-occupied id resolves each
 *    fact to the incarnation that rode it.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  CallbackBodyCapture,
  captureCallbackEvidence,
} from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import {
  DISPOSABLE_RATE_LIMITED_COUNTER,
  type DisposableAccount,
} from '../src/server/verify/coding-prove/prove-disposable-pool.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  priorRunGrantsOf,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { releaseRoundQuiesce } from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import {
  hostPersonaIncarnationAt,
  type HostPersonaIncarnation,
  type HostPersonaSessions,
} from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:41779'
const EMAIL_SHAPE = /^kovo-d(\d+)-[0-9a-f]{16}@kovo-mint\.invalid$/

/** A signup app: `POST /signup` echoes the body (or `429` when `limited`), `POST /login` sets a session cookie. */
function harness(opts: { readonly limited?: boolean } = {}) {
  const sent: RuntimeHttpRequest[] = []
  const counters: string[] = []
  const factLog = new HostFactLog()
  let logins = 0
  const core = buildProveHostCore({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds: new Set() }),
    runId: `rsr-disposable-${randomUUID()}`,
    targetOrigin: ORIGIN,
    onCounter: name => void counters.push(name),
    send: async (_persona, req): Promise<RuntimeHttpResponse> => {
      sent.push(req)
      const path = new URL(req.url).pathname
      if (path === '/signup') {
        if (opts.limited === true) return { status: 429, headers: {}, body: 'slow down' }
        return { status: 201, headers: {}, body: `created ${req.body ?? ''}` }
      }
      const cookie = `sid=rsr-disposable-session-${logins++}; Path=/`
      return { status: 200, headers: { 'set-cookie': cookie }, body: 'ok' }
    },
    endSession: () => {},
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    credentialVault: {
      kind: 'bound',
      personaLoginUniverse: () => 'round_universe',
      loginPersona: async () => {
        const headers = { cookie: `sid=rsr-tombstone-session-${logins++}` }
        return { kind: 'mint_unconfirmed', headers, exchange: { kind: 'no_liveness_read' } }
      },
      stepUpFactorCode: () => null,
      personaLoginOrigins: () => new Set(),
      vaultSecret: () => null,
    },
  })
  let seq = 0
  const openRound = () => {
    const { state } = openRoundSandbox(
      core,
      ++seq,
      1,
      { args: {} },
      new Set(),
      new Map(),
      [],
      PROOF_ROUND_IO,
      null,
    )
    const api = openRoundAuthHandshake(core, state, {})
    // The whole round teardown (its origin lease included): a later round's flow hops never wait on this one.
    const teardown = () => {
      for (const fn of state.deferred.splice(0).reverse()) fn()
      releaseRoundQuiesce(core, state.session)
    }
    return { state, api, teardown }
  }
  return { core, sent, counters, factLog, openRound }
}

const signUp = (label: string, acct: DisposableAccount) => ({
  kind: 'external_flow' as const,
  flow: {
    label,
    steps: [
      {
        request: {
          method: 'POST',
          url: '/signup',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ email: acct.email, password: acct.password }),
        },
      },
      {
        request: {
          method: 'POST',
          url: '/login',
          headers: { 'x-login-email': acct.email },
          body: JSON.stringify({ password: acct.password }),
        },
        capture: { kind: 'set_cookie' },
      },
    ],
  },
})

/** Whether a callback echoing `value` attests it as this run's watched `ephemeral_credential`. */
function watched(runId: string, value: string): boolean {
  const body = new CallbackBodyCapture()
  body.push(Buffer.from(`echo ${value}`))
  const ev = captureCallbackEvidence({
    url: new URL('/cb', 'http://127.0.0.1'),
    headers: { 'content-type': 'text/plain' },
    body,
    plans: [],
    runId,
  })
  return (ev.watchedSecretEchoes ?? []).some(e => e.secretKind === 'ephemeral_credential')
}

const bodyEmail = (req: RuntimeHttpRequest | undefined): string =>
  String((JSON.parse(req?.body ?? '{}') as { email?: unknown }).email)

describe('RSR-W0 kovo.users.disposable(): round-owned disposable leases', () => {
  it('rotates R1 -> R2, substitutes header / body only, masks, watches, and retires at round end', async () => {
    const { core, sent, openRound } = harness()
    const r1 = openRound()
    const a1 = r1.api.disposable()
    assert.equal(r1.api.disposable(), a1, 'one live lease per round')
    assert.match(
      a1.email,
      /^kovo-secret-[0-9a-f]{24}$/,
      'the script holds a placeholder, never a value',
    )
    const fresh = await r1.api.loginAs(signUp('signup-r1', a1), r1.state.signal)
    assert.equal(fresh.id, 'auth-handshake:signup-r1')
    const [signup1, login1] = sent
    const email1 = bodyEmail(signup1)
    assert.match(email1, EMAIL_SHAPE)
    assert.equal(login1?.headers?.['x-login-email'], email1, 'header carriers substitute too')
    assert.ok(!JSON.stringify(sent).includes(a1.email), 'no placeholder reaches the wire')
    assert.ok(
      sent.every(r => !r.url.includes(email1)),
      'never in a URL',
    )
    const ledger = JSON.stringify(r1.state.exchanges)
    assert.ok(!ledger.includes(email1), 'the handshake ledger never holds the raw ephemeral value')
    assert.ok(
      watched(core.runId, email1),
      'watched as a Plane-1 run secret while the round is open',
    )
    r1.teardown()
    assert.ok(!watched(core.runId, email1), 'round end releases the watch')

    const r2 = openRound()
    const a2 = r2.api.disposable()
    assert.notEqual(a2.email, a1.email)
    await r2.api.loginAs(signUp('signup-r2', a2), r2.state.signal)
    const email2 = bodyEmail(sent[2])
    assert.match(email2, EMAIL_SHAPE)
    assert.notEqual(email2, email1, 'round 2 signs up a NEW account')
    assert.equal(Number(EMAIL_SHAPE.exec(email2)?.[1]), Number(EMAIL_SHAPE.exec(email1)?.[1]) + 1)
    // Round 1's placeholder is retired with its round: it never resolves to round 1's account again.
    const hops = sent.length
    await assert.rejects(r2.api.loginAs(signUp('stale', a1), r2.state.signal), {
      code: 'secret_retired',
    })
    assert.equal(
      sent.length,
      hops,
      'a retired lease never reaches the wire, not even as placeholder text',
    )
    r2.teardown()
  })

  it('a URL-borne ephemeral placeholder fails closed with zero hops', async () => {
    const { sent, openRound } = harness()
    const r = openRound()
    const acct = r.api.disposable()
    const flow = {
      label: 'leak',
      steps: [{ request: { method: 'GET', url: `/u?e=${acct.email}` } }],
    }
    await assert.rejects(r.api.loginAs({ kind: 'external_flow', flow }, r.state.signal), {
      code: 'secret_in_url',
    })
    assert.equal(sent.length, 0)
    r.teardown()
  })

  it('a 429 on a step carrying the lease excludes it; the next call leases a fresh identity', async () => {
    const { sent, counters, openRound } = harness({ limited: true })
    const r = openRound()
    const a1 = r.api.disposable()
    await assert.rejects(r.api.loginAs(signUp('limited', a1), r.state.signal))
    assert.ok(counters.includes(DISPOSABLE_RATE_LIMITED_COUNTER))
    const hops = sent.length
    await assert.rejects(r.api.loginAs(signUp('again', a1), r.state.signal), {
      code: 'secret_retired',
    })
    assert.equal(sent.length, hops, 'an excluded lease never reaches the wire again')
    const a2 = r.api.disposable()
    assert.notEqual(a2.email, a1.email, 'the pool leases the next identity')
    r.teardown()
  })

  it('a 429 on a url-encoded form carrying only the lease email excludes it too', async () => {
    const { sent, counters, openRound } = harness({ limited: true })
    const r = openRound()
    const headers = { 'content-type': 'application/x-www-form-urlencoded' }
    const body = `email=${r.api.disposable().email}`
    const steps = [{ request: { method: 'POST', url: '/signup', headers, body } }]
    const flow = { kind: 'external_flow', flow: { label: 'form', steps } } as const
    await assert.rejects(r.api.loginAs(flow, r.state.signal))
    assert.match(String(sent[0]?.body), /^email=kovo-d\d+-[0-9a-f]{16}%40kovo-mint\.invalid$/)
    assert.ok(counters.includes(DISPOSABLE_RATE_LIMITED_COUNTER))
    r.teardown()
  })
})

describe('RSR-W0 round-end tombstones keep tenant / fingerprint / creationSeq', () => {
  it('priorRunGrants attribute a tombstoned sign-in fact to its real tenant, never null', async () => {
    const { core, factLog, openRound } = harness()
    const r1 = openRound()
    const g0 = await r1.api.loginAs({ kind: 'persona_login', persona: 'alice' }, r1.state.signal)
    const fact = factLog.recordExchange({
      exchangeId: 'rsr-tomb:x1',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/shares',
      status: 201,
      requestHeaders: {},
      rawRequestBody: '{}',
      responseHeaders: {},
      rawResponseBody: '{"id":"s-1"}',
      actor: g0.id,
      actorTenant: null,
      ...{ startedAt: 10, endedAt: 15, durationMs: 5 },
    })
    r1.teardown()
    const slot = core.hostPersonaSessions.get(g0.id)
    assert.ok(slot?.kind === 'tombstone')
    assert.deepEqual(
      { ...slot.incarnation, previous: undefined },
      {
        tenant: 't-a',
        role: 'member',
        fingerprint: g0.credentialFingerprint,
        creationSeq: 0,
        previous: undefined,
        mintedBearer: { kind: 'none' },
      },
    )
    assert.ok(slot.incarnation.creationSeq < fact.seq)
    const grant = priorRunGrantsOf(core, []).priorRunGrants.find(
      g => g.exchangeId === fact.exchangeId,
    )
    assert.equal(grant?.actorPersona, g0.id)
    assert.equal(grant?.actorTenant, 't-a')
    assert.equal(grant?.actorRole, 'member')
  })

  it('a re-occupied id resolves each fact to the incarnation that rode it (fingerprint first)', () => {
    const ended: HostPersonaIncarnation = {
      ...{
        tenant: 'idp:x',
        role: null,
        fingerprint: 'fp-x',
        creationSeq: 3,
        previous: null,
        mintedBearer: { kind: 'none' as const },
      },
    }
    const live: HostPersonaIncarnation = {
      ...{
        tenant: 'idp:y',
        role: null,
        fingerprint: 'fp-y',
        creationSeq: 9,
        previous: ended,
        mintedBearer: { kind: 'none' as const },
      },
    }
    const sessions: HostPersonaSessions = new Map([
      ['auth-handshake:sso', { kind: 'tombstone', incarnation: live }],
    ])
    const at = (seq: number, fingerprint: string | null) =>
      hostPersonaIncarnationAt(sessions, 'auth-handshake:sso', { seq, fingerprint })?.tenant ?? null
    assert.equal(at(5, null), 'idp:x', 'a fact between the two sign-ins rode the ended one')
    assert.equal(at(12, null), 'idp:y')
    assert.equal(at(12, 'fp-x'), 'idp:x', 'an exchange-time fingerprint match wins over seq order')
    assert.equal(at(2, null), null, 'a fact before any incarnation keeps the configured directory')
    assert.equal(hostPersonaIncarnationAt(sessions, 'alice', { seq: 5, fingerprint: null }), null)
  })
})
