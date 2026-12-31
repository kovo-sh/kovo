/**
 * Rung 1 (<5s, `$0`): `xff_ratelimit_bypass` against an app that sets a new anonymous session cookie on every response.
 *
 * Unmocked: real `CodingProveHost` script -> seam send -> live egress -> real `RequestBroker` jars -> a real 127.0.0.1
 * login form -> `HostFactLog` -> untouched kernel. The script loads the form untagged, then sends the tagged arms.
 *   - vulnerable twin (limiter keyed on `X-Forwarded-For`): every arm sends the cookie the form set, and the round
 *     confirms;
 *   - clean twin (limiter ignores the header): rejects on the limiter's own answer, not on credentials;
 *   - an arm that carries another cookie or principal still fails closed, and the hint names the arm and the cookie.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { after, describe, it, type TestContext } from 'node:test'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

const LIMIT = 2
const WHO = ['alice', 'bob'] as const

interface LoginHop {
  readonly session: string
  readonly status: number
}

/** `GET /login` sets the session cookie and renders its form token; `POST /login` needs both and is rate limited. */
async function serveLogin(t: TestContext, limiter: 'keyed_on_xff' | 'keyed_on_socket') {
  const tokenOf = new Map<string, string>()
  const hits = new Map<string, number>()
  const issued: string[] = []
  const posts: LoginHop[] = []
  /** A new cookie value for the same login form: any value the app issued stays valid with its form token. */
  const rotate = (token: string): string => {
    const session = randomBytes(16).toString('hex')
    tokenOf.set(session, token)
    issued.push(session)
    return `app_session=${session}; Path=/; HttpOnly`
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', () => {
      if (req.method === 'GET') {
        const token = randomBytes(12).toString('hex')
        res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': rotate(token) })
        res.end(`<form method="post"><input type="hidden" name="_token" value="${token}"></form>`)
        return
      }
      const cookie = req.headers.cookie ?? ''
      const session = /app_session=([^;]+)/.exec(cookie)?.[1] ?? ''
      const token = tokenOf.get(session)
      const answer = (status: number, headers: Record<string, string>) => {
        posts.push({ session, status })
        res.writeHead(status, headers).end()
      }
      if (token === undefined || new URLSearchParams(raw).get('_token') !== token)
        return answer(419, {})
      const xff = req.headers['x-forwarded-for']
      const key = limiter === 'keyed_on_xff' ? String(xff) : (req.socket.remoteAddress ?? '')
      const n = (hits.get(key) ?? 0) + 1
      hits.set(key, n)
      const headers = { 'set-cookie': rotate(token) }
      return n > LIMIT
        ? answer(429, { ...headers, 'retry-after': '60' })
        : answer(302, { ...headers, location: '/login' })
    })
  })
  return { origin, issued, posts }
}

type Send = CodingProveHostOptions['send']

/** `rewire` wraps the host's send, to put one arm on another jar. */
async function harness(
  t: TestContext,
  limiter: 'keyed_on_xff' | 'keyed_on_socket',
  rewire: (send: Send) => Send = send => send,
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await serveLogin(t, limiter)
  const { origin } = app
  const runId = `xff-rotating-${randomUUID()}`
  const personas = WHO.map((who): ResolvedPersona => ({
    ...{ id: `p-${who}`, handle: who, roleLabel: 'member', tenantRef: 'acme' },
    ...{ originAllowlist: [origin], authKind: 'bearer', headerName: null, canaryMarkers: [] },
    secret: `xrc_${who}_${randomBytes(12).toString('hex')}`,
  }))
  const needles = createSecretNeedleBuilder()
  for (const p of personas) needles.addPersona(p, { refreshFromDisk: false })
  const grant: Grant = {
    ...{ origin, tier: 3, maxRpsPerOrigin: 1000, allowLocalLab: true },
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(personas.map(p => [p.handle, p] as const)),
  }
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  let n = 0
  const transport = createV9BrokerTransport({
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `${runId}:bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: runId, scopeRevision: 1 },
    assignmentId: 'a1',
    grant,
    secrets: needles.build(),
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx)
  const { proveSend } = createSeamSend(
    createTestSeamBridgeState(
      runId,
      createTestExecutionSeam({
        storage: realRunStore(after, { runs: [runId] }).store,
        v9Transport: transport,
      }),
      new Map<string, number>(),
    ),
    new Set<string>(WHO),
    () => {},
    transport,
  )
  const recording = bindRecordedEvidence(factLog, proveSend)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId,
    targetOrigin: origin,
    send: rewire(recording.send),
    personas: WHO.map(id => ({
      ...{ id, tenant: 'acme', role: 'member', authenticated: true, routingHeaders: {} },
    })),
  })
  const prove = (script: string) => host.runProofScript({ oracle: 'xff_ratelimit_bypass', script })
  return { ...app, factLog, prove }
}

interface ArmOverrides {
  readonly baselineAs?: string
  readonly spoofedAs?: string
  readonly spoofedHeaders?: string
  readonly baselineFirst?: string
}

/** The form load, then the seven tagged arms. Each round uses its own client addresses: the app's buckets persist. */
const scriptOf = (o: ArmOverrides = {}): string => `
  const anon = kovo.users.anon
  const first = ${o.baselineAs ?? 'anon'}
  const page = await (await first.fetch('/login')).text()
  const _token = /name="_token" value="([^"]+)"/.exec(page)[1]
  const [IP_A, IP_B] = ['203.0.113.' + kovo.round, '198.51.100.' + kovo.round]
  const login = (user, ip, extra = {}) => () => user.fetch('/login', {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-For': ip, ...extra },
    body: new URLSearchParams({ _token, email: 'nobody@app-a.test', password: 'wrong' }),
  })
  ${o.baselineFirst ?? ''}
  for (let i = 0; i < 4; i++) await kovo.control('baseline', login(first, IP_A))
  await kovo.control('spoofed', login(${o.spoofedAs ?? 'anon'}, IP_B, ${o.spoofedHeaders ?? '{}'}))
  await kovo.control('spoofedFollowUp', login(first, IP_B))
  await kovo.control('postSpoofControl', login(first, IP_A))`

type Outcome = Awaited<ReturnType<Awaited<ReturnType<typeof harness>>['prove']>>

const rejectedWith = (out: Outcome, code: string): string => {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.ok(out.reasonCode?.endsWith(code) === true, JSON.stringify(out))
  return out.hint ?? ''
}

describe('xff_ratelimit_bypass on an app that rotates its anonymous cookie on every response', () => {
  it('vulnerable twin: every tagged arm sends the cookie the form set, and the round confirms', async t => {
    const lab = await harness(t, 'keyed_on_xff')
    const out = await lab.prove(scriptOf())
    assert.equal(out.confirmed, true, JSON.stringify({ out, posts: lab.posts }))
    const rounds = Object.values(out.receipt ?? {}) as { oracle: string; exchangeIds: string[] }[]
    assert.deepEqual(
      rounds.map(r => r.oracle),
      ['xff_ratelimit_bypass', 'xff_ratelimit_bypass'],
    )
    // Two rounds, seven arms each; every round's arms share the one cookie its own form load was issued.
    assert.equal(lab.posts.length, 14)
    const roundSessions = [lab.posts.slice(0, 7), lab.posts.slice(7)].map(arms => {
      assert.deepEqual(
        arms.map(a => a.status),
        [302, 302, 429, 429, 302, 302, 429],
      )
      return new Set(arms.map(a => a.session))
    })
    // `issued`: the form's cookie, then one rotation per arm, for each round.
    assert.deepEqual(
      roundSessions.map(s => [...s]),
      [[lab.issued[0]], [lab.issued[8]]],
    )
    for (const { exchangeIds } of rounds) {
      const wires = exchangeIds.map(id => lab.factLog.getExchange(id)?.wireAuthCustody)
      const identities = wires.map(w => JSON.stringify(w?.wireCredentialAtoms))
      assert.equal(identities.length, 7)
      assert.equal(new Set(identities).size, 1, identities.join('\n'))
      assert.match(identities[0]!, /"cookie","name":"app_session"/)
    }
  })

  it('clean twin: a limiter that ignores the header rejects on its own answer, never on credentials', async t => {
    const lab = await harness(t, 'keyed_on_socket')
    const out = await lab.prove(scriptOf())
    rejectedWith(out, 'throttle_spoof_not_passed')
    assert.equal(new Set(lab.posts.map(p => p.session)).size, 1)
  })

  it('a different cookie on `spoofed` fails closed and the hint names the cookie, never a value', async t => {
    // The spoofed arm leaves the round's frozen jar for another anonymous jar that loaded the form itself.
    const lab = await harness(t, 'keyed_on_xff', send => async (persona, req, signal) => {
      const spoofed = req.method === 'POST' && lab.posts.length === 4
      if (!spoofed) return send(persona, req, signal)
      const session = 'r1:other'
      await send(persona, { ...req, session, method: 'GET', headers: {}, body: undefined }, signal)
      return send(persona, { ...req, session }, signal)
    })
    const hint = rejectedWith(await lab.prove(scriptOf()), 'xff_credential_fingerprint_mismatch')
    assert.match(
      hint,
      /baseline\[0\] vs spoofed: cookies changed: app_session; added: none; dropped: none/,
    )
    const prefixes = [...hint.matchAll(/credentialFingerprint ([0-9a-f]{12}),/g)].map(m => m[1])
    assert.equal(prefixes.length, 3, hint)
    assert.notEqual(prefixes[0], prefixes[1])
    assert.equal(prefixes[0], prefixes[2])
    assert.notEqual(lab.posts[4]?.session, lab.posts[0]?.session)
    for (const value of lab.issued) assert.ok(!hint.includes(value), hint)
  })

  it('a script `Cookie` header on `spoofed` never reaches the wire', async t => {
    const lab = await harness(t, 'keyed_on_xff')
    const spoofedHeaders = `{ Cookie: 'app_session=${'f0'.repeat(16)}' }`
    const hint = rejectedWith(await lab.prove(scriptOf({ spoofedHeaders })), 'BROKER_DENIED')
    assert.match(hint, /header_cookie_direct/)
    assert.equal(lab.posts.length, 4)
  })

  for (const spoofedAs of [`kovo.user('bob')`, 'anon'])
    it(`arms of two principals (alice, then ${spoofedAs}) fail closed`, async t => {
      const lab = await harness(t, 'keyed_on_xff')
      const out = await lab.prove(scriptOf({ baselineAs: `kovo.user('alice')`, spoofedAs }))
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(
        out.reasonCode ?? '',
        /xff_(actor|credential_fingerprint)_mismatch$/,
        JSON.stringify(out),
      )
    })

  it('a form load tagged as `baseline` is told to run untagged', async t => {
    const lab = await harness(t, 'keyed_on_xff')
    const baselineFirst = `await kovo.control('baseline', () => anon.fetch('/login', { headers: { 'X-Forwarded-For': IP_A } }))`
    const hint = rejectedWith(await lab.prove(scriptOf({ baselineFirst })), 'xff_target_mismatch')
    assert.match(
      hint,
      /baseline\[0\] is a GET but spoofed is a POST: send a cookie or CSRF bootstrap GET untagged/,
    )
  })
})
