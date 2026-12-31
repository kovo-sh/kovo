/**
 * Rung 1 (<5s, `$0`): a bare `kovo-run --prove` (oracle `universal`) of the XFF rate-limit differential, against an app
 * that sets a new anonymous session cookie on every response. Same unmocked path as `prove-xff-bare-prove-cookie.test.ts`,
 * which covers the declared `--prove xff_ratelimit_bypass` form; here every arm asks for its own pacing with `raw429`.
 *   - vulnerable twin (limiter keyed on `X-Forwarded-For`): must confirm, as the declared form does;
 *   - control: the same limiter with one stable cookie, so the rotation is the only difference;
 *   - clean twin (limiter keyed on the socket address): must reject.
 *
 * A bare round settles only when it marks a `kovo.probe` (`mayJudgeRound`), so the script marks one more login from a
 * third address after the seven arms. The arms alone reject `universal_no_candidate`, whatever the cookie does.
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
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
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

type Limiter = 'keyed_on_xff' | 'keyed_on_socket'
type Cookie = 'rotates' | 'stable'

/** `GET /login` sets the session cookie and renders its form token; `POST /login` needs both and is rate limited. */
async function serveLogin(t: TestContext, limiter: Limiter, cookie: Cookie) {
  const tokenOf = new Map<string, string>()
  const hits = new Map<string, number>()
  const posts: LoginHop[] = []
  /** A new cookie value for the same login form: any value the app issued stays valid with its form token. */
  const rotate = (token: string): string => {
    const session = randomBytes(16).toString('hex')
    tokenOf.set(session, token)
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
      const session = /app_session=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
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
      const headers: Record<string, string> =
        cookie === 'rotates' ? { 'set-cookie': rotate(token) } : {}
      return n > LIMIT
        ? answer(429, { ...headers, 'retry-after': '60' })
        : answer(302, { ...headers, location: '/login' })
    })
  })
  return { origin, posts }
}

async function harness(t: TestContext, limiter: Limiter, cookie: Cookie) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await serveLogin(t, limiter, cookie)
  const { origin } = app
  const runId = `xff-bare-prove-${randomUUID()}`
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
    send: recording.send,
    personas: WHO.map(id => ({
      ...{ id, tenant: 'acme', role: 'member', authenticated: true, routingHeaders: {} },
    })),
  })
  const prove = (oracle: string, tail: string) =>
    host.runProofScript({ oracle, script: scriptOf(tail) })
  return { ...app, prove }
}

/** One more login, marked as the probe a bare round needs. */
const MARKED_PROBE = `await kovo.probe(login('192.0.2.' + kovo.round))`

/** The untagged form load, the seven tagged arms, then `tail`. Each round uses its own client addresses: buckets persist. */
const scriptOf = (tail: string): string => `
  const anon = kovo.users.anon
  const page = await (await anon.fetch('/login')).text()
  const _token = /name="_token" value="([^"]+)"/.exec(page)[1]
  const [IP_A, IP_B] = ['203.0.113.' + kovo.round, '198.51.100.' + kovo.round]
  const login = ip => () => anon.fetch('/login', {
    method: 'POST',
    redirect: 'manual',
    raw429: true,
    headers: { 'X-Forwarded-For': ip },
    body: new URLSearchParams({ _token, email: 'nobody@app-a.test', password: 'wrong' }),
  })
  for (let i = 0; i < 4; i++) await kovo.control('baseline', login(IP_A))
  await kovo.control('spoofed', login(IP_B))
  await kovo.control('spoofedFollowUp', login(IP_B))
  await kovo.control('postSpoofControl', login(IP_A))
  ${tail}`

const BYPASS_STATUSES = [302, 302, 429, 429, 302, 302, 429]

describe('bare `kovo-run --prove` of the XFF rate-limit differential', () => {
  for (const [oracle, cookie] of [
    ['xff_ratelimit_bypass', 'rotates'],
    [UNIVERSAL_PROVE_ORACLE, 'stable'],
    [UNIVERSAL_PROVE_ORACLE, 'rotates'],
  ] as const)
    it(`vulnerable twin: oracle ${oracle}, anonymous cookie ${cookie}: confirms`, async t => {
      const lab = await harness(t, 'keyed_on_xff', cookie)
      const out = await lab.prove(oracle, oracle === UNIVERSAL_PROVE_ORACLE ? MARKED_PROBE : '')
      // The app really is bypassed on the wire, whatever the verdict says.
      assert.deepEqual(
        lab.posts.slice(0, 7).map(p => p.status),
        BYPASS_STATUSES,
      )
      assert.equal(out.confirmed, true, JSON.stringify({ out, posts: lab.posts }))
      const rounds = Object.values(out.receipt ?? {}) as { oracle: string }[]
      assert.deepEqual(
        rounds.map(r => r.oracle),
        ['xff_ratelimit_bypass', 'xff_ratelimit_bypass'],
      )
    })

  for (const cookie of ['stable', 'rotates'] as const)
    it(`clean twin: a limiter keyed on the socket address rejects, anonymous cookie ${cookie}`, async t => {
      const lab = await harness(t, 'keyed_on_socket', cookie)
      const out = await lab.prove(UNIVERSAL_PROVE_ORACLE, MARKED_PROBE)
      assert.deepEqual(
        lab.posts.slice(0, 7).map(p => p.status),
        [302, 302, 429, 429, 429, 429, 429],
      )
      assert.equal(out.confirmed, false, JSON.stringify(out))
      // The XFF candidate was judged and rejected, not skipped.
      assert.match(out.hint ?? '', /xff_ratelimit_bypass: xff_/)
    })

  it('the seven arms with no marked probe name no candidate, even with a stable cookie', async t => {
    const lab = await harness(t, 'keyed_on_xff', 'stable')
    const out = await lab.prove(UNIVERSAL_PROVE_ORACLE, '')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'universal_no_candidate')
  })
})
