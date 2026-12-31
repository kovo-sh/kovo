/**
 * Broker persona re-auth is bounded by the caller: the exchange's abort signal (plus the re-auth deadline) settles a
 * hanging re-login promptly, the served pool generation reaches the re-auth handler for stale-generation dedup, and
 * `disableAutoReauth` requests never trigger a re-login on an expired-session response (401 or 200 GraphQL envelope).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerHttpRequest,
  BrokerReauthHandler,
  BrokerReauthOptions,
} from '../src/server/boundary/transport/broker-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { LabRunner } from '../src/server/lab-runner.ts'
import { composeExecutionServices } from '../src/server/app/compose/compose-app.ts'
import type { ReauthOutcome } from '../src/server/boundary/auth/session-liveness.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { expiredAt } from './helpers/refresh-trigger.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const APP_ORIGIN = 'https://app.reauth-deadline.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const GRAPHQL_UNAUTH = JSON.stringify({
  data: null,
  errors: [{ message: 'not signed in', extensions: { code: 'UNAUTHENTICATED' } }],
})

function makePersona(generation?: number): ResolvedPersona {
  return {
    id: 'persona-member_a',
    handle: 'member_a',
    roleLabel: 'member:tenant-a',
    originAllowlist: [APP_ORIGIN],
    authKind: 'login',
    headerName: 'Authorization',
    secret: 'pw',
    canaryMarkers: [],
    session: {
      headerType: 'bearer',
      value: 'stale_tok_v1_abcdef1234',
      adapterUsed: 'json',
      ...(generation !== undefined ? { generation } : {}),
    },
  }
}

function makeGrant(persona: ResolvedPersona): Grant {
  return {
    origin: APP_ORIGIN,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === APP_ORIGIN,
    audit: () => {},
    personas: new Map([[persona.handle, persona]]),
  }
}

/** Broker whose transport always answers an expired session (401, or 200 GraphQL UNAUTHENTICATED on `/graphql`). */
function makeBroker(reauth: BrokerReauthHandler): {
  broker: RequestBroker
  wireCalls: () => number
} {
  let wire = 0
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    reauth,
    transport: async url => {
      wire += 1
      if (url.pathname === '/graphql')
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: GRAPHQL_UNAUTH,
        }
      return {
        status: 401,
        headers: { 'content-type': 'application/json' },
        body: '{"error":"unauthorized"}',
      }
    },
  })
  return { broker, wireCalls: () => wire }
}

const restRequest: BrokerHttpRequest = {
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null },
  origin: APP_ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/me',
  persona: 'member_a',
}
const graphqlRequest: BrokerHttpRequest = {
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null },
  origin: APP_ORIGIN,
  method: 'GET',
  pathAndQuery: `/graphql?query=${encodeURIComponent('query Me { me { id } }')}`,
  persona: 'member_a',
}

test(
  'hanging persona re-auth settles within 250ms of the caller abort and sees an aborted signal',
  { timeout: 2_000 },
  async t => {
    let seen: BrokerReauthOptions | undefined
    const { broker } = makeBroker(async (_handle, _runId, _origin, options) => {
      seen = options
      return new Promise<ReauthOutcome>(() => {}) // a browser re-login that never finishes
    })
    t.after(() => broker.closeTransport())
    const controller = new AbortController()
    const resourcesBefore = process.getActiveResourcesInfo().filter(r => r === 'Timeout').length
    const exchange = broker.executeHttp(restRequest, makeGrant(makePersona(3)), controller.signal)
    const outcome = exchange.then(
      () => 'settled',
      () => 'rejected',
    )
    while (!seen) await new Promise(resolve => setImmediate(resolve))
    assert.ok(seen.signal, 'the re-auth handler receives an abort signal')
    assert.equal(seen.signal.aborted, false)
    const abortedAt = performance.now()
    controller.abort()
    await outcome
    const elapsed = performance.now() - abortedAt
    checkPerfBudget({
      file: import.meta.filename,
      name: 'reauth-abort-settle',
      ms: elapsed,
      budgetMs: 250,
    })
    assert.equal(seen.signal.aborted, true, 'the caller abort propagates into the re-auth signal')
    const resourcesAfter = process.getActiveResourcesInfo().filter(r => r === 'Timeout').length
    assert.ok(
      resourcesAfter <= resourcesBefore,
      'no ref-counted timer outlives the aborted re-auth',
    )
  },
)

test('a live signal and the served credential generation are forwarded into the re-auth handler', async t => {
  const calls: Array<{ runId: string | undefined; options: BrokerReauthOptions | undefined }> = []
  const { broker } = makeBroker(async (_handle, runId, _origin, options) => {
    calls.push({ runId, options })
    return { kind: 'failed', reason: 'refresh_failed' } as const
  })
  t.after(() => broker.closeTransport())
  const res = await broker.executeHttp(
    { ...restRequest, runId: 'run-gen' },
    makeGrant(makePersona(7)),
    AbortSignal.timeout(5_000),
  )
  assert.equal(res.status, 401)
  assert.equal(calls.length, 1)
  assert.equal(calls[0]!.runId, 'run-gen')
  assert.deepEqual(calls[0]!.options?.trigger, expiredAt(7), 'the generation the request carried')
  assert.equal(calls[0]!.options?.signal?.aborted, false)
})

test('disableAutoReauth makes zero re-auth calls on 401 and 200 GraphQL UNAUTHENTICATED (control: one each)', async t => {
  let reauthCalls = 0
  const { broker, wireCalls } = makeBroker(async () => {
    reauthCalls += 1
    return { kind: 'failed', reason: 'refresh_failed' } as const
  })
  t.after(() => broker.closeTransport())
  const grant = makeGrant(makePersona(1))
  for (const req of [restRequest, graphqlRequest]) {
    reauthCalls = 0
    const wireBefore = wireCalls()
    const optedOut = await broker.executeHttp(
      { ...req, disableAutoReauth: true },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(reauthCalls, 0, `${req.pathAndQuery}: opted-out exchange must not re-authenticate`)
    assert.equal(
      wireCalls() - wireBefore,
      1,
      `${req.pathAndQuery}: opted-out exchange is sent exactly once`,
    )
    assert.equal(optedOut.status, req === graphqlRequest ? 200 : 401)
    await broker.executeHttp(req, grant, AbortSignal.timeout(5_000))
    assert.equal(reauthCalls, 1, `${req.pathAndQuery}: control exchange re-authenticates once`)
  }
})

/** The real broker, exposing the handler `composeExecutionServices` wired so the composed outcome is observable. */
class ComposedReauthBroker extends SealedRunBroker {
  composedReauth(): BrokerReauthHandler | undefined {
    return this.reauthHandler
  }
}

test('composed broker threads the caller signal into the real PersonaAuthManager re-auth outcome', async t => {
  let wire = 0
  const canaryBroker = {} as CanaryBroker
  const personaAuth = new PersonaAuthManager()
  const services = composeExecutionServices(
    realRunStore(fn => t.after(fn), { runs: ['run-1'] }).store,
    { isDisposed: true, hasCanaryBroker: () => false, canaryBroker, attachCanaryBroker: () => {} },
    {
      personaAuth,
      canaryBroker,
      browser: {} as ScopedBrowser,
      backend: {} as WorkerBackend,
      labRunner: {} as LabRunner,
    },
    () =>
      new ComposedReauthBroker({
        resolve: async () => [PUBLIC_ADDR],
        transport: async () => {
          wire += 1
          return {
            status: 401,
            headers: { 'content-type': 'application/json' },
            body: '{"error":"unauthorized"}',
          }
        },
      }),
  )
  const broker = services.broker
  t.after(() => broker.closeTransport())
  assert.equal(services.personaAuth, personaAuth)
  assert.ok(broker instanceof ComposedReauthBroker)
  const composed = broker.composedReauth()
  assert.ok(composed, 'owned broker is wired to persona re-auth')
  const aborted = new AbortController()
  aborted.abort()
  assert.deepEqual(
    await composed('member_a', 'run-1', APP_ORIGIN, {
      ...{ trigger: expiredAt(1), signal: aborted.signal },
    }),
    { kind: 'skipped', reason: 'aborted' },
    'an aborted caller signal settles the composed re-auth as aborted, never a refresh',
  )
  assert.deepEqual(
    await composed('member_a', 'run-1', APP_ORIGIN, {
      ...{ trigger: expiredAt(1), signal: new AbortController().signal },
    }),
    { kind: 'skipped', reason: 'no_handler' },
    'a live signal reaches the manager, which has no registered session for the persona',
  )
  // End to end: a live 401 hop re-auths through the composed manager (no handler) and surfaces the 401 unchanged.
  const res = await broker.executeHttp(
    { ...restRequest, runId: 'run-1' },
    makeGrant(makePersona(1)),
    AbortSignal.timeout(5_000),
  )
  assert.equal(res.status, 401)
  assert.equal(wire, 1, 'an unrecovered re-auth never replays the hop')
})
