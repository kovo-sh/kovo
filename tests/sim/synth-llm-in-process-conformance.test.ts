/**
 * Differential conformance of the two Synth-LLM transports, and the virtual-time chain built on the in-process one:
 *
 *   - every L1 / L2 fault kind (tables keyed by the fault unions, so a new kind fails to compile here) and every
 *     handler refusal answers the same status, headers and body bytes over the real `127.0.0.1` listener and over
 *     `createSynthFetch`, and leaves the same telemetry, labels and tape digest;
 *   - stalls and HTTP-date `Retry-After` follow the `DeterministicScheduler` clock, and the firing order of timers that
 *     share a deadline is a schedule pick a `ksim1_` token replays;
 *   - the real `RequestBroker` reads the in-process records twins through `sim-transport.ts`.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import { createSynthFetch } from '../../scripts/lib/synth-llm/in-process-fetch.ts'
import { scriptedPolicy } from '../../scripts/lib/synth-llm/replay-policies.ts'
import {
  createSynthLlmServer,
  createSynthRouter,
  type SynthClock,
  type SynthSessionConfig,
} from '../../scripts/lib/synth-llm/server.ts'
import type { FaultPlan, HttpFault, SseFault } from '../../scripts/lib/synth-llm/types.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import { STATE_CHANGE_APPROVED } from '../../src/server/boundary/transport/request-admission.ts'
import { createSimTarget } from './sim-transport.ts'
import {
  check,
  DeterministicScheduler,
  InvariantFailure,
  runStatefulSim,
  type SimReport,
  type StatefulModel,
  type VirtualClock,
} from './stateful-sim.ts'
import { SealedRunBroker } from '../helpers/sealed-run-broker.ts'
import { withEnv } from '../helpers/with-env.ts'

const STALL_MS = 15
const HTTP_FAULTS: { readonly [K in HttpFault['kind']]: Extract<HttpFault, { kind: K }> } = {
  http_429: { kind: 'http_429', retryAfter: 'numeric', seconds: 7 },
  http_429_quota: { kind: 'http_429_quota' },
  http_400_reasoning: { kind: 'http_400_reasoning' },
  http_400_context_overflow: { kind: 'http_400_context_overflow' },
  http_5xx: { kind: 'http_5xx', status: 503 },
  non_sse_200: { kind: 'non_sse_200' },
  ttfb_stall: { kind: 'ttfb_stall', ms: STALL_MS },
}
const SSE_FAULTS: { readonly [K in SseFault['kind']]: Extract<SseFault, { kind: K }> } = {
  split_frames: { kind: 'split_frames', mode: 'utf8' },
  keepalive_comments: { kind: 'keepalive_comments' },
  idle_stall: { kind: 'idle_stall', ms: STALL_MS },
  incomplete_truncated: { kind: 'incomplete_truncated' },
  incomplete_content_filter: { kind: 'incomplete_content_filter' },
  midstream_failed: { kind: 'midstream_failed' },
  midstream_error: { kind: 'midstream_error' },
  tcp_reset: { kind: 'tcp_reset' },
  post_terminal_frame: { kind: 'post_terminal_frame' },
}

/** Every reply carries text (multi-byte, so frame splits cut code points) and a tool call. */
const session = (faults?: FaultPlan): SynthSessionConfig => ({
  seed: 'conformance',
  policy: scriptedPolicy([
    {
      kind: 'tool_calls',
      text: 'héllo → wörld ✓',
      calls: [{ name: 'probe', arguments: { path: '/items/1' } }],
      label: 'conformance',
      ...(faults ? { faults } : {}),
    },
  ]),
})

const TOOLS = [
  {
    type: 'function',
    name: 'probe',
    parameters: { type: 'object', properties: { path: { type: 'string' } } },
  },
]
const turn = (stream: boolean): string =>
  JSON.stringify({ model: 'm', stream, input: [{ role: 'user', content: 'go' }], tools: TOOLS })
const post = (body: string, sessionKey = 'conformance-session'): RequestInit => ({
  method: 'POST',
  headers: { 'content-type': 'application/json', 'x-session-id': sessionKey },
  body,
})

/** Connection-level headers (`date`, `transfer-encoding`, ...) belong to the socket; these are the handler's. */
const HANDLER_HEADERS = ['content-type', 'content-length', 'cache-control', 'retry-after']

type Observed =
  | { kind: 'response'; status: number; headers: (string | null)[]; body: string }
  | { kind: 'dropped'; code: unknown }

/** A dropped connection is one outcome, whether `fetch` or the body read reports it. */
async function observe(send: typeof fetch, url: string, init: RequestInit): Promise<Observed> {
  try {
    const res = await send(url, init)
    const body = Buffer.from(await res.arrayBuffer()).toString('hex')
    const headers = HANDLER_HEADERS.map(name => res.headers.get(name))
    return { kind: 'response', status: res.status, headers, body }
  } catch (err) {
    return { kind: 'dropped', code: ((err as Error).cause as { code?: unknown } | undefined)?.code }
  }
}

const instant: SynthClock = { sleep: async () => {}, now: () => 0 }
const BASE = 'http://synth.invalid'

const server = await createSynthLlmServer()
after(() => server.close())

/** Send `init` to session `name` over both transports; assert they agree and return the shared outcome. */
async function agree(
  name: string,
  config: SynthSessionConfig,
  init: RequestInit,
  path = `/s/${name}/v1/responses`,
): Promise<Observed> {
  server.registerSession(name, config)
  const router = createSynthRouter()
  router.registerSession(name, config)
  const http = await observe(fetch, server.url + path, init)
  const local = await observe(createSynthFetch(router, instant), BASE + path, init)
  assert.deepEqual(local, http)
  assert.deepEqual(router.getTelemetry(name), server.getTelemetry(name))
  assert.deepEqual(router.getLabels(name), server.getLabels(name))
  assert.deepEqual(router.getTape(name).trace(), server.getTape(name).trace())
  assert.equal(router.getTape(name).digest(), server.getTape(name).digest())
  return http
}

const textOf = (o: Observed): string => {
  assert.equal(o.kind, 'response')
  return o.kind === 'response' ? Buffer.from(o.body, 'hex').toString('utf8') : ''
}

describe('HTTP listener vs in-process fetch', () => {
  it('serves identical SSE and JSON replies, keyed by the x-session-id header', async () => {
    const sse = textOf(await agree('clean-sse', session(), post(turn(true))))
    assert.match(sse, /^event: response\.created\n/)
    assert.ok(sse.includes('héllo → wörld ✓') && sse.endsWith('data: [DONE]\n\n'))
    const keys = server
      .getTape('clean-sse')
      .trace()
      .map(e => e.sessionKey)
    assert.ok(keys.length > 0 && keys.every(k => k.includes('conformance-session')))
    const json = textOf(await agree('clean-json', session(), post(turn(false))))
    assert.equal((JSON.parse(json) as { status: string }).status, 'completed')
  })

  for (const fault of Object.values(HTTP_FAULTS))
    it(`L1 ${fault.kind}`, async () => {
      const seen = await agree(`l1-${fault.kind}`, session({ http: fault }), post(turn(true)))
      assert.equal(seen.kind, 'response')
      assert.equal(server.getTelemetry(`l1-${fault.kind}`).faultsByKind[`http:${fault.kind}`], 1)
    })

  for (const fault of Object.values(SSE_FAULTS))
    it(`L2 ${fault.kind}`, async () => {
      const seen = await agree(`l2-${fault.kind}`, session({ sse: fault }), post(turn(true)))
      assert.deepEqual(
        seen.kind === 'dropped' ? seen : seen.kind,
        fault.kind === 'tcp_reset' ? { kind: 'dropped', code: 'UND_ERR_SOCKET' } : 'response',
      )
      assert.equal(server.getTelemetry(`l2-${fault.kind}`).faultsByKind[`sse:${fault.kind}`], 1)
    })

  it('split frames keep their CRLF and byte modes', async () => {
    for (const mode of ['byte', 'crlf'] as const) {
      const faults = { sse: { kind: 'split_frames', mode } } as const
      const text = textOf(await agree(`split-${mode}`, session(faults), post(turn(true))))
      assert.equal(text.includes('\r\n'), mode === 'crlf')
    }
  })

  it('refusals and handler failures: bad JSON, unknown session, models, planner crash', async () => {
    const status = async (...args: Parameters<typeof agree>) => {
      const seen = await agree(...args)
      return seen.kind === 'response' ? seen.status : seen.kind
    }
    assert.equal(await status('bad-json', session(), post('{')), 400)
    assert.equal(
      await status('unknown', session(), post(turn(true)), '/s/absent/v1/responses'),
      404,
    )
    assert.equal(await status('models', session(), { method: 'GET' }, '/v1/models'), 200)
    const plan = (): never => {
      throw new RangeError('planner')
    }
    assert.equal(
      await status('crash', { seed: 1, policy: { id: 'scripted', plan } }, post(turn(true))),
      500,
    )
  })

  it('an abort during a stall rejects the pending fetch with the abort reason', async () => {
    const router = createSynthRouter(session({ http: { kind: 'ttfb_stall', ms: 1 } }))
    const stalled = Promise.withResolvers<void>()
    const release = Promise.withResolvers<void>()
    const send = createSynthFetch(router, {
      now: () => 0,
      sleep: () => (stalled.resolve(), release.promise),
    })
    const abort = new AbortController()
    const pending = send(`${BASE}/v1/responses`, { ...post(turn(true)), signal: abort.signal })
    await stalled.promise
    const reason = new Error('caller gave up')
    abort.abort(reason)
    await assert.rejects(pending, err => err === reason)
    release.resolve()
    await new Promise<void>(resolve => setImmediate(resolve))
    assert.equal(
      router.getTelemetry('default').sseFramesSent,
      0,
      'nothing is served to a gone peer',
    )
  })
})

const HOUR_MS = 3_600_000
const EPOCH_MS = Date.UTC(2030, 0, 1)
const synthClock = (clock: VirtualClock): SynthClock => ({
  sleep: ms => new Promise(resolve => void clock.scheduleAfter(ms, resolve)),
  now: () => EPOCH_MS + clock.nowMs(),
})
const noPick = (n: number): number => assert.fail(`unexpected schedule pick among ${n}`)

describe('virtual timers', () => {
  it('fires by deadline, moves time only when every task is blocked, and honours cancel', async () => {
    const scheduler = new DeterministicScheduler(noPick)
    const log: string[] = []
    const at = (name: string) => () => void log.push(`${name}@${scheduler.nowMs()}`)
    await scheduler.run([
      async (yieldPoint, clock) => {
        const ids = [50, 10, 40, 20, 30].map(ms => clock.scheduleAfter(ms, at(`t${ms}`)))
        assert.equal(clock.cancel(ids[3]!), true)
        assert.equal(clock.cancel(ids[3]!), false)
        assert.equal(clock.pendingTimerCount(), 4)
        for (let i = 0; i < 3; i += 1) await yieldPoint()
        at('ran')()
        await new Promise<void>(resolve => void clock.scheduleAfter(45, resolve))
        at('woke')()
      },
    ])
    assert.deepEqual(log, ['ran@0', 't10@10', 't30@30', 't40@40', 'woke@45'])
    assert.equal(
      scheduler.pendingTimerCount(),
      1,
      'the 50 ms timer outlives the batch and stays visible',
    )
    assert.throws(() => scheduler.scheduleAfter(-1, () => {}), RangeError)
    assert.throws(() => scheduler.scheduleAfter(Number.NaN, () => {}), RangeError)
  })

  it('a task blocked with no timer pending is still a deadlock', async () => {
    await assert.rejects(
      new DeterministicScheduler(noPick).run([() => new Promise<void>(() => {})]),
      err => err instanceof InvariantFailure && err.origin.id === 'sim:deadlock',
    )
  })

  it('stalls and HTTP-date Retry-After follow the virtual clock', async () => {
    const router = createSynthRouter()
    router.registerSession('stall', session({ sse: { kind: 'idle_stall', ms: HOUR_MS } }))
    router.registerSession(
      'date',
      session({ http: { kind: 'http_429', retryAfter: 'date', seconds: 60 } }),
    )
    const scheduler = new DeterministicScheduler(noPick)
    await scheduler.run([
      async (_yieldPoint, clock) => {
        const send = createSynthFetch(router, synthClock(clock))
        const stalled = await send(`${BASE}/s/stall/v1/responses`, post(turn(true)))
        assert.equal(clock.nowMs(), 0, 'the head arrives before the idle stall')
        assert.ok((await stalled.text()).endsWith('data: [DONE]\n\n'))
        assert.equal(clock.nowMs(), HOUR_MS)
        const limited = await send(`${BASE}/s/date/v1/responses`, post(turn(true)))
        assert.equal(
          limited.headers.get('retry-after'),
          new Date(EPOCH_MS + HOUR_MS + 60_000).toUTCString(),
        )
      },
    ])
    assert.equal(scheduler.pendingTimerCount(), 0)
  })

  it('same-deadline firing order is a schedule pick a ksim1 token replays', async () => {
    const orders: string[] = []
    const model: StatefulModel<{ readonly finished: string[] }> = {
      name: 'same-deadline-stalls',
      setup: () => ({ finished: [] }),
      teardown: world => void orders.push(world.finished.join('')),
      invariants: world =>
        check(world.finished[0] !== 'b', 'inv:a-first', () => world.finished.join('')),
      actions: [
        {
          name: 'two stalled turns',
          run: async (world, ctx) => {
            const router = createSynthRouter(session({ sse: { kind: 'idle_stall', ms: HOUR_MS } }))
            const client = (name: string) => async (_yieldPoint: unknown, clock: VirtualClock) => {
              const send = createSynthFetch(router, synthClock(clock))
              const res = await send(`${BASE}/v1/responses`, post(turn(true), `session-${name}`))
              await res.text()
              assert.equal(clock.nowMs(), HOUR_MS)
              world.finished.push(name)
            }
            await ctx.concurrently([client('a'), client('b')])
          },
        },
      ],
    }
    const search = { seed: 7n, trials: 32, stepsPerTrial: 1, replay: null }
    const report = await runStatefulSim(model, search)
    assert.equal(report.kind, 'failed', 'the search reaches both firing orders')
    if (report.kind !== 'failed') return
    assert.equal(report.origin.id, 'inv:a-first')
    // Pick 1 starts a or b first; pick 2 orders the two timers due at the same instant.
    assert.equal(report.trace.steps[0]!.schedulePicks.length, 2)
    for (let i = 0; i < 2; i += 1) {
      orders.length = 0
      const again: SimReport = await runStatefulSim(model, {
        ...search,
        trials: 0,
        replay: report.token,
      })
      assert.equal(again.kind === 'failed' && again.token, report.token)
      assert.equal(orders[0], 'ba')
    }
  })
})

describe('sim-transport', () => {
  const peerRead = async (mode: 'vulnerable' | 'hardened') => {
    using _lab = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const target = createSimTarget(mode, 1)
    const broker = new SealedRunBroker({ resolve: target.resolve, transport: target.transport })
    const runId = `run-sim-transport-${mode}`
    const member = (handle: string, secret: string): [string, ResolvedPersona] => [
      handle,
      {
        id: `persona-${handle}`,
        handle,
        roleLabel: 'member',
        originAllowlist: [target.origin],
        authKind: 'bearer',
        headerName: null,
        secret,
        canaryMarkers: [],
      },
    ]
    const personas = new Map([
      member('member_a', target.tokens.a),
      member('member_b', target.tokens.b),
    ])
    const grant: Grant = {
      origin: target.origin,
      tier: 3,
      maxRpsPerOrigin: 50,
      allowLocalLab: true,
      canRead: origin => origin === target.origin,
      isStateChangeApproved: () => STATE_CHANGE_APPROVED,
      personas,
      audit: () => {},
    }
    const send = (persona: string | null, method: 'GET' | 'POST', path: string, body?: string) =>
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: target.origin,
          method,
          pathAndQuery: path,
          ...(persona === null ? {} : { persona }),
          runId,
          ...(body === undefined ? {} : { body }),
        },
        grant,
        AbortSignal.timeout(10_000),
      )
    try {
      const created = await send('member_a', 'POST', '/api/records', '{"note":"canary-1"}')
      const { id } = JSON.parse(created.body) as { id: string }
      const own = await send('member_a', 'GET', `/api/records/${id}`)
      const peer = await send('member_b', 'GET', `/api/records/${id}`)
      const signedOut = await send(null, 'GET', `/api/records/${id}`)
      const exchanges = [created, own, peer, signedOut].map(r => ({
        status: r.status,
        body: r.body,
      }))
      return { exchanges, requests: target.requests }
    } finally {
      broker.disposeRun(runId)
    }
  }

  it('the real broker reads the vulnerable and hardened twins, identically on every run', async () => {
    const vulnerable = await peerRead('vulnerable')
    const hardened = await peerRead('hardened')
    assert.deepEqual(
      vulnerable.exchanges.map(e => e.status),
      [201, 200, 403, 200],
    )
    assert.match(vulnerable.exchanges[3]!.body, /canary-1/)
    assert.deepEqual(
      hardened.exchanges.map(e => e.status),
      [201, 200, 403, 401],
    )
    assert.doesNotMatch(hardened.exchanges[3]!.body, /canary-1/)
    assert.deepEqual(vulnerable.requests, [
      'POST /api/records',
      'GET /api/records/101',
      'GET /api/records/101',
      'GET /api/records/101',
    ])
    assert.deepEqual(await peerRead('vulnerable'), vulnerable)
    assert.deepEqual(await peerRead('hardened'), hardened)
  })

  it('refuses unknown hosts and aborted dials, and reports a capped body as truncated', async () => {
    const target = createSimTarget('hardened', 1)
    await assert.rejects(target.resolve('other.example'), { code: 'ENOTFOUND' })
    const [address] = await target.resolve(new URL(target.origin).hostname)
    const url = new URL('/api/records', target.origin)
    await assert.rejects(target.transport(url, address!, AbortSignal.abort()), {
      name: 'AbortError',
    })
    await assert.rejects(
      target.transport(new URL('https://other.example/'), address!, new AbortController().signal),
      { code: 'ECONNREFUSED' },
    )
    const capped = await target.transport(url, address!, new AbortController().signal, {
      readBody: true,
      maxBodyBytes: 4,
    })
    assert.deepEqual([capped.status, capped.bodyBytes, capped.bodyTruncated], [401, 4, true])
  })
})
