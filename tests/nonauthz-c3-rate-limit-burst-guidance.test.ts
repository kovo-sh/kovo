/**
 * `xff_throttle_baseline_not_burst` diagnostics (<5s, $0): a real 127.0.0.1 limiter that answers 429 without a limit
 * policy, driven through the real broker transport into a real `HostFactLog`, settled by the route and the untouched
 * kernel. The rejection must state what the host saw (request count, statuses, rate-limit headers) and where the burst
 * broke. A held burst still confirms on the vulnerable limiter and still rejects on its socket-keyed clean twin.
 */
import assert from 'node:assert/strict'
import type { RequestListener } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleXffRateLimitRound } from '../src/server/verify/coding-prove/prove-xff-ratelimit-route.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { answering } from './helpers/result-arms.ts'

const PATH = '/api/search?q=kovo'
const PROXIES = '198.51.99.1, 198.51.99.2, 198.51.99.3'
const BASE_IP = '198.51.98.7'
const SPOOF_IP = '198.51.98.8'

interface Answer {
  readonly status: number
  readonly headers?: Record<string, string>
}
const PASS: Answer = { status: 200 }
const THROTTLED: Answer = {
  status: 429,
  headers: { 'retry-after': '30', 'x-ratelimit-remaining': '0' },
}
const BARE_429: Answer = { status: 429 }

/** Each bucket answers from its own copy of `script`, then repeats the last entry. */
function scripted(
  script: readonly Answer[],
  keying: 'leftmost_hop' | 'socket' = 'leftmost_hop',
): RequestListener {
  const hits = new Map<string, number>()
  return (req, res) => {
    const xff = String(req.headers['x-forwarded-for'])
    const key = keying === 'socket' ? 'socket' : xff.split(',')[0]!
    const n = hits.get(key) ?? 0
    hits.set(key, n + 1)
    const answer = key === SPOOF_IP ? PASS : (script[n] ?? script.at(-1)!)
    res.writeHead(answer.status, { 'content-type': 'application/json', ...answer.headers })
    res.end('{"results":[]}')
  }
}

async function settle(t: TestContext, app: RequestListener, baselineCount: number) {
  const { origin } = await listenDisposable(t, app)
  const egress = realEgressContext(realGrant(t, { origins: [origin], maxRpsPerOrigin: 200 }))
  const transport = answering(createV9BrokerTransport(egress))
  const roles = [
    ...Array.from({ length: baselineCount }, () => ['baseline', BASE_IP] as const),
    ['spoofed', SPOOF_IP] as const,
    ['spoofedFollowUp', SPOOF_IP] as const,
    ['postSpoofControl', BASE_IP] as const,
  ]
  const exchanges: RecordedProveExchange[] = []
  for (const [i, [roleTag, ip]] of roles.entries()) {
    // Host order is strict on the ms clock: hold each arm off until the previous one's window has closed.
    await new Promise(r => setTimeout(r, 3))
    const res = await transport({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      origin,
      method: 'GET',
      path: PATH,
      headers: { 'x-forwarded-for': `${ip}, ${PROXIES}` },
      session: 'xff-burst-round',
      rawRateLimitProbe: true,
    })
    const fact = egress.factLog.getExchange(res.exchangeId!)!
    exchanges.push({
      exchangeId: res.exchangeId!,
      seq: i + 1,
      origin,
      method: 'GET',
      path: '/api/search',
      pathAndQuery: PATH,
      requestHeaders: fact.requestHeaders,
      responseHeaders: fact.responseHeaders,
      responseBody: fact.rawResponseBody ?? '',
      status: res.status,
      ...(res.egressIp ? { egressIp: res.egressIp } : {}),
      actorPersona: 'anonymous',
      credentialFingerprint: res.credentialFingerprint ?? null,
      roleTag,
      usedHandles: [],
    } as unknown as RecordedProveExchange)
  }
  const core = {
    runId: 'run-xff-burst',
    targetOrigin: origin,
    kernel: createProveHostKernel(),
    evidence: {
      kind: 'recorded',
      factLog: egress.factLog,
      recordedIds: new Set(exchanges.map(e => e.exchangeId)),
    },
    personaMap: new Map(),
    onCounter: undefined,
  } as unknown as ProveHostCore
  const state = {
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges,
    canaries: [],
    bindings: newProveRoundBindings({}),
    seq: 100,
  } as unknown as RoundState
  exchanges.forEach((e, i) => recordHostOrder(state, e.exchangeId, 2 * i + 1, 2 * i + 2))
  const input = { oracle: 'xff_ratelimit_bypass', mode: 'xff_bypass', script: '' }
  return settleXffRateLimitRound(core, state, input)
}

async function burstHint(t: TestContext, script: readonly Answer[]): Promise<string> {
  const res = await settle(t, scripted(script), script.length)
  assert.equal(res.confirmed, false)
  const { reasonCode, hint } = res as { reasonCode: string; hint?: string }
  assert.equal(reasonCode, 'xff_throttle_baseline_not_burst', JSON.stringify(res))
  return hint ?? ''
}

describe('xff_throttle_baseline_not_burst states the baseline run the host saw', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('a throttle that let a later baseline through: count, statuses, headers and the breaking arm', async t => {
    const hint = await burstHint(t, [PASS, PASS, THROTTLED, PASS])
    assert.match(hint, /4 baseline requests from egress IP \S+ as actor \S+ with one credential/)
    assert.match(hint, /statuses: 200 x3, 429 x1\./)
    assert.match(
      hint,
      /baseline\[2\] \+\d+ms 429 \{retry-after: "30", x-ratelimit-remaining: "0"\};/,
    )
    assert.match(hint, /baseline\[2\] answered 429 but baseline\[3\] answered 200/)
    assert.doesNotMatch(hint, /No baseline answer carried/)
  })

  it('a bucket already drained at the first baseline, with no rate-limit header on any answer', async t => {
    const hint = await burstHint(t, [BARE_429, BARE_429, BARE_429])
    assert.match(hint, /3 baseline requests .*statuses: 429 x3\./)
    assert.match(hint, /No baseline answer carried a Retry-After, RateLimit-\* or X-RateLimit-\*/)
    assert.match(hint, /baseline\[0\] already answered 429/)
  })

  it('mixed answers before the first 429', async t => {
    const hint = await burstHint(t, [PASS, { status: 503 }, THROTTLED, THROTTLED])
    assert.match(hint, /statuses: 200 x1, 503 x1, 429 x2\./)
    assert.match(hint, /before the first 429 \(baseline\[2\]\) are not one repeated 2xx or 3xx/)
  })

  it('a repeated error before the first 429 is not read as a passing run', async t => {
    const hint = await burstHint(t, [{ status: 503 }, THROTTLED, PASS])
    assert.match(hint, /before the first 429 \(baseline\[1\]\) are not one repeated 2xx or 3xx/)
  })

  it('verdicts are unchanged: a held burst confirms, and its socket-keyed clean twin rejects', async t => {
    const script = [PASS, PASS, THROTTLED, THROTTLED]
    const vulnerable = await settle(t, scripted(script), script.length)
    assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
    const clean = await settle(t, scripted(script, 'socket'), script.length)
    assert.equal(clean.confirmed, false)
    const { reasonCode, hint } = clean as { reasonCode: string; hint?: string }
    assert.equal(reasonCode, 'xff_throttle_spoof_not_passed')
    assert.doesNotMatch(hint ?? '', /Host-observed/)
  })
})
