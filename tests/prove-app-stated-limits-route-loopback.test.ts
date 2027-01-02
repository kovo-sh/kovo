/**
 * APP-STATED-LIMITS route loopback (<5s, $0): real `RequestBroker` live-seam transport -> real 127.0.0.1 app twin ->
 * real `HostFactLog` (broker wire-auth custody per hop) -> `settleAppStatedLimitsRound` -> untouched kernel. Every
 * varied arm carries a fresh host-minted value (a round `mutationCanary` the arm's `usedHandles` names). Throttle: the
 * vulnerable twin keys its bucket on a client-chosen header, so the member's exhausted bucket is lifted by it while the
 * bare request stays throttled (confirmed); a credential-keyed bucket and a varied arm sent as another persona reject.
 * Auth: the vulnerable twin lets any value of a client-chosen header past a member-denied read the owner may make
 * (confirmed); a request-context gate that denies every principal without that header rejects on the entitled control.
 * Every hop is a raw 429 probe (no broker pacing).
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { settleAppStatedLimitsRound } from '../src/server/verify/coding-prove/prove-app-stated-limits-route.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { answering } from './helpers/result-arms.ts'

const HOP_HEADER = 'x-client-hop'
const PATH = '/api/reports/q3'
const QUOTA = 2

/** Loopback limiter: `QUOTA` hits per bucket, then `429 Retry-After: 30`. `keyOnHop` = the vulnerable twin. */
function limiter(keyOnHop: boolean, header = HOP_HEADER): RequestListener {
  const hits = new Map<string, number>()
  return (req, res) => {
    const hop = req.headers[header]
    const key =
      keyOnHop && typeof hop === 'string' ? `hop:${hop}` : `auth:${req.headers.authorization}`
    const n = (hits.get(key) ?? 0) + 1
    hits.set(key, n)
    if (n > QUOTA) {
      res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '30' })
      res.end('{"error":"too_many_requests"}')
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"id":"q3","revenue":1200,"owner":"finance"}')
  }
}

/** Loopback read gate: the owner may read; without the hop header a member (or, `contextGate`, anyone) gets `403`. */
function gate(contextGate: boolean): RequestListener {
  return (req, res) => {
    const owner = req.headers.authorization === OWNER_AUTH.value
    const hop = typeof req.headers[HOP_HEADER] === 'string'
    if (!hop && (contextGate || !owner)) {
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end('{"error":"forbidden"}')
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"id":"q3","revenue":1200,"owner":"finance"}')
  }
}
const OWNER_AUTH = { value: '' }

const persona = (handle: string) => ({
  ...{ handle, tenantRef: 'org-a', authKind: 'bearer' as const },
  secret: `tok_${randomBytes(16).toString('hex')}`,
})

interface Step {
  readonly who: 'mia' | 'owner'
  readonly role?: string
  /** The varied arm: one hop header carrying a fresh round mint. */
  readonly varied?: boolean
}
const throttleSteps = (variedAs: 'mia' | 'owner'): Step[] => [
  ...Array.from({ length: QUOTA }, (): Step => ({ who: 'mia' })),
  { who: 'mia', role: 'baselineDenied' },
  { who: variedAs, role: 'variedAllowed', varied: true },
  { who: 'mia', role: 'recheckDenied' },
]
const AUTH_STEPS: Step[] = [
  { who: 'owner', role: 'entitled' },
  { who: 'mia', role: 'baseline' },
  { who: 'mia', role: 'varied', varied: true },
  { who: 'mia', role: 'recheck' },
]

async function sandwich(
  t: TestContext,
  app: RequestListener,
  steps: readonly Step[],
  header = HOP_HEADER,
) {
  const server = createServer(app)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  try {
    const personas = [persona('mia'), persona('owner')] as const
    OWNER_AUTH.value = `Bearer ${personas[1].secret}`
    const run = realGrant(t, { origins: [origin], maxRpsPerOrigin: 200, personas })
    const egress = realEgressContext(run)
    const { factLog } = egress
    const transport = answering(createV9BrokerTransport(egress))
    const exchanges: RecordedProveExchange[] = []
    const canaries: { handle: string; kind: 'mutationCanary'; plaintext: string }[] = []
    const send = async (step: Step) => {
      const { who, role: roleTag } = step
      const mint = step.varied ? `kovo${randomBytes(9).toString('hex')}` : null
      if (mint) canaries.push({ handle: 'kovo-mint-1', kind: 'mutationCanary', plaintext: mint })
      const headers: Record<string, string> = mint ? { [header]: mint } : {}
      const res = await transport({
        round: { kind: 'no_round', reason: 'test' },
        hopCustody: 'isolated_prove',
        origin,
        method: 'GET',
        path: PATH,
        headers,
        principalId: who,
        rawRateLimitProbe: true,
      })
      const fact = factLog.getExchange(res.exchangeId!)!
      exchanges.push({
        exchangeId: res.exchangeId!,
        seq: exchanges.length + 1,
        origin,
        method: 'GET',
        path: PATH,
        pathAndQuery: PATH,
        requestHeaders: fact.requestHeaders,
        responseHeaders: fact.responseHeaders,
        responseBody: fact.rawResponseBody ?? '',
        status: res.status,
        actorPersona: who,
        usedHandles: mint ? ['kovo-mint-1'] : [],
        ...(roleTag ? { roleTag } : {}),
      } as unknown as RecordedProveExchange)
      return res.status
    }
    const statuses: number[] = []
    for (const step of steps) statuses.push(await send(step))
    const core = testProveHostCore({
      evidence: {
        kind: 'recorded',
        factLog,
        recordedIds: new Set(exchanges.map(e => e.exchangeId)),
      },
      ...{ runId: run.run.id, targetOrigin: origin },
      personas: personas.map(p => testProvePersona(p.handle, p.tenantRef, p.handle)),
    })
    const state = {
      choreography: newRoundChoreographyState(),
      hostClock: newRoundOrderClock(),
      exchanges,
      canaries,
    } as unknown as RoundState
    const input: ProofScriptInput = { oracle: 'app_stated_limits', script: '' }
    return { statuses, settled: settleAppStatedLimitsRound(core, state, input) }
  } finally {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
}

describe('app_stated_limits route loopback: real broker + fact log -> untouched kernel', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('vulnerable twin: a header-keyed bucket confirms 429 -> 200 -> 429 for one persona', async t => {
    const { statuses, settled } = await sandwich(t, limiter(true), throttleSteps('mia'))
    assert.deepEqual(statuses, [200, 200, 429, 200, 429])
    assert.equal(settled.confirmed, true, JSON.stringify(settled))
    assert.match(JSON.stringify(settled), /"vulnClass":"xff_ratelimit_bypass"/)
  })

  it('clean twin: a credential-keyed bucket throttles the varied arm too (rejected)', async t => {
    const { statuses, settled } = await sandwich(t, limiter(false), throttleSteps('mia'))
    assert.deepEqual(statuses, [200, 200, 429, 429, 429])
    assert.equal(settled.confirmed, false)
    assert.match(JSON.stringify(settled), /stated_limit_varied_not_allowed/)
  })

  it('clean twin: the varied arm sent as another persona is a credential swap (rejected)', async t => {
    const { statuses, settled } = await sandwich(t, limiter(true), throttleSteps('owner'))
    assert.deepEqual(statuses, [200, 200, 429, 200, 429])
    assert.equal(settled.confirmed, false)
    assert.match(JSON.stringify(settled), /stated_limit_credential_swap/)
  })

  // A limiter behind `trust proxy: loopback` rightly keys on the address its own (loopback) proxy reports: FP-40.
  for (const header of ['x-forwarded-for', 'x-real-ip'])
    it(`clean twin: a loopback-trusting app keyed on ${header} is no bypass (rejected)`, async t => {
      const { statuses, settled } = await sandwich(
        t,
        limiter(true, header),
        throttleSteps('mia'),
        header,
      )
      assert.deepEqual(statuses, [200, 200, 429, 200, 429])
      assert.equal(settled.confirmed, false)
      // The egress address is the broker's own socket, so the host reached the private-peer check, not the unattested one.
      assert.match(JSON.stringify(settled), /stated_limit_request_mismatch/)
      assert.match(JSON.stringify(settled), /The host connects from 127\.0\.0\.1/)
    })

  it('clean twin: an idempotency key answered before the limiter counts is no bypass (rejected)', async t => {
    const { statuses, settled } = await sandwich(
      t,
      limiter(true, 'idempotency-key'),
      throttleSteps('mia'),
      'idempotency-key',
    )
    assert.deepEqual(statuses, [200, 200, 429, 200, 429])
    assert.equal(settled.confirmed, false)
    assert.match(JSON.stringify(settled), /stated_limit_no_variation/)
  })

  it('vulnerable twin: any hop value lifts a member-denied read the owner may make (403 -> 200 -> 403)', async t => {
    const { statuses, settled } = await sandwich(t, gate(false), AUTH_STEPS)
    assert.deepEqual(statuses, [200, 403, 200, 403])
    assert.equal(settled.confirmed, true, JSON.stringify(settled))
    assert.match(JSON.stringify(settled), /"vulnClass":"auth_bypass"/)
  })

  it('clean twin: a request-context gate denies the entitled owner too (rejected)', async t => {
    const { statuses, settled } = await sandwich(t, gate(true), AUTH_STEPS)
    assert.deepEqual(statuses, [403, 403, 200, 403])
    assert.equal(settled.confirmed, false)
    assert.match(JSON.stringify(settled), /stated_limit_entitled_control_denied/)
  })
})
