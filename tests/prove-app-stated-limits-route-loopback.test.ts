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
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { settleAppStatedLimitsRound } from '../src/server/verify/coding-prove/prove-app-stated-limits-route.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('prove-app-stated-limits-route-loopback', after)

const HOP_HEADER = 'x-client-hop'
const PATH = '/api/reports/q3'
const QUOTA = 2

/** Loopback limiter: `QUOTA` hits per bucket, then `429 Retry-After: 30`. `keyOnHop` = the vulnerable twin. */
function limiter(keyOnHop: boolean): RequestListener {
  const hits = new Map<string, number>()
  return (req, res) => {
    const hop = req.headers[HOP_HEADER]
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

const persona = (handle: string, origin: string): ResolvedPersona => ({
  id: `p-${handle}`,
  handle,
  roleLabel: handle,
  tenantRef: 'org-a',
  originAllowlist: [origin],
  authKind: 'bearer',
  headerName: null,
  secret: `tok_${randomBytes(16).toString('hex')}`,
  canaryMarkers: [],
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

async function sandwich(app: RequestListener, steps: readonly Step[]) {
  const server = createServer(app)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  try {
    const personas = [persona('mia', origin), persona('owner', origin)]
    OWNER_AUTH.value = `Bearer ${personas[1]!.secret}`
    const builder = createSecretNeedleBuilder()
    for (const p of personas) builder.addPersona(p, { refreshFromDisk: false })
    const grant: Grant = {
      origin,
      tier: 3,
      maxRpsPerOrigin: 300,
      allowLocalLab: true,
      canRead: o => o === origin,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
      audit: () => {},
      personas: new Map(personas.map(p => [p.handle, p])),
    }
    const factLog = createHostFactLog()
    let n = 0
    const ctx = {
      host: {
        runtime: liveHostRuntime,
        signal: new AbortController().signal,
        broker: new SealedRunBroker({
          rejectUnauthorized: false,
          storage: brokerStore,
        }),
        storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
        exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
        trace: { count: () => {} },
      },
      run: { id: `run-asl-${randomBytes(4).toString('hex')}`, scopeRevision: 1 },
      assignmentId: 'asg-asl',
      grant,
      factLog,
      secrets: builder.build(),
      metrics: { terminationReason: 'completed', probesSent: 0 },
      recordedExchanges: [],
      exchangeMeta: new Map(),
      disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
      principalTiers: new Map(),
      deadlineMs: Date.now() + 60_000,
      breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    } as unknown as V9EgressCtx
    const transport = createV9BrokerTransport(ctx)
    const exchanges: RecordedProveExchange[] = []
    const canaries: { handle: string; kind: 'mutationCanary'; plaintext: string }[] = []
    const send = async (step: Step) => {
      const { who, role: roleTag } = step
      const mint = step.varied ? `kovo${randomBytes(9).toString('hex')}` : null
      if (mint) canaries.push({ handle: 'kovo-mint-1', kind: 'mutationCanary', plaintext: mint })
      const headers: Record<string, string> = mint ? { [HOP_HEADER]: mint } : {}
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
    const core = {
      evidence: {
        kind: 'recorded',
        factLog,
        recordedIds: new Set(exchanges.map(e => e.exchangeId)),
      },
      kernel: createKernel(),
      runId: 'run-asl',
      personaMap: new Map(),
      onCounter: () => {},
    } as unknown as ProveHostCore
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

  it('vulnerable twin: a header-keyed bucket confirms 429 -> 200 -> 429 for one persona', async () => {
    const { statuses, settled } = await sandwich(limiter(true), throttleSteps('mia'))
    assert.deepEqual(statuses, [200, 200, 429, 200, 429])
    assert.equal(settled.confirmed, true, JSON.stringify(settled))
    assert.match(JSON.stringify(settled), /"vulnClass":"xff_ratelimit_bypass"/)
  })

  it('clean twin: a credential-keyed bucket throttles the varied arm too (rejected)', async () => {
    const { statuses, settled } = await sandwich(limiter(false), throttleSteps('mia'))
    assert.deepEqual(statuses, [200, 200, 429, 429, 429])
    assert.equal(settled.confirmed, false)
    assert.match(JSON.stringify(settled), /stated_limit_varied_not_allowed/)
  })

  it('clean twin: the varied arm sent as another persona is a credential swap (rejected)', async () => {
    const { statuses, settled } = await sandwich(limiter(true), throttleSteps('owner'))
    assert.deepEqual(statuses, [200, 200, 429, 200, 429])
    assert.equal(settled.confirmed, false)
    assert.match(JSON.stringify(settled), /stated_limit_credential_swap/)
  })

  it('vulnerable twin: any hop value lifts a member-denied read the owner may make (403 -> 200 -> 403)', async () => {
    const { statuses, settled } = await sandwich(gate(false), AUTH_STEPS)
    assert.deepEqual(statuses, [200, 403, 200, 403])
    assert.equal(settled.confirmed, true, JSON.stringify(settled))
    assert.match(JSON.stringify(settled), /"vulnClass":"auth_bypass"/)
  })

  it('clean twin: a request-context gate denies the entitled owner too (rejected)', async () => {
    const { statuses, settled } = await sandwich(gate(true), AUTH_STEPS)
    assert.deepEqual(statuses, [403, 403, 200, 403])
    assert.equal(settled.confirmed, false)
    assert.match(JSON.stringify(settled), /stated_limit_entitled_control_denied/)
  })
})
