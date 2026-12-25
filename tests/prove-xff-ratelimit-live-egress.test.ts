/**
 * Gen10 P0-1b/c live egress (Rung-1, <5s, $0): real `RequestBroker` live-seam transport -> real 127.0.0.1 limiter twin
 * -> real `HostFactLog` (broker wire-auth custody + egress socket per hop) -> `settleXffRateLimitRound` -> untouched
 * kernel. Every arm is anonymous (no persona) and rides the round-isolated jar holding the app's anonymous cookies. The
 * route seals the arm's credential identity as `sha256(sorted (carrier, name, valueHmac))` over the broker's run-keyed
 * cookie atoms: one jar seals one deterministic identity across arms (vulnerable twin confirms), a jar the app rotates
 * mid-round seals a second identity (rejects), and a socket-keyed limiter never lets the spoofed header open a bucket.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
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
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('prove-xff-ratelimit-live-egress', after)

const PATH = '/api/search?q=kovo'
const LIMIT = 6
const BASE_IP = '203.0.113.7'
const SPOOF_IP = '198.51.100.9'
const ROLES = [
  ['baseline', BASE_IP],
  ['baseline', BASE_IP],
  ['baseline', BASE_IP],
  ['spoofed', SPOOF_IP],
  ['spoofedFollowUp', SPOOF_IP],
  ['postSpoofControl', BASE_IP],
] as const

/**
 * Limiter (`LIMIT` per bucket) keyed on the client-IP header (`keyOnHeader`, vulnerable) or the socket (clean). A hop
 * without the anonymous session cookie (or the hop `rotateAt` counts to) is issued a fresh `Set-Cookie`; the
 * round jar attaches it on every later hop.
 */
function limiter(keyOnHeader: boolean, rotateAt?: number): RequestListener {
  const hits = new Map<string, number>()
  let hop = 0
  return (req, res) => {
    hop += 1
    const xff = req.headers['x-forwarded-for']
    const key = keyOnHeader && typeof xff === 'string' ? xff : (req.socket.remoteAddress ?? '')
    const n = (hits.get(key) ?? 0) + 1
    hits.set(key, n)
    const issue = !(req.headers.cookie ?? '').includes('anon_sid=') || hop === rotateAt
    res.writeHead(200, {
      'content-type': 'application/json',
      'ratelimit-limit': String(LIMIT),
      'ratelimit-remaining': String(Math.max(0, LIMIT - n)),
      'ratelimit-reset': '60',
      ...(issue
        ? {
            'set-cookie': [
              `anon_sid=${randomBytes(16).toString('hex')}; Path=/`,
              'lang=en; Path=/',
            ],
          }
        : {}),
    })
    res.end('{"results":[]}')
  }
}

interface LiveRound {
  readonly factLog: HostFactLog
  readonly exchanges: RecordedProveExchange[]
  readonly settled: ReturnType<typeof settleXffRateLimitRound>
}

/**
 * Drive one untagged priming hop (the app issues the anonymous jar) and then the six anonymous arms through the real
 * broker on one round-isolated session jar.
 */
async function liveRound(app: RequestListener): Promise<LiveRound> {
  const server = createServer(app)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  try {
    const grant: Grant = {
      origin,
      tier: 3,
      maxRpsPerOrigin: 300,
      allowLocalLab: true,
      canRead: o => o === origin,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
      audit: () => {},
      personas: new Map(),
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
      run: { id: `run-xff-live-${randomBytes(4).toString('hex')}`, scopeRevision: 1 },
      assignmentId: 'asg-xff-live',
      grant,
      factLog,
      secrets: createSecretNeedleBuilder().build(),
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
    const session = 'xff-anon-round'
    await transport({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      origin,
      method: 'GET',
      path: '/',
      headers: {},
      session,
    })
    for (const [i, [roleTag, ip]] of ROLES.entries()) {
      // Host order is strict on the ms clock: hold each arm off until the previous one's window has closed.
      await new Promise(r => setTimeout(r, 3))
      const res = await transport({
        round: { kind: 'no_round', reason: 'test' },
        hopCustody: 'isolated_prove',
        origin,
        method: 'GET',
        path: PATH,
        headers: { 'x-forwarded-for': ip },
        session,
        rawRateLimitProbe: true,
      })
      const fact = factLog.getExchange(res.exchangeId!)!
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
      runId: 'run-xff-live',
      targetOrigin: origin,
      kernel: createProveHostKernel(),
      evidence: {
        kind: 'recorded',
        factLog,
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
    const settled = settleXffRateLimitRound(core, state, {
      oracle: 'xff_ratelimit_bypass',
      mode: 'xff_bypass',
      script: '',
    })
    return { factLog, exchanges, settled }
  } finally {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
}

describe('xff_ratelimit_bypass live egress: cookie-bearing anonymous arms seal one atom-hash identity', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('vulnerable twin: every arm carries projected jar cookie atoms + egress, and the kernel confirms', async () => {
    const { factLog, exchanges, settled } = await liveRound(limiter(true))
    for (const e of exchanges) {
      const atoms = factLog.getExchange(e.exchangeId)?.wireAuthCustody?.wireCredentialAtoms ?? []
      assert.deepEqual(atoms.map(a => `${a.carrier}:${a.name}`).sort(), [
        'cookie:anon_sid',
        'cookie:lang',
      ])
      assert.ok(e.egressIp, `${e.exchangeId} carries the broker-observed egress address`)
    }
    assert.equal(settled.confirmed, true, JSON.stringify(settled))
  })

  it('a jar the app rotates mid-round seals a second identity and the kernel rejects', async () => {
    // Hop 1 primes; hop 4 (the third baseline) carries the old jar and receives a rotated anon_sid for hop 5 onwards.
    const { settled } = await liveRound(limiter(true, 4))
    assert.equal(settled.confirmed, false, JSON.stringify(settled))
    assert.notEqual(settled.reasonCode, 'xff_arm_unattested', JSON.stringify(settled))
  })

  it('clean twin: a socket-keyed limiter never confirms', async () => {
    const { settled } = await liveRound(limiter(false))
    assert.equal(settled.confirmed, false, JSON.stringify(settled))
    assert.notEqual(settled.reasonCode, 'xff_arm_unattested', JSON.stringify(settled))
  })
})
