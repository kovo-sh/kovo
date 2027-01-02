/**
 * `HostFactLog.recordBrokerExchange` stamps the host clock `timestampMs` (<3s, $0). The broker retest tail
 * (`sendBrokerProveHop`) forwards the hop's host `startedAt`; the fact must carry it as `timestampMs` (the same
 * convention as `HostFactLog.fromStore`), or the `xff_ratelimit_bypass` route rejects every brokered arm as
 * `xff_arm_unattested` ("carries no host clock stamp"). A hop recorded with no `startedAt` stays unstamped: the host
 * fact log is kernel-manifested (no clock reads), so it never mints a stamp and the route still fails closed.
 *
 * Real `RequestBroker` -> real 127.0.0.1 limiter -> real `HostFactLog` -> real `settleRound`.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage, RequestListener } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type {
  KernelBrokerExchangePort,
  KernelBrokerRequestPort,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleRound } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

const LIMIT = 6
const PATH = '/api/search?q=kovo'
const BASE_IP = '203.0.113.7'
const SPOOF_IP = '203.0.113.8'
/** Fixed public hops to the right of the client address: the lab broker's private socket may be a trusted proxy. */
const PROXIES = '198.51.99.1, 198.51.99.2, 198.51.99.3'
const ARMS = [
  { role: 'baseline', ip: BASE_IP },
  { role: 'baseline', ip: BASE_IP },
  { role: 'baseline', ip: BASE_IP },
  { role: 'spoofed', ip: SPOOF_IP },
  { role: 'spoofedFollowUp', ip: SPOOF_IP },
  { role: 'postSpoofControl', ip: BASE_IP },
] as const

type Keying = 'client_ip_header' | 'peer_socket'

function limiter(keying: Keying): RequestListener {
  const buckets = new Map<string, number>()
  return (req: IncomingMessage, res) => {
    const xff = req.headers['x-forwarded-for']
    const key =
      keying === 'client_ip_header' && typeof xff === 'string'
        ? xff.split(',')[0]!.trim()
        : (req.socket.remoteAddress ?? '')
    const left = Math.max(0, (buckets.get(key) ?? LIMIT) - 1)
    const drained = buckets.has(key) && buckets.get(key) === 0
    buckets.set(key, left)
    res.writeHead(drained ? 429 : 200, {
      'content-type': 'application/json',
      'ratelimit-limit': String(LIMIT),
      'ratelimit-remaining': String(left),
      'ratelimit-reset': '60',
    })
    res.end(drained ? '{"error":"slow_down"}' : '{"results":[]}')
  }
}

const REQUEST: KernelBrokerRequestPort = {
  origin: 'http://127.0.0.1:9',
  method: 'GET',
  pathAndQuery: '/x',
}
const EXCHANGE: KernelBrokerExchangePort & { readonly bodyTruncated: boolean } = {
  method: 'GET',
  origin: 'http://127.0.0.1:9',
  pathAndQuery: '/x',
  personaHandle: null,
  status: 200,
  reqHeaders: {},
  respHeaders: {},
  body: '{}',
  durationMs: 7,
  bodyTruncated: false,
}

describe('HostFactLog.recordBrokerExchange host clock stamp', () => {
  test('stamps timestampMs from meta.startedAt (and the window from the same clock)', () => {
    const fact = new HostFactLog().recordBrokerExchange('ts-1', REQUEST, EXCHANGE, {
      startedAt: 1_700_000_000_000,
    })
    assert.equal(fact.timestampMs, 1_700_000_000_000)
    assert.equal(fact.startedAt, 1_700_000_000_000)
    assert.equal(fact.endedAt, 1_700_000_000_007)
  })

  test('no startedAt: no stamp is minted (unstamped facts stay unattested)', () => {
    const fact = new HostFactLog().recordBrokerExchange('ts-2', REQUEST, EXCHANGE)
    assert.equal(fact.timestampMs, undefined)
    assert.equal(fact.endedAt, undefined)
  })

  test('non-finite startedAt: no stamp is minted (fails closed)', () => {
    for (const startedAt of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const fact = new HostFactLog().recordBrokerExchange('ts-3', REQUEST, EXCHANGE, { startedAt })
      assert.equal(fact.timestampMs, undefined)
    }
  })
})

/** Drive every arm through the real broker and record it through the production retest tail. */
async function brokeredRound(t: TestContext, keying: Keying, stamped: boolean) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const { origin } = await listenDisposable(t, limiter(keying))
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => undefined,
    personas: new Map(),
  }
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const factLog = new HostFactLog()
  const exchanges: RecordedProveExchange[] = []
  for (const [i, arm] of ARMS.entries()) {
    // Host order is strict on the ms clock: hold each arm off until the previous one's window has closed.
    await new Promise(r => setTimeout(r, 3))
    const headers = { 'x-forwarded-for': `${arm.ip}, ${PROXIES}` }
    const brokerRequest: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin,
      method: 'GET',
      pathAndQuery: PATH,
      headers,
      followRedirects: false,
    }
    const exchangeId = `xff-broker-${i + 1}`
    const signal = AbortSignal.timeout(4_000)
    const view = stamped
      ? await sendBrokerProveHop({
          factLog,
          exchangeIdOf: () => exchangeId,
          scriptRequest: {
            method: 'GET',
            url: `${origin}${PATH}`,
            headers,
            round: { kind: 'no_round', reason: 'test' },
          },
          brokerRequest,
          execute: req => broker.executeHttp(req, grant, signal),
          grant,
          actorTenant: null,
          onRecordedUnadmitted: () => undefined,
          onWireBodyRecorded: () => undefined,
        })
      : await broker.executeHttp(brokerRequest, grant, signal).then(
          response => (
            factLog.recordBrokerExchange(exchangeId, brokerRequest, kernelExchangeOf(response)),
            {
              ...response,
              headers: response.respHeaders,
              egressIp: response.egressIp ?? undefined,
              credentialFingerprint: undefined,
            }
          ),
        )
    exchanges.push({
      exchangeId,
      seq: i + 1,
      origin,
      method: 'GET',
      path: '/api/search',
      pathAndQuery: PATH,
      query: { q: 'kovo' },
      rawRequestUrl: PATH,
      rawRequestHeaders: headers,
      rawRequestBody: undefined,
      requestHeaders: headers,
      requestBody: undefined,
      requestJson: undefined,
      status: view.status,
      responseHeaders: view.headers,
      responseBody: view.body,
      responseJson: JSON.parse(view.body),
      ...(view.egressIp ? { egressIp: view.egressIp } : {}),
      actorPersona: 'anonymous',
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: view.credentialFingerprint ?? null,
      roleTag: arm.role,
      usedHandles: [],
    })
  }
  const core = {
    runId: 'run-broker-exchange-timestamp',
    targetOrigin: origin,
    kernel: createProveHostKernel(),
    evidence: { kind: 'recorded', factLog, recordedIds: new Set(exchanges.map(e => e.exchangeId)) },
    personaMap: new Map(),
    onCounter: undefined,
  } as unknown as ProveHostCore
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges,
    canaries: [],
    bindings: newProveRoundBindings({}),
    seq: 100,
  } as unknown as RoundState
  exchanges.forEach((e, i) => recordHostOrder(state, e.exchangeId, 2 * i + 1, 2 * i + 2))
  const res = await settleRound(
    core,
    state,
    { oracle: 'xff_ratelimit_bypass', mode: 'xff_bypass', script: '' },
    new Set(),
  )
  return { res, factLog, exchanges }
}

const reasonOf = (res: unknown): string => (res as { reasonCode: string }).reasonCode

describe('sendBrokerProveHop -> recordBrokerExchange -> xff_ratelimit_bypass route', () => {
  test('brokered arms carry timestampMs, pass host clock attestation and go to policy review', async t => {
    const { res, factLog, exchanges } = await brokeredRound(t, 'client_ip_header', true)
    for (const e of exchanges) {
      const ts = factLog.getExchange(e.exchangeId)?.timestampMs
      assert.ok(typeof ts === 'number' && Number.isFinite(ts), `${e.exchangeId} unstamped`)
    }
    assert.equal(res.confirmed, false, JSON.stringify(res))
    assert.equal(reasonOf(res), 'effect_policy_open', JSON.stringify(res))
  })

  test('a hop the broker held before its wire send still encloses the instant the target received it', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    let receivedAt = Number.NaN
    const { origin } = await listenDisposable(t, (_req, res) => {
      receivedAt = Date.now()
      res.end('ok')
    })
    const grant: Grant = {
      ...{ origin, tier: 2, allowLocalLab: true, personas: new Map() },
      canRead: o => o === origin,
      audit: () => undefined,
    }
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const factLog = new HostFactLog()
    await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => 'held-1',
      scriptRequest: {
        ...{ method: 'GET', url: `${origin}/x`, headers: {} },
        round: { kind: 'no_round', reason: 'test' },
      },
      brokerRequest: {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin, method: 'GET', pathAndQuery: '/x', headers: {} },
      },
      // The broker's `durationMs` starts at its wire send, so an admission wait before it is not in that duration.
      execute: async req => {
        await new Promise(r => setTimeout(r, 250))
        return broker.executeHttp(req, grant, AbortSignal.timeout(4_000))
      },
      ...{ grant, actorTenant: null },
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
    const { startedAt = Number.NaN, endedAt = Number.NaN } = factLog.getExchange('held-1') ?? {}
    assert.ok(
      startedAt <= receivedAt && receivedAt <= endedAt,
      `${startedAt} ${receivedAt} ${endedAt}`,
    )
  })

  test('clean twin: a peer-socket limiter never confirms and passes attestation (0 FP)', async t => {
    const { res } = await brokeredRound(t, 'peer_socket', true)
    assert.equal(res.confirmed, false)
    assert.equal(res.reasonCode, 'effect_policy_open', JSON.stringify(res))
  })

  test('an exchange genuinely missing timestampMs still fails closed as xff_arm_unattested', async t => {
    const { res } = await brokeredRound(t, 'client_ip_header', false)
    assert.equal(res.confirmed, false)
    assert.equal(reasonOf(res), 'xff_arm_unattested', JSON.stringify(res))
    assert.match(JSON.stringify(res), /no host clock stamp/)
  })
})
