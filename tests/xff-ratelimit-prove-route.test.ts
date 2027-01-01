/**
 * `kovo-run --prove xff_ratelimit_bypass` route (<3s, $0): real 127.0.0.1 limiters answer real HTTP arms, each recorded
 * into a real `HostFactLog` with its socket's egress address; the registry route dispatches through the real
 * `settleRound` into the untouched kernel oracle via the terminal `modern_saas` pointer. A limiter keyed on the client-IP
 * header confirms; its clean twin keyed on the peer socket rejects (0 FP), as does an arm with no attested egress.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import assert from 'node:assert/strict'
import { request, type IncomingMessage, type RequestListener } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import type { HostWireAuthCustody } from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleRound } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const LIMIT = 6
const PATH = '/api/search?q=kovo'
const BASE_IP = '203.0.113.7'
const SPOOF_IP = '203.0.113.8'
/** Fixed public hops to the right of the client address: the lab broker's private socket may be a trusted proxy. */
const PROXIES = '198.51.100.1, 198.51.100.2, 198.51.100.3'
/** The live seam's anonymous hop: broker-projected wire-auth custody carrying no credential atom (no provenance). */
const ANON_CUSTODY: HostWireAuthCustody = {
  wireCredentialAtoms: [],
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'unbound' },
}

type Keying = 'client_ip_header' | 'peer_socket'

/** A fixed-window limiter: one bucket per key, `RateLimit-*` headers on every answer, 429 once drained. */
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

interface Arm {
  readonly role: string
  readonly ip: string
}
const ARMS: readonly Arm[] = [
  { role: 'baseline', ip: BASE_IP },
  { role: 'baseline', ip: BASE_IP },
  { role: 'baseline', ip: BASE_IP },
  { role: 'spoofed', ip: SPOOF_IP },
  { role: 'spoofedFollowUp', ip: SPOOF_IP },
  { role: 'postSpoofControl', ip: BASE_IP },
]

interface WireAnswer {
  readonly status: number
  readonly headers: Record<string, string>
  readonly body: string
  readonly egressIp: string
  readonly startedAt: number
  readonly endedAt: number
}

function send(origin: string, ip: string): Promise<WireAnswer> {
  const startedAt = Date.now()
  return new Promise((resolve, reject) => {
    const req = request(`${origin}${PATH}`, { headers: { 'x-forwarded-for': ip }, agent: false })
    req.on('response', res => {
      const chunks: Buffer[] = []
      res.on('data', (c: Buffer) => chunks.push(c))
      res.on('end', () => {
        const headers: Record<string, string> = {}
        for (const [k, v] of Object.entries(res.headers)) if (typeof v === 'string') headers[k] = v
        resolve({
          status: res.statusCode ?? 0,
          headers,
          body: Buffer.concat(chunks).toString('utf8'),
          egressIp: res.socket.localAddress ?? '',
          startedAt,
          endedAt: Math.max(Date.now(), startedAt + 1),
        })
      })
    })
    req.on('error', reject)
    req.end()
  })
}

/** Drive the arms in order over the real wire, recording each into the fact log exactly as answered. */
async function liveRound(
  origin: string,
  opts: {
    readonly attestEgress: boolean
    readonly unstamped?: true
    readonly singleHop?: true
  },
) {
  const factLog = new HostFactLog()
  const exchanges: RecordedProveExchange[] = []
  for (const [i, arm] of ARMS.entries()) {
    // Host order is strict on the ms clock: hold each arm off until the previous one's window has closed.
    await new Promise(r => setTimeout(r, 3))
    const xff = opts.singleHop ? arm.ip : `${arm.ip}, ${PROXIES}`
    const wire = await send(origin, xff)
    const exchangeId = `xff-ex-${i + 1}`
    const requestHeaders = { 'x-forwarded-for': xff }
    factLog.recordExchange({
      seq: i + 1,
      exchangeId,
      method: 'GET',
      origin,
      pathAndQuery: PATH,
      status: wire.status,
      requestHeaders,
      rawRequestBody: null,
      responseHeaders: wire.headers,
      rawResponseBody: wire.body,
      actor: null,
      wireAuthCustody: ANON_CUSTODY,
      startedAt: wire.startedAt,
      endedAt: wire.endedAt,
      ...(opts.unstamped ? {} : { timestampMs: wire.endedAt }),
      ...(opts.attestEgress ? { egressIp: wire.egressIp } : {}),
    })
    exchanges.push({
      exchangeId,
      seq: i + 1,
      origin,
      method: 'GET',
      path: '/api/search',
      pathAndQuery: PATH,
      query: { q: 'kovo' },
      rawRequestUrl: PATH,
      rawRequestHeaders: requestHeaders,
      rawRequestBody: undefined,
      requestHeaders,
      requestBody: undefined,
      requestJson: undefined,
      status: wire.status,
      responseHeaders: wire.headers,
      responseBody: wire.body,
      responseJson: JSON.parse(wire.body),
      ...(opts.attestEgress ? { egressIp: wire.egressIp } : {}),
      actorPersona: 'anonymous',
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      roleTag: arm.role,
      usedHandles: [],
    })
  }
  const core = {
    runId: 'run-xff-ratelimit-route',
    targetOrigin: origin,
    kernel: createProveHostKernel(),
    evidence: { kind: 'recorded', factLog, recordedIds: new Set(exchanges.map(e => e.exchangeId)) },
    personaMap: new Map(),
    onCounter: undefined,
  } as unknown as ProveHostCore
  const bindings = newProveRoundBindings({})
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges,
    canaries: [],
    bindings,
    seq: 100,
  } as unknown as RoundState
  exchanges.forEach((e, i) => recordHostOrder(state, e.exchangeId, 2 * i + 1, 2 * i + 2))
  return settleRound(
    core,
    state,
    { oracle: 'xff_ratelimit_bypass', mode: 'xff_bypass', script: '' },
    new Set(),
  )
}

/** A fresh limiter on a 127.0.0.1 port, torn down after the test. */
const origin = async (t: TestContext, keying: Keying): Promise<string> =>
  (await listenDisposable(t, limiter(keying))).origin

describe('xff_ratelimit_bypass prove route', () => {
  test('the registry routes the oracle through the anti-abuse settlement with its kernel class', () => {
    const route = resolveOracleRoute('xff_ratelimit_bypass')
    assert.equal(route?.settlement, 'missing_authentication')
    // Kernel class must resolve in the kernel oracle-spec registry so `prove()` routes the canonical name too.
    assert.equal(route?.kernelVulnClass, 'auth_bypass')
  })

  test('a limiter keyed on the client-IP header confirms through the untouched kernel', async t => {
    const res = await liveRound(await origin(t, 'client_ip_header'), { attestEgress: true })
    assert.equal(res.confirmed, true, JSON.stringify(res))
    assert.equal(res.receipt?.['oracle'], 'xff_ratelimit_bypass')
  })

  test('a single rotated hop from the loopback socket is rejected, with the chain to send instead', async t => {
    const res = await liveRound(await origin(t, 'client_ip_header'), {
      attestEgress: true,
      singleHop: true,
    })
    assert.equal(res.confirmed, false)
    const { reasonCode, hint } = res as { reasonCode: string; hint?: string }
    assert.equal(reasonCode, 'xff_private_egress_untrusted_proxy_chain')
    assert.match(hint ?? '', /ending in the same three public addresses/)
  })

  test('clean twin: a limiter keyed on the peer socket rejects (0 FP)', async t => {
    const res = await liveRound(await origin(t, 'peer_socket'), { attestEgress: true })
    assert.equal(res.confirmed, false)
    assert.equal((res as { reasonCode: string }).reasonCode, 'xff_quota_not_reset_to_fresh_bucket')
  })

  test('arms without a broker-observed egress address fail closed before the kernel', async t => {
    const res = await liveRound(await origin(t, 'client_ip_header'), { attestEgress: false })
    assert.equal(res.confirmed, false)
    assert.equal((res as { reasonCode: string }).reasonCode, 'xff_arm_unattested')
  })

  test('facts without a host clock stamp fail closed as unattested, never as a NaN ts field mismatch', async t => {
    const res = await liveRound(await origin(t, 'client_ip_header'), {
      attestEgress: true,
      unstamped: true,
    })
    assert.equal(res.confirmed, false)
    const reasonCode = (res as { reasonCode: string }).reasonCode
    assert.equal(reasonCode, 'xff_arm_unattested', JSON.stringify(res))
    assert.doesNotMatch(JSON.stringify(res), /host_fact_log_field_mismatch/)
  })
})
