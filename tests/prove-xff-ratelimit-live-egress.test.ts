/**
 * Gen10 P0-1b/c live egress (Rung-1, <5s, $0): real `RequestBroker` live-seam transport -> real 127.0.0.1 limiter twin
 * -> real `HostFactLog` (broker wire-auth custody + egress socket per hop) -> `settleXffRateLimitRound` -> untouched
 * kernel. Every arm is anonymous (no persona) and rides the round-isolated jar holding the app's anonymous cookies. The
 * route seals the arm's credential identity as `sha256(sorted (carrier, name, valueHmac))` over the broker's run-keyed
 * cookie atoms: one jar seals one deterministic identity across arms (vulnerable twin confirms), a jar the app rotates
 * mid-round seals a second identity (rejects), and a socket-keyed limiter never lets the spoofed header open a bucket.
 * The broker reaches the twin from loopback, where an app that trusts private peers treats it as its own proxy: that
 * app is safe, and only a rotation to the left of three fixed public hops confirms.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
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
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'

const PATH = '/api/search?q=kovo'
const LIMIT = 6
const BASE_IP = '203.0.113.7'
const SPOOF_IP = '203.0.113.8'
/** Fixed public hops to the right of the client address: the lab broker's private socket may be a trusted proxy. */
const PROXIES = '198.51.100.1, 198.51.100.2, 198.51.100.3'
const ROLES = [
  ['baseline', BASE_IP],
  ['baseline', BASE_IP],
  ['baseline', BASE_IP],
  ['spoofed', SPOOF_IP],
  ['spoofedFollowUp', SPOOF_IP],
  ['postSpoofControl', BASE_IP],
] as const

/** What the arms send: the client address alone, or followed by three fixed public hops. */
type Chain = 'single_hop' | 'fixed_tail'
/** `trust_private`: a safe app that skips private addresses from the socket leftwards and keys on the first public one. */
type Keying = 'leftmost_hop' | 'socket' | 'trust_private'

const isLoopback = (ip: string): boolean => ip === '127.0.0.1' || ip === '::ffff:127.0.0.1'

function bucketKeyOf(keying: Keying, xff: string | undefined, socketIp: string): string {
  const hops = (xff ?? '').split(',').map(h => h.trim())
  if (xff === undefined || keying === 'socket') return socketIp
  if (keying === 'leftmost_hop') return hops[0]!
  return isLoopback(socketIp) ? hops.at(-1)! : socketIp
}

/**
 * Limiter (`LIMIT` per bucket) keyed on the leftmost client-IP hop (vulnerable), the socket, or trusted proxies. A hop
 * without the anonymous session cookie (or the hop `rotateAt` counts to) is issued a fresh `Set-Cookie`; the
 * round jar attaches it on every later hop.
 */
function limiter(keying: Keying, rotateAt?: number): RequestListener {
  const hits = new Map<string, number>()
  let hop = 0
  return (req, res) => {
    hop += 1
    const xff = req.headers['x-forwarded-for']
    const key = bucketKeyOf(
      keying,
      typeof xff === 'string' ? xff : undefined,
      req.socket.remoteAddress ?? '',
    )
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
async function liveRound(
  t: TestContext,
  app: RequestListener,
  chain: Chain = 'fixed_tail',
): Promise<LiveRound> {
  const server = createServer(app)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  try {
    const egress = realEgressContext(realGrant(t, { origins: [origin], maxRpsPerOrigin: 200 }))
    const { factLog } = egress
    const transport = createV9BrokerTransport(egress)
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
        headers: { 'x-forwarded-for': chain === 'fixed_tail' ? `${ip}, ${PROXIES}` : ip },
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

  it('vulnerable twin: every arm carries projected jar cookie atoms + egress, and the kernel confirms', async t => {
    const { factLog, exchanges, settled } = await liveRound(t, limiter('leftmost_hop'))
    for (const e of exchanges) {
      const atoms = factLog.getExchange(e.exchangeId)?.wireAuthCustody?.wireCredentialAtoms ?? []
      assert.deepEqual(atoms.map(a => `${a.carrier}:${a.name}`).sort(), [
        'cookie:anon_sid',
        'cookie:lang',
      ])
      assert.ok(e.egressIp, `${e.exchangeId} carries the broker-observed egress address`)
      assert.equal(factLog.getExchange(e.exchangeId)?.egressIp, e.egressIp)
    }
    assert.equal(settled.confirmed, true, JSON.stringify(settled))
  })

  it('a jar the app rotates mid-round seals a second identity and the kernel rejects', async t => {
    // Hop 1 primes; hop 4 (the third baseline) carries the old jar and receives a rotated anon_sid for hop 5 onwards.
    const { settled } = await liveRound(t, limiter('leftmost_hop', 4))
    assert.equal(settled.confirmed, false, JSON.stringify(settled))
    assert.notEqual(settled.reasonCode, 'xff_arm_unattested', JSON.stringify(settled))
  })

  it('clean twin: a socket-keyed limiter never confirms', async t => {
    const { settled } = await liveRound(t, limiter('socket'))
    assert.equal(settled.confirmed, false, JSON.stringify(settled))
    assert.notEqual(settled.reasonCode, 'xff_arm_unattested', JSON.stringify(settled))
  })

  it('clean twin: an app that trusts private peers opens a fresh bucket on one rotated hop and is rejected', async t => {
    const { exchanges, settled } = await liveRound(t, limiter('trust_private'), 'single_hop')
    // The wire shows the full differential: the spoofed address starts over where the baseline did.
    const remaining = exchanges.map(e => Number(e.responseHeaders['ratelimit-remaining']))
    assert.deepEqual(remaining, [5, 4, 3, 5, 4, 2])
    assert.equal(settled.confirmed, false, JSON.stringify(settled))
    assert.equal(settled.reasonCode, 'xff_private_egress_untrusted_proxy_chain')
  })

  it('clean twin: with three fixed public hops the same app keeps one bucket', async t => {
    const { settled } = await liveRound(t, limiter('trust_private'))
    assert.equal(settled.confirmed, false, JSON.stringify(settled))
    assert.equal(settled.reasonCode, 'xff_quota_not_reset_to_fresh_bucket')
  })
})
