/**
 * ORACLE-SHAPE-D1 host producers (`carrier: 'redirect'`): the canary broker answers a redirect carrier's external
 * callback with a 3xx into a per-mint host-held internal sentinel and records `redirect_served` (digest =
 * sha256(sentinel token)); the prove host forwards that receipt on the live carrier plus the sentinel's `internal_hit`
 * (resolved through the broker's redirect plan) into the causal `oob_custody` settlement.
 *
 * Loopback (< 5s, private-lab topology: external and internal bases both on 127.0.0.1):
 *   (a) a target that follows the broker's `302 Location` into the private internal listener, with no refused
 *       direct-internal twin, fails closed (the by-design fetcher shape; P2-2B-5: at the causal
 *       `oob_internal_control_overlap` gate);
 *   (b) a target that does not follow the 302 rejects (also at that gate), and a silent clean twin rejects
 *       `oob_no_connection_hit` (0 FP);
 *   (c) the host-held sentinel never reaches the script's mint value, the prove outcome, or any request plane.
 */
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import '../src/server/storage/oob-relay.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../src/server/run-safety-budgets.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  bindBrokerOobCustody,
  oobMintCarrierOf,
} from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { valueOf } from './helpers/result-arms.ts'

type TargetMode = 'follow' | 'no_follow' | 'clean'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const
const TOKEN_RE = /kovo-canary-[0-9a-f]{32}/g
const REDIRECT_SCRIPT = `
  const live = kovo.mint('oobCanary', { carrier: 'redirect' })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: inert } }))
  await kovo.probe(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: live } }))
`
const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

describe("carrier: 'redirect' host producers (broker 3xx -> host-held internal sentinel)", () => {
  let broker: CanaryBroker
  let target: Server
  let targetOrigin = ''
  let mode: TargetMode = 'follow'
  /**
   * One strictly increasing host clock for broker receipts, exchange stamps and the collector watch: every read
   * advances 1ms and a hop start jumps `HOP_STEP_MS`, so the 3xx hop is strictly before the sentinel hit (the kernel
   * reads an equal-millisecond stamp as no order) and a preceding control's watch never covers the probe's receipts.
   */
  const HOP_STEP_MS = 1_000
  let clockMs = Date.now()
  const nowMs = (): number => (clockMs += 1)
  /** The collector's clock: each capture reads the broker as after the drain's wait for the kernel's full grace. */
  const drainedMs = (): number => (clockMs += OOB_CUSTODY_GRACE_DEFAULT_MS)

  /** Server-side GET of the submitted URL: `follow` follows redirects, `no_follow` refuses them, `clean` never fetches. */
  async function webhookFetch(url: string): Promise<void> {
    if (mode === 'clean' || !/^https?:\/\//.test(url)) return
    const redirect = mode === 'follow' ? 'follow' : 'manual'
    const res = await fetch(url, { redirect, signal: AbortSignal.timeout(2_000) }).catch(() => null)
    await res?.text()
  }

  before(async () => {
    broker = new CanaryBroker({ now: nowMs })
    await broker.startListener({ host: '127.0.0.1', port: 0, imds: { host: '127.0.0.1', port: 0 } })
    target = createServer((req, res) => {
      let raw = ''
      req.on('data', c => (raw += c))
      req.on('end', () => {
        void (async () => {
          await webhookFetch(String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? ''))
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ queued: true }))
        })()
      })
    })
    await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
    targetOrigin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  })

  after(async () => {
    target.closeAllConnections()
    await new Promise<void>(r => target.close(() => r()))
    await broker.stopListener()
    broker.closeOob()
  })

  /** Loopback send recording every hop into `factLog` on the shared host clock. */
  function loopbackSend(factLog: HostFactLog, runId: string): CodingProveHostOptions['send'] {
    let seq = 0
    return async (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
      const url = new URL(req.url)
      const startedAt = (clockMs += HOP_STEP_MS)
      const res = await fetch(url, {
        method: req.method,
        ...(req.headers ? { headers: { ...req.headers } } : {}),
        ...(req.body !== undefined ? { body: req.body } : {}),
        redirect: 'manual',
        signal,
      })
      const body = await res.text()
      const respHeaders = Object.fromEntries(res.headers.entries())
      const exchangeId = `${runId}:x${++seq}`
      const brokerReq = {
        origin: url.origin,
        method: req.method.toUpperCase(),
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
      }
      factLog.recordBrokerExchange(
        exchangeId,
        brokerReq as never,
        {
          ...brokerReq,
          status: res.status,
          reqHeaders: brokerReq.headers,
          respHeaders,
          body,
          bodyPreview: body,
          bodyTruncated: false,
          durationMs: nowMs() - startedAt,
        } as never,
        { actorTenant: persona === 'anonymous' ? null : 't-a', startedAt },
      )
      return {
        status: res.status,
        headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
        body,
      }
    }
  }

  async function prove(runId: string, targetMode: TargetMode) {
    mode = targetMode
    const factLog = createProveHostFactLog()
    const recording = bindRecordedEvidence(factLog, loopbackSend(factLog, runId))
    const host = createCodingProveHost({
      runId,
      targetOrigin,
      personas: attestedPersonas([...PERSONAS]),
      send: recording.send,
      ...proveHostTestPorts(recording.evidence),
      kernel: createProveHostKernel(),
      oobCustody: bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET, drainedMs),
    })
    const outcome = await host.runProofScript({ oracle: 'oob_custody', script: REDIRECT_SCRIPT })
    const tiers = factLog
      .listOobEvents()
      .map(e => /"tier":"([a-z_]+)"/.exec(JSON.stringify(e))?.[1])
    // Every broker token any recorded request plane carried, and the host-held sentinels they resolve to.
    const requestText = JSON.stringify(
      factLog.orderedExchanges().map(f => [f.pathAndQuery, f.requestHeaders, f.rawRequestBody]),
    )
    const carried = [...new Set(requestText.match(TOKEN_RE) ?? [])]
    const sentinels = carried.flatMap(t => broker.redirectSentinelOf(t, runId) ?? [])
    return { outcome, tiers, requestText, sentinels }
  }

  it('mints only the external callback URL; the broker 3xx names the host-held sentinel', async () => {
    assert.equal(oobMintCarrierOf({ carrier: 'redirect' }), 'redirect')
    const runId = 'oob-3xx-shape'
    const port = bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET, nowMs)
    assert.equal(port.kind, 'bound')
    const m = valueOf(port.mintOobCallback('redirect', SECRET_READBACK_REPLY))
    assert.equal(m.carrier, 'redirect')
    assert.equal(m.value, `${broker.listenerInfo().effectiveBaseUrl}/c/${m.token}`)
    assert.equal(broker.carrierRoleOf(m.token, runId), 'live')
    const sentinel = broker.redirectSentinelOf(m.token, runId)
    assert.ok(sentinel && sentinel !== m.token)
    assert.equal(broker.carrierRoleOf(sentinel, runId), 'internal')
    assert.equal(broker.redirectSentinelOf(m.token, 'oob-3xx-other-run'), null)
    assert.ok(!m.value.includes(sentinel))

    const get = await fetch(m.value, { redirect: 'manual', signal: AbortSignal.timeout(2_000) })
    await get.text()
    assert.equal(get.status, 302)
    assert.equal(get.headers.get('location'), `${broker.imdsBaseUrl()}/s/${sentinel}/${m.token}`)
    const post = await fetch(m.value, {
      method: 'POST',
      body: '{}',
      redirect: 'manual',
      signal: AbortSignal.timeout(2_000),
    })
    await post.text()
    assert.equal(post.status, 307)
    const hits = broker.checkCanary(m.token, { runId }).hits
    assert.deepEqual(
      hits.map(h => [h.receiptKind, h.redirectSentinelTokenSha256]),
      [
        ['redirect_served', sha256(sentinel)],
        ['redirect_served', sha256(sentinel)],
      ],
    )
    assert.ok(!JSON.stringify(hits).includes(sentinel), 'the receipt carries only the digest')
  })

  it('leaves default 200 and readback replies untouched for non-redirect tokens', async () => {
    const plain = broker.mintCanary('oob-3xx-default', 'plain')
    const readback = broker.issueReadbackToken('oob-3xx-default', 'readback')
    const a = await fetch(plain.httpUrl, { redirect: 'manual', signal: AbortSignal.timeout(2_000) })
    assert.deepEqual([a.status, await a.text()], [200, 'kovo-canary-ok'])
    const b = await fetch(readback.httpUrl, {
      redirect: 'manual',
      signal: AbortSignal.timeout(2_000),
    })
    assert.equal(b.status, 200)
    assert.ok((await b.text()).includes(readback.responseSecret))
    assert.equal(broker.redirectSentinelOf(plain.token, 'oob-3xx-default'), null)
  })

  it('run unsubscribe drops the redirect plan (the carrier then answers the default 200)', async () => {
    const m = broker.issueRedirectCarrier('oob-3xx-evict', 'evict')
    assert.ok(m)
    assert.ok(broker.redirectSentinelOf(m.token, 'oob-3xx-evict'))
    broker.unsubscribeRun('oob-3xx-evict')
    assert.equal(broker.redirectSentinelOf(m.token, 'oob-3xx-evict'), null)
    const res = await fetch(m.httpUrl, { redirect: 'manual', signal: AbortSignal.timeout(2_000) })
    assert.deepEqual([res.status, res.headers.get('location')], [200, null])
    await res.text()
  })

  it('(a)+(c) a followed 302 without a refused direct-internal control fails closed (Mealapp-class 0 FP)', async () => {
    assert.deepEqual(broker.addressClass(), { externalIsPrivate: true, internalIsPrivate: true })
    const { outcome, tiers, requestText, sentinels } = await prove('oob-3xx-follow', 'follow')
    // A by-design fetcher follows the 3xx as readily as it fetches the private URL directly; until the host records a
    // refused direct-internal twin the co-hosted redirect tier stays unproven.
    // P2-2B-5: the causal tier refuses the served 302 inside the control-first watch before any redirect gate.
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'oob_internal_control_overlap')
    assert.deepEqual(tiers, [])
    assert.ok(sentinels.length > 0)
    for (const sentinel of sentinels) {
      assert.ok(!requestText.includes(sentinel), 'no request plane carries the sentinel')
      assert.ok(
        !JSON.stringify(outcome).includes(sentinel),
        'the agent return value never names it',
      )
    }
  })

  it('(b) a target that does not follow the 302 is the blind webhook shape (0 FP)', async () => {
    const { outcome, tiers, sentinels } = await prove('oob-3xx-no-follow', 'no_follow')
    assert.equal(outcome.confirmed, false)
    // The served 302 receipt lands inside the control-first watch: the causal overlap gate fires first.
    assert.equal(outcome.reasonCode, 'oob_internal_control_overlap')
    assert.deepEqual(tiers, [])
    assert.ok(sentinels.length > 0)
    for (const sentinel of sentinels) assert.ok(!JSON.stringify(outcome).includes(sentinel))
  })

  it('(b) a silent clean twin rejects with no OOB event (0 FP)', async () => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const { outcome, tiers } = await prove('oob-3xx-clean', 'clean')
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
    assert.deepEqual(tiers, [])
  })
})
