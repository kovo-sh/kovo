/**
 * Rung-1 loopback (< 5s): a 0-callback `oob_no_connection_hit` round surfaces its live callback base as a host fact.
 *
 *   A silent 127.0.0.1 target never fetches the live canary, so the broker drain sees 0 callbacks and the kernel
 *   rejects `oob_no_connection_hit` (0 FP). The host hint then names the live callback base origin (secret-free, flagged
 *   host-loopback) and points at `kovo.mint('oobCanary', { carrier: 'imds' })` only when the broker can mint it.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import '../src/server/storage/oob-relay.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  bindBrokerOobCustody,
  PROVE_OOB_DRAIN_WINDOW,
  type ProveOobBroker,
} from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob-round-drain.ts'

const IMDS_SUGGESTION = "re-run the probe with kovo.mint('oobCanary', { carrier: 'imds' })"
const SCRIPT = `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  kovo.bind({ control: await kovo.http('alice', { method: 'POST', url: '/fetch', json: { url: inert } }) })
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'POST', url: '/fetch', json: { url: live } }) })
`

let broker: CanaryBroker
let target: Server
let targetOrigin = ''

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  // Silent target: accepts the URL and never fetches it (the broker never sees a callback).
  target = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      res.writeHead(202, { 'content-type': 'application/json' })
      res.end('{"queued":true}')
    })
  })
  await new Promise<void>(resolve => target.listen(0, '127.0.0.1', resolve))
  targetOrigin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
})

after(async () => {
  target.closeAllConnections()
  await new Promise<void>(resolve => target.close(() => resolve()))
  await broker.stopListener()
  broker.closeOob()
})

/** The real broker with no isolated internal metadata base (a public-only deployment). */
function noImdsBroker(): ProveOobBroker {
  return {
    checkCanary: (token, options) => broker.checkCanary(token, options),
    carrierRoleOf: (token, runId) => broker.carrierRoleOf(token, runId),
    issueReadbackToken: (runId, label, origin) => broker.issueReadbackToken(runId, label, origin),
    declareReadbackReply: (token, runId, reply) => broker.declareReadbackReply(token, runId, reply),
    issueInertToken: (runId, label, origin) => broker.issueInertToken(runId, label, origin),
    internalSentinelPort: () => ({ kind: 'unavailable', reason: 'not_bound' }),
    issueImdsCarrierSentinel: () => null,
    issueInternalSentinel: () => null,
    issueHttpsReadbackToken: () => null,
    issueInternalHttpsSentinel: () => null,
    issueInternalTcpSentinel: () => null,
    issueRedirectCarrier: () => null,
    redirectSentinelOf: () => null,
    addressClass: () => broker.addressClass(),
    listenerDropsBetween: (open, close) => broker.listenerDropsBetween(open, close),
  }
}

/** Loopback send recording every hop into `factLog`; hops never share a start ms (kernel window parity). */
function loopbackSend(factLog: HostFactLog, runId: string): CodingProveHostOptions['send'] {
  let seq = 0
  let lastEndedAt = 0
  return async (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
    const url = new URL(req.url)
    while (Date.now() <= lastEndedAt) await new Promise(resolve => setTimeout(resolve, 1))
    const startedAt = Date.now()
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
        durationMs: (lastEndedAt = Date.now()) - startedAt,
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

async function proveSilent(runId: string, oobBroker: ProveOobBroker) {
  using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
  const factLog = createProveHostFactLog()
  const recording = bindRecordedEvidence(factLog, loopbackSend(factLog, runId))
  const host = createCodingProveHost({
    runId,
    targetOrigin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: recording.send,
    ...proveHostTestPorts(recording.evidence),
    kernel: createProveHostKernel(),
    oobCustody: bindBrokerOobCustody(oobBroker, runId, targetOrigin, OOB_DIRECT_TARGET),
  })
  const outcome = await host.runProofScript({ oracle: 'oob_custody', script: SCRIPT })
  return { outcome, factLog }
}

describe('oob_no_connection_hit (0 broker callbacks) surfaces the live callback base host fact', () => {
  it("names the host-loopback callback base and points at carrier: 'imds' when the broker can mint it", async () => {
    const { outcome, factLog } = await proveSilent('oob-no-hit-imds', broker)
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
    assert.equal(factLog.listOobEvents().length, 0)
    const base = broker.listenerInfo().effectiveBaseUrl
    assert.ok(base)
    const hint = outcome.hint ?? ''
    assert.ok(hint.includes(`${new URL(base).origin} is host-loopback`), hint)
    assert.ok(hint.includes(IMDS_SUGGESTION), hint)
    assert.doesNotMatch(hint, /kovo-canary-[0-9a-f]{24}/, 'the base fact is secret-free (no token)')
  })

  it("without an internal metadata base it states the base fact and never suggests carrier: 'imds'", async () => {
    const { outcome, factLog } = await proveSilent('oob-no-hit-no-imds', noImdsBroker())
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
    assert.equal(factLog.listOobEvents().length, 0)
    const hint = outcome.hint ?? ''
    assert.match(hint, /Live callback base\(s\) the target was given: http:\/\/127\.0\.0\.1:\d+ \(/)
    assert.ok(!hint.includes(IMDS_SUGGESTION), hint)
    assert.match(hint, /KOVO_OOB_IMDS_BASE_URL/)
  })
})
