/**
 * Rung-1 loopback (< 5s): 0-callback `oob_no_connection_hit` rounds surface raw host facts, never a relaxed verdict.
 *
 *   - Probe drew a 4xx: the hint carries `probeRejectedHttpStatus=<status>, mintedCarrierScheme=http`.
 *   - Loopback callback base handed to a non-loopback target origin: once the whole drain window recorded zero
 *     callbacks, the round settles `oob_callback_base_unroutable` (names KOVO_CANARY_PUBLIC_URL); a target on host
 *     loopback alongside the broker (the legitimate local case) gets no such fact.
 *   The verdict stays a rejection in every case and no OOB event is recorded (0 FP).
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
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'

const SCRIPT = (path: string) => `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  kovo.bind({ control: await kovo.http('alice', { method: 'POST', url: '${path}', json: { url: inert } }) })
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'POST', url: '${path}', json: { url: live } }) })
`
/** TEST-NET-1 origin: a non-loopback target origin the loopback send routes to the local fixture. */
const REMOTE_HOST = '192.0.2.10'

let broker: CanaryBroker
let target: Server
let targetPort = 0

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  // Never fetches anything. `/strict` rejects every submitted URL (an https-only validator); `/queue` accepts it.
  target = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const strict = req.url === '/strict'
      res.writeHead(strict ? 400 : 202, { 'content-type': 'application/json' })
      res.end(strict ? '{"error":"url must use https"}' : '{"queued":true}')
    })
  })
  await new Promise<void>(resolve => target.listen(0, '127.0.0.1', resolve))
  targetPort = (target.address() as AddressInfo).port
})

after(async () => {
  target.closeAllConnections()
  await new Promise<void>(resolve => target.close(() => resolve()))
  await broker.stopListener()
  broker.closeOob()
})

/** Records each hop under the requested origin, but always dials the loopback fixture. */
function loopbackSend(factLog: HostFactLog, runId: string): CodingProveHostOptions['send'] {
  let seq = 0
  let lastEndedAt = 0
  return async (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
    const url = new URL(req.url)
    while (Date.now() <= lastEndedAt) await new Promise(resolve => setTimeout(resolve, 1))
    const startedAt = Date.now()
    const res = await fetch(`http://127.0.0.1:${targetPort}${url.pathname}${url.search}`, {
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

async function proveSilent(
  runId: string,
  host: string,
  path: string,
  code = /oob_no_connection_hit/,
) {
  using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
  const targetOrigin = `http://${host}:${targetPort}`
  const factLog = createProveHostFactLog()
  const recording = bindRecordedEvidence(factLog, loopbackSend(factLog, runId))
  const prove = createCodingProveHost({
    runId,
    targetOrigin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: recording.send,
    ...proveHostTestPorts(recording.evidence),
    kernel: createProveHostKernel(),
    oobCustody: bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET),
  })
  const outcome = await prove.runProofScript({ oracle: 'oob_custody', script: SCRIPT(path) })
  assert.equal(outcome.confirmed, false)
  assert.match(outcome.reasonCode ?? '', code)
  assert.equal(factLog.listOobEvents().length, 0)
  return outcome.hint ?? ''
}

describe('0-callback oob_no_connection_hit host diagnostics', () => {
  it('surfaces probeRejectedHttpStatus + mintedCarrierScheme when the probe drew a 4xx', async () => {
    const hint = await proveSilent('oob-probe-400', '127.0.0.1', '/strict')
    assert.match(hint, /probeRejectedHttpStatus=400, mintedCarrierScheme=http\./)
    assert.doesNotMatch(hint, /Retrying the same carrier|read the handler/)
    assert.doesNotMatch(
      hint,
      /loopbackFallback/,
      'loopback target + loopback broker is the legitimate local case',
    )
    assert.doesNotMatch(hint, /kovo-canary-[0-9a-f]{24}/, 'the facts are secret-free (no token)')
  })

  it('a 2xx probe carries no rejection fact', async () => {
    const hint = await proveSilent('oob-probe-202', '127.0.0.1', '/queue')
    assert.doesNotMatch(hint, /probeRejectedHttpStatus/)
    assert.doesNotMatch(hint, /loopbackFallback/)
    assert.match(hint, /\(host-loopback: /)
  })

  it('settles oob_callback_base_unroutable when a loopback base handed to a non-loopback target drew no callback', async () => {
    const hint = await proveSilent(
      'oob-loopback-fallback',
      REMOTE_HOST,
      '/queue',
      /oob_callback_base_unroutable/,
    )
    assert.match(
      hint,
      new RegExp(
        `are host-loopback, but the probe's target origin http://${REMOTE_HOST}:\\d+ is not`,
      ),
    )
    assert.match(hint, /KOVO_CANARY_PUBLIC_URL/)
    assert.doesNotMatch(hint, /probeRejectedHttpStatus/)
  })
})
