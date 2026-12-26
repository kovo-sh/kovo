/**
 * Rung-1 (< 5s, 127.0.0.1 only): the single host OOB confirming-protocol set and the relayed-hex floor.
 *
 *   - `OOB_CONFIRMING_PROTOCOLS` is the one host copy of the kernel confirming set (HTTP, HTTPS, TCP; never DNS).
 *   - The relayed-hex redaction floor still holds: a target that only echoes a broker secret the round's own requests
 *     carried (a relay, not a fetch echo) never confirms through an `afterRead` readback. The twin fetches only the
 *     broker's external readback route without following redirects (an egress-allowlist stand-in), so the host's
 *     stored-flow escalation ladder (redirect / IMDS / internal sentinels) has no real boundary crossing to attest.
 */
import assert from 'node:assert/strict'
import type { RequestListener } from 'node:http'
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
import { OOB_CONFIRMING_PROTOCOLS } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { virtualOobGrace } from './helpers/virtual-oob-grace.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'

describe('OOB_CONFIRMING_PROTOCOLS: one canonical host set', () => {
  it('holds exactly the kernel confirming protocols (HTTP(S) relay + TCP carriers), never DNS', () => {
    assert.deepEqual([...OOB_CONFIRMING_PROTOCOLS].sort(), ['http', 'https', 'tcp'])
    assert.equal(OOB_CONFIRMING_PROTOCOLS.has('dns'), false)
  })
})

const RELAY_SCRIPT = `
  const live = kovo.mint('oobCanary', { carrier: 'json' })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  kovo.bind({ control: await kovo.http('alice', { method: 'POST', url: '/import', json: { url: inert } }) })
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'POST', url: '/import', json: { url: live } }) })
  const peek = (await (await kovo.http('alice', { method: 'GET', url: '/peek' })).json())
  await kovo.http('alice', { method: 'POST', url: '/note', json: { note: String(peek.kovo_readback ?? '') } })
  kovo.bind({ afterRead: await kovo.http('alice', { method: 'GET', url: '/imported' }) })
`

let broker: CanaryBroker
let fetched = ''
let note = ''

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})

after(async () => {
  await broker.stopListener()
  broker.closeOob()
})

/**
 * Relay target: fetches the imported URL when it is the broker's external readback route (`/r/`, never a 3xx hop),
 * leaks it on `/peek`, and its readback serves only the relayed note.
 */
const relayTarget: RequestListener = (req, res) => {
  let raw = ''
  req.on('data', c => (raw += c))
  req.on('end', () => {
    void (async () => {
      res.setHeader('content-type', 'application/json')
      if (req.method === 'GET' && req.url === '/peek') return void res.end(fetched || '{}')
      // The readback serves only the relayed note, never the fetched document.
      if (req.method === 'GET') return void res.end(JSON.stringify({ note }))
      const parsed = JSON.parse(raw || '{}') as { url?: unknown; note?: unknown }
      if (req.url === '/note') note = String(parsed.note ?? '')
      const url = String(parsed.url ?? '')
      const target = URL.canParse(url) ? new URL(url) : null
      if (
        req.url === '/import' &&
        target?.protocol === 'http:' &&
        target.pathname.startsWith('/r/')
      ) {
        const arrivedAt = Date.now()
        while (Date.now() <= arrivedAt) await new Promise(resolve => setTimeout(resolve, 1))
        fetched = await fetch(target, { redirect: 'manual', signal: AbortSignal.timeout(2_000) })
          .then(r => r.text())
          .catch(() => '')
      }
      res.writeHead(202)
      res.end()
    })()
  })
}

/** Loopback send recording every hop into `factLog` (seam transport parity). */
function loopbackSend(factLog: HostFactLog, runId: string): CodingProveHostOptions['send'] {
  let seq = 0
  return async (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
    const url = new URL(req.url)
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
        durationMs: Date.now() - startedAt,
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

describe('relayed-hex redaction floor (scrubRelayedHex) stays intact', () => {
  it('an afterRead readback echoing only a secret the round itself relayed never confirms (0 FP)', async t => {
    const targetOrigin = (await listenDisposable(t, relayTarget)).origin
    fetched = ''
    note = ''
    const runId = 'oob-structured-relay-twin'
    const grace = virtualOobGrace(t)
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
      oobCustody: grace.over(bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET)),
    })
    const outcome = await host.runProofScript({ oracle: 'oob_custody', script: RELAY_SCRIPT })
    assert.ok(
      note.length === 32,
      'the script relayed the 128-bit broker secret into a request plane',
    )
    assert.equal(outcome.confirmed, false, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    assert.ok(
      (outcome.reasonCode ?? '').includes('oob_external_blind_webhook_only'),
      String(outcome.reasonCode),
    )
    assert.equal(factLog.listOobEvents().length, 0)
    // The host-minted escalation carrier never calls back: only the full window settles it.
    grace.assertWaitedOut()
  })
})
