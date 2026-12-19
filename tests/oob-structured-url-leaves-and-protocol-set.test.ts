/**
 * Rung-1 (< 5s, 127.0.0.1 only): host OOB diagnostic URL leaves and the single confirming-protocol set.
 *
 *   - `oobProbeUrlLeaves` reads candidate diagnostic URLs from structured request leaves only: path suffixes and the
 *     universal Operation IR args (decoded query values, JSON string leaves with `\/` escapes already undone by
 *     `JSON.parse`, form values, header-declared multipart fields, a JSON field's leaves too). Free text inside a leaf is never scraped; a JSON body nested past
 *     the verify leaf-depth ceiling surfaces `leafDepthExceeded` instead of being silently dropped.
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
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../src/server/run-safety-budgets.ts'
import '../src/server/storage/oob-relay.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import { oobProbeUrlLeaves } from '../src/server/verify/coding-prove/prove-oob-escalation.ts'
import { OOB_CONFIRMING_PROTOCOLS } from '../src/server/verify/coding-prove/support/oob-custody-assembly.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob-round-drain.ts'

const hrefs = (
  pathAndQuery: string,
  rawRequestBody: string | null,
  requestHeaders: Record<string, string> = {},
): string[] =>
  oobProbeUrlLeaves({
    origin: 'http://127.0.0.1:9',
    method: 'POST',
    pathAndQuery,
    rawRequestBody,
    requestHeaders,
  })
    .urls.map(u => u.href)
    .sort()

describe('oobProbeUrlLeaves: structured request leaves only', () => {
  it('reads JSON string leaves with escaped slashes (JSON.parse unescapes them)', () => {
    const body = '{"cb":"http:\\/\\/10.1.2.3:81\\/x","nested":{"list":["https:\\/\\/[::1]:9\\/y"]}}'
    assert.deepEqual(hrefs('/hook', body, { 'content-type': 'application/json' }), [
      'http://10.1.2.3:81/x',
      'https://[::1]:9/y',
    ])
  })

  it('reads decoded query values and path suffixes', () => {
    assert.deepEqual(hrefs('/fetch?u=http%3A%2F%2F10.0.0.7%2Fa&n=1', null), ['http://10.0.0.7/a'])
    assert.deepEqual(hrefs('/proxy/http://169.254.1.1/meta', null), ['http://169.254.1.1/meta'])
  })

  it('reads form values and percent-encoded JSON leaves', () => {
    const form = 'url=http%3A%2F%2F192.168.0.9%3A8080%2Fz&other=plain'
    assert.deepEqual(
      hrefs('/f', form, { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' }),
      ['http://192.168.0.9:8080/z'],
    )
    assert.deepEqual(hrefs('/j', JSON.stringify({ alt: encodeURIComponent('http://[::1]:7/x') })), [
      'http://[::1]:7/x',
    ])
  })

  it('reads header-declared multipart fields, including a JSON field', () => {
    const body = [
      '--XyZ',
      'Content-Disposition: form-data; name="u"',
      '',
      'http://10.9.9.9/a',
      '--XyZ',
      'Content-Disposition: form-data; name="meta"',
      '',
      '{"next":"https:\\/\\/192.168.1.5\\/b"}',
      '--XyZ--',
      '',
    ].join('\r\n')
    assert.deepEqual(hrefs('/m', body, { 'Content-Type': 'multipart/form-data; boundary=XyZ' }), [
      'http://10.9.9.9/a',
      'https://192.168.1.5/b',
    ])
  })

  it('never scrapes a URL out of free text inside a leaf, nor a non-http(s) scheme', () => {
    const body = JSON.stringify({ note: 'see http://10.0.0.1/x now', file: 'file:///etc/hosts' })
    assert.deepEqual(hrefs('/n', body, { 'content-type': 'application/json' }), [])
  })

  it('surfaces a JSON body nested past the leaf-depth ceiling (never silently dropped)', () => {
    let deep: unknown = 'http://10.0.0.2/'
    for (let i = 0; i <= VERIFY_PAYLOAD_MAX_LEAF_DEPTH + 1; i++) deep = { d: deep }
    const leaves = oobProbeUrlLeaves({
      origin: 'http://127.0.0.1:9',
      method: 'POST',
      pathAndQuery: '/d',
      rawRequestBody: JSON.stringify(deep),
      requestHeaders: { 'content-type': 'application/json' },
    })
    assert.equal(leaves.leafDepthExceeded, true)
    assert.deepEqual(leaves.urls, [])
  })
})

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
      oobCustody: bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET),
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
  })
})
