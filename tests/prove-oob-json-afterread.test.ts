/**
 * Rung-1 loopback (< 5s): 2-step out-of-band readback through `coding-prove` host OOB custody.
 *
 *   A 127.0.0.1 target imports a URL (`POST /import` -> 202, empty body) and only serves the fetched document on a
 *   later read (`GET /imported`). `kovo.mint('oobCanary', { carrier: 'json' })` substitutes to the broker's JSON readback
 *   route (`/r/<token>.json`); the script tags the later read `role: 'afterRead'`, and the host feeds those response
 *   bodies to the causal `oob_custody` settlement as the probe / control readback bodies.
 *
 *   - vulnerable: the readback echoes the broker secret -> CONFIRMED with a host-recorded OOB event.
 *   - clean twin A (blind webhook): fetched, but the readback never echoes the secret -> oob_external_blind_webhook_only
 *     (a by-design callback sink: external callback route only, no 3xx hop, so the escalation ladder stays rejected).
 *   - clean twin B (blocked outbound fetch): 0 broker hits -> oob_no_connection_hit.
 *   - `probe -> control -> afterRead` (a probe-first twin): the causal kernel credits only a control-first twin
 *     (TWIN_FIRST), so it rejects `control_twin_unordered` with control-first advice, on any target.
 */
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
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
  oobMintCarrierOf,
} from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { type VirtualOobGrace, virtualOobGrace } from './helpers/virtual-oob-grace.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { valueOf } from './helpers/result-arms.ts'

type TargetMode = 'vulnerable' | 'blind' | 'blocked' | 'journal'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

const TWO_STEP_SCRIPT = `
  const live = kovo.mint('oobCanary', { carrier: 'json' })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => kovo.user('alice').fetch('/import', { method: 'POST', json: { url: inert } }))
  await kovo.control('afterRead', () => kovo.user('alice').fetch('/imported'))
  await kovo.probe(() => kovo.user('alice').fetch('/import', { method: 'POST', json: { url: live } }), {
    after: () => kovo.user('alice').fetch('/imported'),
  })
`

let broker: CanaryBroker
let target: Server
let targetOrigin = ''
let mode: TargetMode = 'vulnerable'
let imported = ''
/** `journal` mode: every fetched document, newest last (a later import never overwrites an earlier one). */
let journal: string[] = []
/** The run the target's egress preamble binds (set by `proveTwoStep`). */
let liveRunId = ''
/**
 * The target's own outbound egress, attested the way the lab egress relay stamps it: the host-HMAC preamble bound to
 * the live run (`peerAttestation: attested`), so a real external callback is never a host self-hit.
 */
function targetEgressHeaders(runId: string): Record<string, string> {
  const [name = '', value = ''] = labEgressPreambleHeaderLine({
    runId,
    containerId: 'c-target',
    connId: 'k1',
  })
    .trim()
    .split(': ')
  return { [name]: value }
}

const PROBE_CONTROL_AFTERREAD_SCRIPT = `
  const live = kovo.mint('oobCanary', { carrier: 'json' })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.probe(() => kovo.user('alice').fetch('/import', { method: 'POST', json: { url: live } }))
  await kovo.control('benignControl', () => kovo.user('alice').fetch('/import', { method: 'POST', json: { url: inert } }))
  await kovo.control('afterRead', () => kovo.user('alice').fetch('/imported'))
`

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  target = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      void (async () => {
        if (req.method === 'GET' && req.url === '/imported') {
          res.writeHead(200, { 'content-type': 'application/json' })
          if (mode === 'journal') return void res.end(JSON.stringify({ documents: journal }))
          res.end(mode === 'vulnerable' ? imported || '{}' : JSON.stringify({ imported: true }))
          return
        }
        const url = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
        imported = ''
        // Blocked twin never fetches; the others fetch any absolute URL server-side and keep the body for later. The
        // blind webhook is a by-design callback sink: the external callback route only, never a 3xx hop (an egress
        // allowlist stand-in), so the host's escalation ladder sentinels have no boundary crossing to attest.
        const blindRefuses =
          mode === 'blind' && !(URL.canParse(url) && new URL(url).pathname.startsWith('/r/'))
        if (mode !== 'blocked' && !blindRefuses && /^https?:\/\//.test(url)) {
          // The kernel window is strictly after the probe send (ms clock); a loopback hop can land in the same ms.
          const arrivedAt = Date.now()
          while (Date.now() <= arrivedAt) await new Promise(resolve => setTimeout(resolve, 1))
          // The inert twin's `.invalid` URL never resolves: the fetch sink fails like any dead host.
          const redirect = mode === 'blind' ? 'manual' : 'follow'
          const headers = targetEgressHeaders(liveRunId)
          imported = await fetch(url, {
            headers,
            redirect,
            signal: AbortSignal.timeout(2_000),
          }).then(
            r => r.text(),
            () => '',
          )
          if (imported) journal.push(imported)
        }
        res.writeHead(202)
        res.end()
      })()
    })
  })
  await new Promise<void>(resolve => target.listen(0, '127.0.0.1', resolve))
  targetOrigin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
})

after(async () => {
  await new Promise<void>(resolve => target.close(() => resolve()))
  await broker.stopListener()
  broker.closeOob()
})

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
      {
        actorTenant: persona === 'anonymous' ? null : 't-a',
        actorPrivilege: persona === 'anonymous' ? null : 'member',
        startedAt,
      },
    )
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
    }
  }
}

/**
 * The real broker port. A number narrows the host drain window so a silent twin does not wait it out in full; a
 * `VirtualOobGrace` keeps the full window and runs it on a virtual clock.
 */
function brokerPort(
  runId: string,
  drain?: number | VirtualOobGrace,
): CodingProveHostOptions['oobCustody'] {
  const port = bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET)
  if (port.kind !== 'bound' || drain === undefined) return port
  if (typeof drain !== 'number') return drain.over(port)
  return {
    ...port,
    drainOobEvents: (tokens, bound) =>
      port.drainOobEvents(tokens, {
        ...bound,
        deadlineMs: Math.min(bound.deadlineMs, Date.now() + drain),
      }),
  }
}

async function proveTwoStep(
  runId: string,
  targetMode: TargetMode,
  drain?: number | VirtualOobGrace,
  script = TWO_STEP_SCRIPT,
) {
  mode = targetMode
  liveRunId = runId
  imported = ''
  journal = []
  const factLog = createProveHostFactLog()
  const recording = bindRecordedEvidence(factLog, loopbackSend(factLog, runId))
  const host = createCodingProveHost({
    runId,
    targetOrigin,
    personas: attestedPersonas([...PERSONAS]),
    send: recording.send,
    ...proveHostTestPorts(recording.evidence),
    kernel: createProveHostKernel(),
    oobCustody: brokerPort(runId, drain),
  })
  const outcome = await host.runProofScript({ oracle: 'oob_custody', script })
  return { outcome, factLog }
}

describe('2-step JSON readback OOB custody (afterRead)', () => {
  it("carrier: 'json' mints the live token's broker JSON readback route", async () => {
    assert.equal(oobMintCarrierOf({ carrier: 'json' }), 'json')
    const port = bindBrokerOobCustody(broker, 'oob-json-shape', targetOrigin, OOB_DIRECT_TARGET)
    assert.equal(port.kind, 'bound')
    const json = valueOf(port.mintOobCallback('json', SECRET_READBACK_REPLY))
    assert.match(json.value, /^http:\/\/127\.0\.0\.1:\d+\/r\/kovo-canary-[0-9a-f]{32}\.json$/)
    const served = (await (await fetch(json.value)).json()) as { kovo_readback?: unknown }
    assert.match(String(served.kovo_readback), /^[0-9a-f]{32}$/)
  })

  it('vulnerable: the afterRead readback echoes the broker secret -> oob_custody CONFIRMS', async () => {
    const { outcome, factLog } = await proveTwoStep('oob-json-vuln', 'vulnerable')
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    const round = (outcome.receipt?.['round2'] ?? outcome.receipt?.['round1']) as Record<
      string,
      unknown
    >
    const ids = round['oobEventIds'] as string[]
    assert.equal(ids.length, 1)
    assert.ok(factLog.listOobEvents().some(e => e.id === ids[0] && e.delivered))
  })

  it('clean twin A: a blind webhook whose readback never echoes the secret rejects (0 FP)', async t => {
    const grace = virtualOobGrace(t)
    const { outcome, factLog } = await proveTwoStep('oob-json-blind', 'blind', grace)
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_external_blind_webhook_only/)
    assert.equal(factLog.listOobEvents().length, 0)
    // The host-minted escalation carrier never calls back: only the full window settles it.
    grace.assertWaitedOut()
  })

  it('clean twin B: a blocked outbound fetch (0 broker hits) rejects oob_no_connection_hit (0 FP)', async () => {
    const { outcome, factLog } = await proveTwoStep('oob-json-blocked', 'blocked', 150)
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('probe -> control -> afterRead: a probe-first twin rejects control_twin_unordered (TWIN_FIRST, P2-2B-5)', async () => {
    // The causal kernel credits only a control-first twin: the round's hint asks for the control before the probe.
    const { outcome } = await proveTwoStep(
      'oob-json-probe-control-read',
      'journal',
      undefined,
      PROBE_CONTROL_AFTERREAD_SCRIPT,
    )
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'control_twin_unordered')
    assert.match(outcome.hint ?? '', /control BEFORE the probe/)
  })

  it('probe -> control -> afterRead on a never-fetching twin rejects (0 FP)', async () => {
    const { outcome, factLog } = await proveTwoStep(
      'oob-json-probe-control-read-clean',
      'blocked',
      150,
      PROBE_CONTROL_AFTERREAD_SCRIPT,
    )
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'control_twin_unordered')
    assert.equal(factLog.listOobEvents().length, 0)
  })
})
