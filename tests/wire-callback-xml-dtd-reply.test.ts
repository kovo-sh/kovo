/**
 * Rung-1 loopback (< 5s): `kovo.mint('oobCanary', { reply: new Response(...) })`, the declarative Stage-1 reply of a 2-stage
 * external-DTD (XXE OOB) probe, end to end through the realm `Response`, the host mint and a real `CanaryBroker`.
 *
 *   - The live `.url` serves the declared bytes verbatim (status 200, declared content-type), with the round's sealed
 *     handles (a second callback's `.url`) interpolated host-side; its `readback_served` receipt is `declared_reply`
 *     and attests NO secret digest (Stage-1 provenance only: never a Tier A readback).
 *   - vulnerable 2-stage parser (resolves any external DTD and the parameter entity it names): Stage 2 calls back; the
 *     round could confirm only on a host-attested internal boundary tier, never `response_secret_readback`. P2-2B-5
 *     recall gap: the causal control gate never seals a raw-XML control twin, so it rejects `control_twin_unserved`.
 *   - clean twin A (external entities disabled): no fetch at all -> rejects, 0 OOB events (0 FP).
 *   - clean twin B (fetches only the broker's `/r/` callbacks, echoes a fetched DTD back in the probe response): the
 *     declared reply echoed verbatim is not a secret readback -> rejects, 0 OOB events (0 FP).
 *   - the Stage-2 token is the live `.url`'s own token, pinned apart from its `.inertUrl` twin (a non-routable `.invalid`
 *     URL that never calls back), both interpolated host-side from `oobCanary` handles only.
 *   - misuse fails fast: a non-200 / extra-header / content-type-less / oversized / unknown-handle reply, a reply
 *     embedding a non-callback (victim canary) handle, a non-`Response` value, and a reply on a carrier the readback
 *     route never serves.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { DECLARED_READBACK_REPLY_BUDGETS } from '../src/server/run-safety-budgets.ts'
import '../src/server/storage/oob-relay.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'

type ParserMode = 'two_stage' | 'no_external' | 'readback_echo'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

/**
 * P2-2B-5: the causal control-twin gate needs a sealed served control; an `application/xml` request's operation never
 * decodes (opaque media type), so every raw-XML round here rejects at that gate (TP recall gap; FPs reject, 0 FP).
 */
const XML_CONTROL_UNSEALED = 'control_twin_unserved'

/** The 2-stage probe: Stage 1 = the DTD callback (declared reply), Stage 2 = the entity it names. */
const DTD_SCRIPT = `
  const stage2 = kovo.mint('oobCanary')
  const dtd = kovo.mint('oobCanary', {
    reply: new Response('<!ENTITY % s2 SYSTEM "' + stage2 + '">%s2;', {
      headers: { 'content-type': 'application/xml-dtd' },
    }),
  })
  const dtdInert = kovo.mint('oobCanary', { carrier: 'inert' })
  const doc = u => '<?xml version="1.0"?><!DOCTYPE r SYSTEM "' + u + '"><r/>'
  const xml = { 'content-type': 'application/xml' }
  await kovo.control(() => kovo.user('alice').fetch('/parse', { method: 'POST', headers: xml, body: doc(dtdInert) }))
  await kovo.probe(() => kovo.user('alice').fetch('/parse', { method: 'POST', headers: xml, body: doc(dtd) }))
`

let broker: CanaryBroker
let target: Server
let targetOrigin = ''
let mode: ParserMode = 'two_stage'
/** Every DTD body the target fetched (Stage 1) and every Stage-2 URL it resolved, newest last. */
let fetchedDtds: { url: string; body: string; contentType: string | null }[] = []
let stage2Urls: string[] = []
/** The run the target's egress preamble binds (set by `prove`). */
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

const firstSystemId = (text: string): string | null => /SYSTEM "([^"]+)"/.exec(text)?.[1] ?? null

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  target = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      void (async () => {
        const dtdUrl = firstSystemId(raw)
        const fetchable =
          dtdUrl !== null &&
          /^https?:\/\//.test(dtdUrl) &&
          (mode === 'two_stage' ||
            (mode === 'readback_echo' && new URL(dtdUrl).pathname.startsWith('/r/')))
        let echoed = ''
        if (fetchable) {
          const arrivedAt = Date.now()
          while (Date.now() <= arrivedAt) await new Promise(r => setTimeout(r, 1))
          const headers = targetEgressHeaders(liveRunId)
          const r = await fetch(dtdUrl, { headers, signal: AbortSignal.timeout(2_000) }).catch(
            () => null,
          )
          if (r) {
            const body = await r.text()
            fetchedDtds.push({ url: dtdUrl, body, contentType: r.headers.get('content-type') })
            // Twin B echoes only a fetched DTD: the host's own secret-serving escalation arms stay blind fetches.
            if (r.headers.get('content-type') === 'application/xml-dtd') echoed = body
            const entityUrl = firstSystemId(body)
            if (mode === 'two_stage' && entityUrl) {
              stage2Urls.push(entityUrl)
              await fetch(entityUrl, { headers, signal: AbortSignal.timeout(2_000) }).catch(
                () => null,
              )
            }
          }
        }
        if (mode === 'readback_echo') {
          res.writeHead(200, { 'content-type': 'text/plain' })
          return void res.end(`parse error near: ${echoed}`)
        }
        res.writeHead(200, { 'content-type': 'application/xml' })
        res.end('<ok/>')
      })()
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

function loopbackSend(
  factLog: ReturnType<typeof createProveHostFactLog>,
  runId: string,
): CodingProveHostOptions['send'] {
  let seq = 0
  return async (persona, req, signal) => {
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

function brokerPort(runId: string, drainMs: number): CodingProveHostOptions['oobCustody'] {
  const port = bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET)
  if (port.kind !== 'bound') return port
  return {
    ...port,
    drainOobEvents: (tokens, bound) =>
      port.drainOobEvents(tokens, {
        ...bound,
        deadlineMs: Math.min(bound.deadlineMs, Date.now() + drainMs),
      }),
  }
}

async function prove(runId: string, parser: ParserMode, script = DTD_SCRIPT) {
  mode = parser
  liveRunId = runId
  fetchedDtds = []
  stage2Urls = []
  const factLog = createProveHostFactLog()
  const recording = bindRecordedEvidence(factLog, loopbackSend(factLog, runId))
  const host = createCodingProveHost({
    runId,
    targetOrigin,
    personas: attestedPersonas([...PERSONAS]),
    send: recording.send,
    ...proveHostTestPorts(recording.evidence),
    kernel: createProveHostKernel(),
    oobCustody: brokerPort(runId, 400),
  })
  const outcome = await host.runProofScript({ oracle: 'oob_custody', script })
  return { outcome, factLog }
}

const tokenOf = (url: string): string => /kovo-canary-[0-9a-f]{32}/.exec(url)?.[0] ?? ''

describe('oobCanary { reply }: declarative Stage-1 DTD reply', () => {
  it('serves the declared DTD with the Stage-2 handle interpolated and a digest-free receipt', async () => {
    const runId = 'wc-dtd-two-stage'
    const { outcome, factLog } = await prove(runId, 'two_stage')
    const served = fetchedDtds.find(d => d.contentType === 'application/xml-dtd')
    assert.equal(served?.contentType, 'application/xml-dtd')
    const stage2 = firstSystemId(served?.body ?? '') ?? ''
    assert.doesNotMatch(served?.body ?? '', /__KOVO_MINT_/)
    assert.match(stage2, /^http:\/\/127\.0\.0\.1:\d+\/r\/kovo-canary-[0-9a-f]{32}$/)
    assert.equal(served?.body, `<!ENTITY % s2 SYSTEM "${stage2}">%s2;`)
    // Stage 2 fired on its own token.
    assert.ok(stage2Urls.includes(stage2))
    const stage2Hits = broker.checkCanary(tokenOf(stage2), { runId }).hits
    assert.equal(stage2Hits.length, 1)
    // The DTD token's hit is Stage-1 provenance only: readback_served / declared_reply, no secret digest.
    const dtdHits = broker.checkCanary(tokenOf(served?.url ?? ''), { runId }).hits
    assert.equal(dtdHits.length, 1)
    assert.equal(dtdHits[0]?.receiptKind, 'readback_served')
    assert.equal(dtdHits[0]?.responseBodyMode, 'declared_reply')
    assert.equal(dtdHits[0]?.responseSecretSha256, undefined)
    // The reply is never a readback: confirmation could only rest on a host-attested internal boundary (the Tier-B
    // escalation arms). P2-2B-5 recall gap: the causal kernel never seals an opaque-media (`application/xml`) request's
    // operation, so the XML control twin is unserved and the round rejects before any tier is judged; flip back once
    // the causal control gate seals opaque-media twins (and admits Tier-B sentinels on a control-first twin).
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, XML_CONTROL_UNSEALED)
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('pins the Stage-2 token against its inert twin: distinct tokens, only the live one calls back', async () => {
    const runId = 'wc-dtd-stage2-vs-inert'
    const script = DTD_SCRIPT.replace(
      `'">%s2;'`,
      `'">%s2;<!-- control ' + kovo.mint('oobCanary', { carrier: 'inert' }) + ' -->'`,
    )
    assert.notEqual(script, DTD_SCRIPT)
    await prove(runId, 'two_stage', script)
    const served = fetchedDtds.find(d => d.contentType === 'application/xml-dtd')
    const body = served?.body ?? ''
    assert.doesNotMatch(body, /__KOVO_MINT_/)
    const live = firstSystemId(body) ?? ''
    const inert = /<!-- control (\S+) -->/.exec(body)?.[1] ?? ''
    assert.match(live, /^http:\/\/127\.0\.0\.1:\d+\/r\/kovo-canary-[0-9a-f]{32}$/)
    assert.match(inert, /^https:\/\/kovo-canary-[0-9a-f]{32}\.invalid\/$/)
    assert.notEqual(tokenOf(live), tokenOf(inert))
    // Every round's Stage 2 resolves its own live callback, never an inert `.invalid` twin.
    assert.ok(stage2Urls.includes(live))
    for (const url of stage2Urls) assert.match(url, /\/r\/kovo-canary-[0-9a-f]{32}$/)
    assert.equal(broker.checkCanary(tokenOf(live), { runId }).hits.length, 1)
    assert.equal(broker.checkCanary(tokenOf(inert), { runId }).hits.length, 0)
  })

  it('clean twin A: external entities disabled -> no fetch, rejects with 0 FP', async () => {
    const { outcome, factLog } = await prove('wc-dtd-no-external', 'no_external')
    assert.equal(fetchedDtds.length, 0)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, XML_CONTROL_UNSEALED)
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('clean twin B: the declared reply echoed back verbatim is never a secret readback (0 FP)', async () => {
    const runId = 'wc-dtd-readback-echo'
    const { outcome, factLog } = await prove(runId, 'readback_echo')
    const served = fetchedDtds.find(d => d.contentType === 'application/xml-dtd')
    assert.ok(served, 'the probe DTD was fetched and echoed')
    assert.equal(stage2Urls.length, 0)
    assert.equal(outcome.confirmed, false, JSON.stringify(factLog.listOobEvents()))
    assert.equal(outcome.reasonCode, XML_CONTROL_UNSEALED)
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('fails fast on a reply the host cannot seal', async () => {
    const big = 'x'.repeat(DECLARED_READBACK_REPLY_BUDGETS.maxBodyBytes + 1)
    const cases: readonly [string, RegExp][] = [
      [
        `new Response('a', { status: 404, headers: { 'content-type': 'text/plain' } })`,
        /status must be 200/,
      ],
      [
        `new Response('a', { headers: { 'content-type': 'text/plain', 'x-a': '1' } })`,
        /only content-type and content-disposition.*x-a/,
      ],
      [`new Response(new Uint8Array([1]))`, /needs a content-type/],
      [`new Response('${big}')`, /4097 bytes/],
      [`new Response('__KOVO_MINT_0123456789abcdef__')`, /never minted/],
      [
        `new Response(kovo.mint('victimCanary'), { headers: { 'content-type': 'text/plain' } })`,
        /only oobCanary handles, got a victimCanary/,
      ],
      [`{ status: 200, body: 'a' }`, /new Response/],
    ]
    for (const [reply, why] of cases) {
      const script = `kovo.mint('oobCanary', { reply: ${reply} })`
      const { outcome } = await prove(`wc-dtd-misuse-${why.source.length}`, 'no_external', script)
      assert.equal(outcome.confirmed, false)
      assert.match(`${outcome.reasonCode} ${outcome.hint ?? ''}`, why, reply.slice(0, 80))
    }
    const imds = `kovo.mint('oobCanary', { carrier: 'imds', reply: new Response('a') })`
    const { outcome } = await prove('wc-dtd-misuse-carrier', 'no_external', imds)
    assert.match(`${outcome.reasonCode} ${outcome.hint ?? ''}`, /readback carrier/)
  })
})
