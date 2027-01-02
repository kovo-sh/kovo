/**
 * Rung-1 loopback (< 5s): canary broker readback page shape + mint-custody carrier roles.
 *
 *   - A non-JSON readback (`/r/<token>`, no JSON `Accept`) serves a minimal HTML document echoing the per-token secret
 *     in `<title>`, the og / description metas and `<body>` (title-preview / fetch-and-extract sinks echo it); the JSON
 *     route and `Accept: application/json` stay `{"kovo_readback":"<secret>"}`, both under a `readback_served` receipt.
 *   - `issueInertToken` records `inert` in the broker's mint custody record and hands out a non-routable
 *     `https://<token>.invalid/` URL; the OOB assembly reads each carrier's role from that record (never the value
 *     text), so the URL-shaped inert twin is selected as the control and a second live mint is never one.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import '../src/server/storage/oob-relay.ts'
import { assembleOobCustodyFromTrace } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { hostOobCollectorFromBroker } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { valueOf } from './helpers/result-arms.ts'

const TARGET = 'http://127.0.0.1:4999'
const sha256 = (v: string): string => createHash('sha256').update(v).digest('hex')

let broker: CanaryBroker

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})

after(async () => {
  await broker.stopListener()
  broker.closeOob()
})

describe('readback page shape', () => {
  it('serves the secret inside an HTML title / og meta / body page; JSON Accept stays JSON', async () => {
    const runId = 'readback-html-shape'
    const minted = broker.issueReadbackToken(runId, 'readback-html', TARGET)
    const secret = minted.responseSecret

    const page = await fetch(minted.httpUrl, { headers: { accept: 'text/html,*/*' } })
    assert.equal(page.status, 200)
    assert.equal(page.headers.get('content-type'), 'text/html; charset=utf-8')
    const html = await page.text()
    assert.match(html, /^<!doctype html>/)
    assert.ok(html.includes(`<title>${secret}</title>`))
    assert.ok(html.includes(`<meta property="og:title" content="${secret}">`))
    assert.ok(html.includes(`<meta property="og:description" content="${secret}">`))
    assert.ok(html.includes(`<meta name="description" content="${secret}">`))
    assert.ok(html.includes(`<body>${secret}</body>`))

    const json = await fetch(minted.httpUrl, { headers: { accept: 'application/json' } })
    assert.equal(json.headers.get('content-type'), 'application/json; charset=utf-8')
    assert.deepEqual(await json.json(), { kovo_readback: secret })

    const hits = broker.checkCanary(minted.token, { runId }).hits
    assert.equal(hits.length, 2)
    for (const hit of hits) {
      assert.equal(hit.receiptKind, 'readback_served')
      assert.equal(hit.responseSecretSha256, sha256(secret))
    }
  })
})

describe('carrier role comes from the broker mint custody record', () => {
  it('records inert / live at mint and scopes the record to the minting run', () => {
    const runId = 'carrier-role-record'
    const inert = broker.issueInertToken(runId, 'role-inert', TARGET)
    const live = broker.issueReadbackToken(runId, 'role-live', TARGET)
    assert.equal(inert.url, `https://${inert.token}.invalid/`)
    assert.equal(broker.carrierRoleOf(inert.token, runId), 'inert')
    assert.equal(broker.carrierRoleOf(inert.token.toUpperCase(), runId), 'inert')
    assert.equal(broker.carrierRoleOf(live.token, runId), 'live')
    assert.equal(broker.carrierRoleOf(inert.token, 'some-other-run'), null)
    assert.equal(broker.carrierRoleOf('kovo-canary-000000000000000000000000', runId), null)
  })

  function trace(runId: string, controlUrl: string, probeUrl: string): HostFactLog {
    const log = new HostFactLog({ runId })
    const t0 = Date.now()
    const send = (exchangeId: string, seq: number, url: string, startedAt: number) =>
      log.recordExchange({
        exchangeId,
        seq,
        origin: TARGET,
        method: 'POST',
        pathAndQuery: '/api/preview',
        status: 200,
        requestHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ url }),
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody: '{"ok":true}',
        startedAt,
        durationMs: 10,
      })
    send('ex-control', 1, controlUrl, t0 - 200)
    send('ex-probe', 2, probeUrl, t0 - 100)
    return log
  }

  it('selects the `.invalid` URL-shaped inert twin as the control arm', () => {
    const runId = 'carrier-role-invalid-url'
    const inert = broker.issueInertToken(runId, 'role-inert', TARGET)
    const live = broker.issueReadbackToken(runId, 'role-live', TARGET)
    const log = trace(runId, inert.url, live.httpUrl)
    const collector = hostOobCollectorFromBroker(
      broker,
      runId,
      () => log.orderedExchanges(),
      OOB_DIRECT_TARGET,
    )
    const assembled = valueOf(
      assembleOobCustodyFromTrace('ssrf', log.orderedExchanges(), collector, runId),
    )
    assert.deepEqual(assembled.inertControl, {
      kind: 'selected',
      exchangeId: 'ex-control',
      structuralTwin: true,
    })
    assert.equal(assembled.request.family, 'oob_custody')
    if (assembled.request.family !== 'oob_custody') return
    assert.equal(assembled.request.input.probe.exchangeId, 'ex-probe')
    assert.equal(assembled.request.input.probe.carrierRole, 'live')
    assert.equal(assembled.request.input.inertControl?.carrierRole, 'inert')
  })

  it('never makes a second live mint the control, however its value is written', () => {
    const runId = 'carrier-role-second-live'
    const first = broker.issueReadbackToken(runId, 'role-live-a', TARGET)
    const second = broker.issueReadbackToken(runId, 'role-live-b', TARGET)
    // The first live token sent bare (no scheme) is still a live carrier: its role is the mint record's.
    const log = trace(runId, first.token, second.httpUrl)
    const collector = hostOobCollectorFromBroker(
      broker,
      runId,
      () => log.orderedExchanges(),
      OOB_DIRECT_TARGET,
    )
    const assembled = valueOf(
      assembleOobCustodyFromTrace('ssrf', log.orderedExchanges(), collector, runId),
    )
    assert.deepEqual(assembled.inertControl, { kind: 'live_minted', slot: 'json:url' })
    if (assembled.request.family !== 'oob_custody') assert.fail('expected an oob_custody request')
    assert.equal(assembled.request.input.inertControl, null)
  })
})
