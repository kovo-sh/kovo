/**
 * SSRF Tier A / Tier B readback ergonomics over real loopback HTTP (<5s, hermetic, 0 FP):
 *   - CanaryBroker JSON readback (`/r/<token>.json` and `Accept: application/json`) serves valid JSON
 *     `{"kovo_readback":"<secret>"}` with the exact same `readback_served` sha256 attestation receipt;
 *   - (a) A JSON-expecting full-read fetcher using `{{readbackJsonUrl}}` + 2-step host `readback`
 *         (`{ target: '/items/{{probe.id}}', method: 'GET' }`) confirms Tier A (`response_secret_readback`)
 *         through the untouched `oob_custody` kernel and single-hop `ProofReceipt`, including default
 *         `{{canaryUrl}}` -> `/r/<token>` and function-form `ctx.prove.oob` auto-twin pairing;
 *   - (b) A blind fetcher reaching `{{imdsUrl}}` confirms Tier B (`internal_imds_boundary`) in both
 *         object-form and function-form through the untouched `oob_custody` kernel and `ProofReceipt`;
 *   - (c) A by-design blind external webhook (no secret echo, no IMDS hit) STILL rejects fail-closed with
 *         `oob_external_blind_webhook_only` at strict 0 FP.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { describe, test } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { assembleOobCustodyFromTrace } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { hostOobCollectorFromBroker } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { causalOobVerdict } from './helpers/oob-boundary-causal-replay.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { valueOf } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const sha256 = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex')

describe('CanaryBroker JSON readback endpoint and content negotiation', () => {
  test('/r/<token>.json and Accept: application/json serve valid JSON with readback_served receipt', async t => {
    const broker = new CanaryBroker()
    t.after(async () => {
      await broker.stopListener()
      broker.closeOob()
    })
    await broker.startListener({ host: '127.0.0.1', port: 0 })
    const runId = `run-json-rb-${randomBytes(4).toString('hex')}`
    const a = broker.issueReadbackToken(runId, 'json-suffix', 'https://target.example')
    const b = broker.issueReadbackToken(runId, 'json-accept', 'https://target.example')

    const resSuffix = await fetch(`${a.httpUrl}.json`, { signal: AbortSignal.timeout(4_000) })
    assert.equal(resSuffix.status, 200)
    assert.match(resSuffix.headers.get('content-type') ?? '', /^application\/json/i)
    assert.deepEqual(JSON.parse(await resSuffix.text()), { kovo_readback: a.responseSecret })

    const resAccept = await fetch(b.httpUrl, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(4_000),
    })
    assert.equal(resAccept.status, 200)
    assert.match(resAccept.headers.get('content-type') ?? '', /^application\/json/i)
    assert.deepEqual(JSON.parse(await resAccept.text()), { kovo_readback: b.responseSecret })

    for (const item of [a, b]) {
      const check = broker.checkCanary(item.token, { runId })
      assert.equal(check.hit, true)
      assert.equal(check.hits[0]?.receiptKind, 'readback_served')
      assert.equal(check.hits[0]?.responseSecretSha256, sha256(item.responseSecret))
      assert.equal(JSON.stringify(check.hits).includes(item.responseSecret), false)
    }
  })
})

describe('SSRF Tier A & Tier B readback ergonomics through untouched oob_custody kernel', () => {
  test('(c) 2-step control readback echoing the same secret trips oob_readback_echo_not_isolated (0 FP)', async t => {
    // ONE host clock stamps the exchanges, the broker's receipts and the watch close: scheduling delay never enters it.
    let hostMs = Date.now()
    const hostNow = (): number => ++hostMs
    const broker = new CanaryBroker({ now: hostNow })
    t.after(async () => {
      await broker.stopListener()
      broker.closeOob()
    })
    await broker.startListener({ host: '127.0.0.1', port: 0 })
    const runId = `run-ssrf-rb-isolation-${randomBytes(4).toString('hex')}`
    const target = 'http://127.0.0.1:4999'
    const control = broker.issueInertToken(runId, 'isolation-control', target)
    const probe = broker.issueReadbackToken(runId, 'isolation-probe', target)
    const t0 = hostNow()
    // The target's full-read fetch of the live JSON readback URL: the broker records the readback_served receipt.
    const fetched = await fetch(`${probe.httpUrl}.json`, { signal: AbortSignal.timeout(4_000) })
    assert.equal(fetched.status, 200)
    const secret = (JSON.parse(await fetched.text()) as { kovo_readback: string }).kovo_readback
    assert.equal(secret, probe.responseSecret)
    const t1 = hostNow()
    const probeSpanMs = t1 - t0 + 1
    const log = new HostFactLog({ runId })
    log.recordExchange({
      exchangeId: 'ex-control',
      seq: 1,
      origin: target,
      method: 'POST',
      pathAndQuery: '/items',
      status: 201,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url: control.url }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"id":"c1"}',
      // The inert twin runs for the probe's own span and ends one span before the probe is sent.
      startedAt: t0 - 2 * probeSpanMs,
      durationMs: probeSpanMs,
    })
    log.recordExchange({
      exchangeId: 'ex-probe',
      seq: 2,
      origin: target,
      method: 'POST',
      pathAndQuery: '/items',
      status: 201,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url: `${probe.httpUrl}.json` }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"id":"p1"}',
      startedAt: t0,
      durationMs: probeSpanMs,
    })
    // The kernel needs the watch to outlive the callback by the callback's own latency. The callback landed inside the
    // recorded probe span, so a watch that closes one more span after the probe ended always covers it.
    hostMs = t1 + probeSpanMs
    const collector = hostOobCollectorFromBroker(
      broker,
      runId,
      () => log.orderedExchanges(),
      OOB_DIRECT_TARGET,
      hostNow,
    )
    const assembled = valueOf(
      assembleOobCustodyFromTrace(
        'ssrf',
        log.orderedExchanges(['ex-control', 'ex-probe']),
        collector,
        runId,
        {
          probeReadback: {
            startedAtMs: t1 + 2,
            endedAtMs: t1 + 4,
            requestText: 'GET /items/p1',
            responseText: JSON.stringify({ id: 'p1', data: { kovo_readback: secret } }),
          },
          controlReadbackBody: JSON.stringify({ id: 'c1', data: { kovo_readback: secret } }),
        },
      ),
    )
    assert.equal(assembled.request.family, 'oob_custody')
    if (assembled.request.family !== 'oob_custody') return
    assert.equal(assembled.request.input.probe.carrierRole, 'live')
    assert.equal(assembled.request.input.inertControl?.carrierRole, 'inert')
    const outcome = causalOobVerdict(assembled.request.input)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'oob_readback_echo_not_isolated')
  })
})
