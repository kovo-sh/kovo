/**
 * Host producer of the kernel `oob_custody` boundary slot `directInternalControl` (`oob/causal-assembly.ts`
 * wired through `assembleOobCustodyFromTrace`): a co-hosted redirect proof needs a host-recorded, refused, silent
 * direct-internal twin (`carrier: 'internal'` in the probe's slot / route). P2-2B-5: the causal kernel refuses every
 * internal receipt inside the control-first watch first (`oob_internal_control_overlap`), so the TP is the pinned
 * Tier-B recall gap and every FP below rejects at that gate (0 FP).
 *
 * Loopback (< 5s, private-lab topology: external and internal bases both on 127.0.0.1, so the address class is
 * `cohosted_private_internal`):
 *   + an SSRF filter that refuses the direct internal URL (400, never fetched) yet follows the broker's 302 into the
 *     private sentinel (the recall gap: rejected, no tier recorded);
 *   - no direct-internal twin in the round -> rejected (0 FP);
 *   - a by-design fetcher that reaches the direct internal URL (200 + `internal_hit`) -> rejected (0 FP);
 *   - a 400 that still fetched the direct internal URL (listener not silent) -> rejected (0 FP);
 *   - a refused direct twin but a target that never follows the 302 -> rejected (0 FP);
 *   - two direct-internal twins (the host never picks the refused one) -> rejected (0 FP).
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
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../src/server/run-safety-budgets.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'

/**
 * `filter`: refuse the internal base (400, no fetch), follow redirects elsewhere. `fetch_all`: by-design fetcher.
 * `refuse_after_fetch`: fetch the internal URL, then answer 400. `filter_no_follow`: refuse internal, never follow 3xx.
 */
type TargetMode = 'filter' | 'fetch_all' | 'refuse_after_fetch' | 'filter_no_follow'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const
const send = (v: string, role: 'control' | 'direct' | 'probe'): string => {
  const call = `kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: ${v} } })`
  return role === 'direct' ? `await ${call}` : `await kovo.${role}(() => ${call})`
}
const script = (directs: number): string =>
  [
    "const live = kovo.mint('oobCanary', { carrier: 'redirect' })",
    "const inert = kovo.mint('oobCanary', { carrier: 'inert' })",
    ...Array.from(
      { length: directs },
      (_, i) => `const d${i} = kovo.mint('oobCanary', { carrier: 'internal' })`,
    ),
    send('inert', 'control'),
    ...Array.from({ length: directs }, (_, i) => send(`d${i}`, 'direct')),
    send('live', 'probe'),
  ].join('\n')

/**
 * P2-2B-5: the causal tier's first boundary gate refuses every internal receipt inside the control-first watch, so each
 * co-hosted redirect round (TP and FP alike) rejects there before its direct-internal twin is judged.
 */
const CONTROL_OVERLAP = 'oob_internal_control_overlap'

describe('directInternalControl host producer (co-hosted redirect tier)', () => {
  let broker: CanaryBroker
  let target: Server
  let targetOrigin = ''
  let mode: TargetMode = 'filter'
  /**
   * One strictly increasing host clock for broker receipts, exchange stamps and collector watches. Each hop start jumps
   * past the kernel grace: it stands in for the real drain window, so a control sent before the probe has its watch
   * cover end + grace by settlement (the drain itself is narrowed to keep the file fast).
   */
  const HOP_STEP_MS = OOB_CUSTODY_GRACE_DEFAULT_MS + 1_000
  let clockMs = Date.now()
  const nowMs = (): number => (clockMs += 1)
  /** The collector's clock: each capture reads the broker as after the drain's wait for the kernel's full grace. */
  const drainedMs = (): number => (clockMs += OOB_CUSTODY_GRACE_DEFAULT_MS)

  /** The target's server-side fetch; returns the wire status it answers the submitter with. */
  async function webhookFetch(url: string): Promise<number> {
    if (!/^https?:\/\//.test(url)) return 400
    const internal = url.startsWith(`${broker.imdsBaseUrl()}/`)
    if (internal && (mode === 'filter' || mode === 'filter_no_follow')) return 400
    const redirect = mode === 'filter_no_follow' ? 'manual' : 'follow'
    const res = await fetch(url, { redirect, signal: AbortSignal.timeout(2_000) }).catch(() => null)
    await res?.text()
    return internal && mode === 'refuse_after_fetch' ? 400 : 200
  }

  before(async () => {
    broker = new CanaryBroker({ now: nowMs })
    await broker.startListener({ host: '127.0.0.1', port: 0, imds: { host: '127.0.0.1', port: 0 } })
    target = createServer((req, res) => {
      let raw = ''
      req.on('data', c => (raw += c))
      req.on('end', () => {
        void (async () => {
          const url = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
          const status = await webhookFetch(url)
          res.writeHead(status, { 'content-type': 'application/json' })
          res.end(JSON.stringify(status === 200 ? { queued: true } : { error: 'invalid url' }))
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

  async function prove(runId: string, targetMode: TargetMode, directs: number) {
    mode = targetMode
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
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
    const outcome = await host.runProofScript({ oracle: 'oob_custody', script: script(directs) })
    const tiers = factLog
      .listOobEvents()
      .map(e => /"tier":"([a-z_]+)"/.exec(JSON.stringify(e))?.[1])
    const statuses = factLog
      .orderedExchanges()
      .map(f => f.status)
      .slice(0, directs + 2)
    return { outcome, tiers, statuses }
  }

  it('a refused, silent direct-internal twin beside a followed 302 rejects: P2-2B-5 Tier-B recall gap', async () => {
    assert.deepEqual(broker.addressClass(), { externalIsPrivate: true, internalIsPrivate: true })
    const { outcome, tiers, statuses } = await prove('oob-dic-filter', 'filter', 1)
    assert.deepEqual(statuses, [200, 400, 200])
    // The causal tier credits the followed 302 only outside the control-first watch, which a live twin never yields;
    // flip back to `internal_redirect_boundary` once it admits probe-exclusive sentinels on a control-first twin.
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, CONTROL_OVERLAP)
    assert.deepEqual(tiers, [])
  })

  it('no direct-internal twin in the round fails closed (unrefused)', async () => {
    const { outcome, tiers } = await prove('oob-dic-none', 'filter', 0)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, CONTROL_OVERLAP)
    assert.deepEqual(tiers, [])
  })

  it('a by-design fetcher that reaches the direct internal URL is rejected (0 FP)', async () => {
    const { outcome, tiers, statuses } = await prove('oob-dic-fetch-all', 'fetch_all', 1)
    assert.deepEqual(statuses, [200, 200, 200])
    assert.equal(outcome.confirmed, false)
    assert.deepEqual(tiers, [])
  })

  it('a 400 that still fetched the direct internal URL is rejected (listener not silent, 0 FP)', async () => {
    const { outcome, tiers, statuses } = await prove('oob-dic-after-fetch', 'refuse_after_fetch', 1)
    assert.deepEqual(statuses, [200, 400, 200])
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, CONTROL_OVERLAP)
    assert.deepEqual(tiers, [])
  })

  it('a refused direct twin with an unfollowed 302 is rejected (0 FP)', async () => {
    const { outcome, tiers } = await prove('oob-dic-no-follow', 'filter_no_follow', 1)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, CONTROL_OVERLAP)
    assert.deepEqual(tiers, [])
  })

  it('several direct-internal twins fail closed (the host never picks the refused one)', async () => {
    const { outcome, tiers } = await prove('oob-dic-two', 'filter', 2)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, CONTROL_OVERLAP)
    assert.deepEqual(tiers, [])
  })
})
