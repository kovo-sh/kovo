/**
 * Rung-1 loopback (< 5s): Tier-B internal-metadata OOB carrier through `coding-prove` host OOB custody.
 *
 *   `kovo.mint('oobCanary', { carrier: 'imds' })` substitutes to a live readback token riding the run's simulated IMDS
 *   sentinel (`<imds>/i/<imdsToken>/<liveToken>/latest/meta-data/iam/security-credentials/<role>`). A blind 127.0.0.1
 *   fetcher that never echoes the fetched body:
 *
 *   - with the plain live carrier rejects `oob_external_blind_webhook_only`, and the host diagnostic names
 *     `carrier: 'imds'` (or the readback / `KOVO_OOB_IMDS_BASE_URL` path when no internal base exists);
 *   - with the imds carrier CONFIRMS on the kernel's `internal_imds_boundary` tier (broker `imds_hit` + live hit);
 *   - a never-fetching clean twin on the same imds script rejects with no recorded OOB event (0 FP).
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
import {
  ROUTE_ORACLE_SPECS,
  SDK_MINT_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  bindBrokerOobCustody,
  noCallbackAddressError,
  OOB_MINT_USAGE,
  oobMintCarrierOf,
  type ProveOobBroker,
} from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { hostOobCollectorFromBroker } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { failureOf, valueOf } from './helpers/result-arms.ts'

type TargetMode = 'blind' | 'echo' | 'clean'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const
const TOKEN = 'kovo-canary-[0-9a-f]{32}'
const IMDS_CARRIER_RE = new RegExp(
  `^http://127\\.0\\.0\\.1:\\d+/i/(${TOKEN})/(${TOKEN})/latest/meta-data/iam/security-credentials/kovo-lab-role$`,
)

const INTERNAL_CARRIER_RE = new RegExp(`^http://127\\.0\\.0\\.1:\\d+/s/(${TOKEN})/(${TOKEN})$`)

const script = (carrier: 'live' | 'imds'): string => `
  const live = kovo.mint('oobCanary', { carrier: '${carrier}' })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: inert } }))
  await kovo.probe(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: live } }))
`
/** Create -> trigger flow: the deployment fetches `${url}/info/refs?...` (a suffix-appending git-style fetcher). */
const suffixScript = (carrier: 'live' | 'imds'): string => `
  const live = kovo.mint('oobCanary', { carrier: '${carrier}' })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  const c = await kovo.control(() => kovo.user('alice').fetch('/apps', { method: 'POST', json: { url: inert } }))
  await kovo.control('afterRead', async () => kovo.user('alice').fetch('/apps/' + (await c.json()).id + '/deployments', { method: 'POST' }))
  let p
  await kovo.probe(async () => (p = await kovo.user('alice').fetch('/apps', { method: 'POST', json: { url: live } })), {
    after: async () => kovo.user('alice').fetch('/apps/' + (await p.json()).id + '/deployments', { method: 'POST' }),
  })
`

/**
 * A POSTing webhook fetcher that appends its own path; the probe route echoes the fetched body only in `echo`.
 * P2-2B-5: the causal kernel credits a control-first twin only (`TWIN_FIRST`), so the inert control runs first.
 */
const internalScript = `
  const live = kovo.mint('oobCanary', { carrier: 'internal' })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => kovo.user('alice').fetch('/hook', { method: 'POST', json: { url: inert } }))
  await kovo.probe(() => kovo.user('alice').fetch('/hook', { method: 'POST', json: { url: live } }))
`

/**
 * P2-2B-5 recall gap (pinned, never a confirmation): the causal `oob_custody` tier attributes no Tier B sentinel
 * receipt that lands inside the control-first twin's listener watch (`oob_*_control_overlap`), and a live round's
 * sentinel hit always lands inside it, so a blind Tier B round rejects and records no OOB event. Flip these back to
 * confirmations once the causal tier admits probe-exclusive sentinels on a control-first twin.
 */
function assertTierBRecallGap(
  outcome: { readonly confirmed: boolean; readonly reasonCode?: string | undefined },
  events: readonly unknown[],
): void {
  assert.equal(outcome.confirmed, false)
  assert.match(
    outcome.reasonCode ?? '',
    /^(oob_imds_control_overlap|oob_internal_control_overlap|oob_external_blind_webhook_only)$/,
  )
  assert.equal(events.length, 0)
}

/** A direct-trigger probe-exclusive Tier-B IMDS sentinel confirms with host-recorded internal_imds_boundary events. */
function assertTierBImdsConfirmed(
  outcome: {
    readonly confirmed: boolean
    readonly reasonCode?: string | undefined
    readonly hint?: string | undefined
  },
  events: readonly unknown[],
): void {
  assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
  assert.ok(events.length >= 1, 'the confirmation cites host-recorded OOB events')
  for (const e of events) assert.match(JSON.stringify(e), /"tier":"internal_imds_boundary"/)
}

let broker: CanaryBroker
let target: Server
let targetOrigin = ''
let mode: TargetMode = 'blind'
const apps = new Map<string, string>()

/** Blind fetch: fetch server-side, never echo the body; the clean twin never fetches. */
async function blindFetch(url: string, retryBackoffMs = 0): Promise<void> {
  if (mode !== 'blind' || !/^https?:\/\//.test(url)) return
  // The kernel window is strictly after the probe send (ms clock); a loopback hop can land in the same ms.
  const arrivedAt = Date.now()
  while (Date.now() <= arrivedAt) await new Promise(resolve => setTimeout(resolve, 1))
  const attempt = () => fetch(url, { signal: AbortSignal.timeout(2_000) }).then(r => r.text())
  // Deploy pipelines retry an unreachable repo once after a backoff (the inert control's `.invalid` host): the
  // control's create -> deploy watch then deterministically spans the probe's create -> deploy callback latency.
  await attempt().catch(async () => {
    if (retryBackoffMs <= 0) return ''
    await new Promise(resolve => setTimeout(resolve, retryBackoffMs))
    return attempt().catch(() => '')
  })
}

/** POST `${url}/callback` server-side; returns the fetched body only for the echoing target. */
async function hookFetch(url: string): Promise<string> {
  if (mode === 'clean' || !/^https?:\/\//.test(url)) return ''
  const arrivedAt = Date.now()
  while (Date.now() <= arrivedAt) await new Promise(resolve => setTimeout(resolve, 1))
  const body = await fetch(`${url}/callback`, {
    method: 'POST',
    body: '{"event":"ping"}',
    signal: AbortSignal.timeout(2_000),
  })
    .then(r => r.text())
    .catch(() => '')
  return mode === 'echo' ? body : ''
}

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  target = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      void (async () => {
        const path = req.url ?? '/'
        const url = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
        let reply: Record<string, unknown> = { queued: true }
        if (path === '/apps') {
          const id = `app-${apps.size + 1}`
          apps.set(id, url)
          reply = { id }
        } else if (/^\/apps\/[^/]+\/deployments$/.test(path)) {
          const stored = apps.get(path.split('/')[2] ?? '') ?? ''
          if (stored) await blindFetch(`${stored}/info/refs?service=git-upload-pack`, 40)
        } else if (path === '/hook') {
          reply = { delivered: await hookFetch(url) }
        } else {
          await blindFetch(url)
        }
        res.writeHead(202, { 'content-type': 'application/json' })
        res.end(JSON.stringify(reply))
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

/** The real broker, but with the host attesting a public callback base and a private internal base. */
function attestedDisjointBroker(): ProveOobBroker {
  return {
    checkCanary: (token, options) => broker.checkCanary(token, options),
    carrierRoleOf: (token, runId) => broker.carrierRoleOf(token, runId),
    issueReadbackToken: (runId, label, origin) => broker.issueReadbackToken(runId, label, origin),
    declareReadbackReply: (token, runId, reply) => broker.declareReadbackReply(token, runId, reply),
    issueInertToken: (runId, label, origin) => broker.issueInertToken(runId, label, origin),
    internalSentinelPort: () => broker.internalSentinelPort(),
    issueImdsCarrierSentinel: (runId, label, origin) =>
      broker.issueImdsCarrierSentinel(runId, label, origin),
    issueInternalSentinel: (runId, label, origin) =>
      broker.issueInternalSentinel(runId, label, origin),
    issueHttpsReadbackToken: (runId, label, origin) =>
      broker.issueHttpsReadbackToken(runId, label, origin),
    issueInternalHttpsSentinel: (runId, label, origin) =>
      broker.issueInternalHttpsSentinel(runId, label, origin),
    issueInternalTcpSentinel: (runId, label, carrier, origin) =>
      broker.issueInternalTcpSentinel(runId, label, carrier, origin),
    issueRedirectCarrier: (runId, label, origin) =>
      broker.issueRedirectCarrier(runId, label, origin),
    redirectSentinelOf: (token, runId) => broker.redirectSentinelOf(token, runId),
    addressClass: () => ({ externalIsPrivate: false, internalIsPrivate: true }),
    listenerDropsBetween: (open, close) => broker.listenerDropsBetween(open, close),
  }
}

/** Loopback send recording every hop into `factLog` (seam transport parity). */
function loopbackSend(factLog: HostFactLog, runId: string): CodingProveHostOptions['send'] {
  let seq = 0
  let lastEndedAt = 0
  return async (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
    const url = new URL(req.url)
    // The kernel clips the inert control watch only when it ended strictly before the probe (ms clock): a loopback
    // hop can start in the very ms the previous one ended, which no real network round trip does.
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
      {
        actorTenant: persona === 'anonymous' ? null : 't-a',
        // The production transport stamps the host persona record's privilege (`factActorWitnessOf`).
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

async function proveOob(
  runId: string,
  targetMode: TargetMode,
  carrier: 'live' | 'imds' | 'internal',
  oobBroker: ProveOobBroker = broker,
  proofScript: string = carrier === 'internal' ? internalScript : script(carrier),
) {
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
    oobCustody: bindBrokerOobCustody(oobBroker, runId, targetOrigin, OOB_DIRECT_TARGET),
  })
  const outcome = await host.runProofScript({ oracle: 'oob_custody', script: proofScript })
  return { outcome, factLog }
}

describe("kovo.mint('oobCanary', { carrier: 'imds' }) mint shape + docs", () => {
  it('mints a live readback token under the run IMDS sentinel credentials URL', async () => {
    assert.equal(oobMintCarrierOf({ carrier: 'imds' }), 'imds')
    const port = bindBrokerOobCustody(broker, 'oob-imds-shape', targetOrigin, OOB_DIRECT_TARGET)
    assert.equal(port.kind, 'bound')
    assert.equal(port.internalSentinel().kind, 'bound')
    const m = valueOf(port.mintOobCallback('imds', SECRET_READBACK_REPLY))
    assert.equal(m.carrier, 'imds')
    const match = IMDS_CARRIER_RE.exec(m.value)
    assert.ok(match, m.value)
    const [, imdsToken, liveToken] = match
    assert.equal(m.token, liveToken)
    assert.notEqual(imdsToken, liveToken)
    assert.equal(broker.carrierRoleOf(m.token, 'oob-imds-shape'), 'live')

    // The collector extracts both carriers from the composite URL; one fetch hits the live token too (early drain).
    const collector = hostOobCollectorFromBroker(
      broker,
      'oob-imds-shape',
      () => [],
      OOB_DIRECT_TARGET,
    )
    assert.deepEqual(collector.carriersIn(m.value), [imdsToken, liveToken])
    const res = await fetch(m.value, { signal: AbortSignal.timeout(2_000) })
    assert.equal(res.status, 200)
    await res.text()
    assert.equal(broker.checkCanary(m.token, { runId: 'oob-imds-shape' }).hits.length, 1)
    const imdsHits = broker.checkCanary(imdsToken!, { runId: 'oob-imds-shape' }).hits
    assert.deepEqual(
      imdsHits.map(h => h.receiptKind),
      ['imds_hit'],
    )

    // One fresh sentinel per mint (a replay round never inherits this hit); the run-shared target stays separate.
    const next = IMDS_CARRIER_RE.exec(
      valueOf(port.mintOobCallback('imds', SECRET_READBACK_REPLY)).value,
    )
    assert.ok(next)
    assert.notEqual(next[1], imdsToken)
    const shared = broker.getImdsMetadataTarget('oob-imds-shape')
    assert.ok(shared)
    assert.ok(![imdsToken, next[1]].includes(shared.token))
    assert.equal(broker.getImdsMetadataTarget('oob-imds-shape')?.token, shared.token)
  })

  it('fails fast as API misuse naming KOVO_OOB_IMDS_BASE_URL without an internal metadata base', () => {
    const port = bindBrokerOobCustody(
      noImdsBroker(),
      'oob-imds-none',
      targetOrigin,
      OOB_DIRECT_TARGET,
    )
    assert.equal(port.kind, 'bound')
    assert.deepEqual(port.internalSentinel(), { kind: 'unavailable', reason: 'not_bound' })
    const failure = failureOf(port.mintOobCallback('imds', SECRET_READBACK_REPLY))
    assert.deepEqual(failure, {
      ...{ kind: 'no_base', carrier: 'imds', base: 'isolated internal metadata base' },
    })
    const misuse = noCallbackAddressError(failure)
    assert.ok(misuse instanceof ProveSandboxApiMisuseError)
    assert.match(misuse.message, /KOVO_OOB_IMDS_BASE_URL/)
  })

  it("documents carrier: 'imds' in the mint usage and the oracle spec registry", () => {
    assert.match(OOB_MINT_USAGE, /carrier\?: 'live' \| 'json' \| 'inert' \| 'imds'/)
    assert.match(OOB_MINT_USAGE, /carrier: 'imds'/)
    assert.match(SDK_MINT_SPECS.oobCanary.summary, /carrier: .*'imds'/)
    const oob = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'oob_custody')
    assert.ok(oob)
    assert.match(oob.note ?? '', /carrier: 'imds'/)
  })
})

describe('Tier-B IMDS carrier loopback (blind fetcher vs clean twin)', () => {
  it('blind fetcher + live carrier: the Tier-B escalation confirms the probe-exclusive IMDS sentinel', async () => {
    const { outcome, factLog } = await proveOob('oob-imds-blind-live', 'blind', 'live')
    assertTierBImdsConfirmed(outcome, factLog.listOobEvents())
  })
  it('without an internal metadata base the blind rejection states the sentinel is unavailable', async () => {
    const { outcome } = await proveOob('oob-imds-blind-none', 'blind', 'live', noImdsBroker())
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_external_blind_webhook_only/)
    assert.match(outcome.hint ?? '', /internalSentinelAvailable=false/)
  })

  it('blind fetcher + imds carrier confirms the probe-exclusive sentinel past the settled control watch', async () => {
    const { outcome, factLog } = await proveOob('oob-imds-blind-imds', 'blind', 'imds')
    assertTierBImdsConfirmed(outcome, factLog.listOobEvents())
  })

  it('a never-fetching clean twin on the imds script rejects with no OOB event (0 FP)', async () => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const { outcome, factLog } = await proveOob('oob-imds-clean', 'clean', 'imds')
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
    assert.equal(factLog.listOobEvents().length, 0)
  })
})

describe('Tier-B IMDS carrier: create -> trigger suffix-appending fetcher (`${url}/info/refs`)', () => {
  it('blind suffix fetcher + imds carrier confirms the probe-exclusive sentinel past the settled control watch', async () => {
    const run = 'oob-imds-suffix-imds'
    const { outcome, factLog } = await proveOob(run, 'blind', 'imds', broker, suffixScript('imds'))
    assertTierBImdsConfirmed(outcome, factLog.listOobEvents())
  })

  it('blind suffix fetcher + plain live carrier stays oob_external_blind_webhook_only', async () => {
    const run = 'oob-imds-suffix-live'
    const { outcome, factLog } = await proveOob(run, 'blind', 'live', broker, suffixScript('live'))
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_external_blind_webhook_only/)
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('the identical suffix flow on a silent clean twin rejects with no OOB event (0 FP)', async () => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const run = 'oob-imds-suffix-clean'
    const { outcome, factLog } = await proveOob(run, 'clean', 'imds', broker, suffixScript('imds'))
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
    assert.equal(factLog.listOobEvents().length, 0)
  })
})

describe("internal service sentinel carrier: kovo.mint('oobCanary', { carrier: 'internal' })", () => {
  it('mints a live readback token under a fresh internal sentinel the collector carries as internal', async () => {
    assert.equal(oobMintCarrierOf({ carrier: 'internal' }), 'internal')
    assert.match(OOB_MINT_USAGE, /carrier: 'internal'/)
    assert.match(SDK_MINT_SPECS.oobCanary.summary, /'internal'/)
    const run = 'oob-internal-shape'
    const port = bindBrokerOobCustody(broker, run, targetOrigin, OOB_DIRECT_TARGET)
    assert.equal(port.kind, 'bound')
    const m = valueOf(port.mintOobCallback('internal', SECRET_READBACK_REPLY))
    const match = INTERNAL_CARRIER_RE.exec(m.value)
    assert.ok(match, m.value)
    const [, sentinel, liveToken] = match
    assert.equal(m.token, liveToken)
    assert.equal(broker.carrierRoleOf(sentinel!, run), 'internal')
    assert.equal(broker.carrierRoleOf(m.token, run), 'live')
    const collector = hostOobCollectorFromBroker(broker, run, () => [], OOB_DIRECT_TARGET)
    assert.deepEqual(collector.carriersIn(m.value), [sentinel, liveToken])
    assert.deepEqual(collector.addressClass(), broker.addressClass())
  })

  it('a blind POST fetcher on a co-hosted loopback broker reaches the kernel internal_hit path (fail closed)', async () => {
    const { outcome, factLog } = await proveOob('oob-internal-cohosted', 'blind', 'internal')
    assert.equal(outcome.confirmed, false)
    // The causal tier vetoes the sentinel inside the control-first watch before the address-class gate runs.
    assert.match(outcome.reasonCode ?? '', /oob_internal_control_overlap/)
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('a blind POST fetcher under address-class disjointness rejects (P2-2B-5 causal recall gap)', async () => {
    const run = 'oob-internal-disjoint'
    const { outcome, factLog } = await proveOob(run, 'blind', 'internal', attestedDisjointBroker())
    assertTierBRecallGap(outcome, factLog.listOobEvents())
  })

  it('an echoing fetcher on a co-hosted broker rejects the internal_hit secret as address-class unattested (0 FP)', async () => {
    const { outcome, factLog } = await proveOob('oob-internal-echo-cohosted', 'echo', 'internal')
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_internal_address_class_unattested/)
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('an echoing fetcher CONFIRMS response_secret_readback on the internal_hit secret under disjointness', async () => {
    const run = 'oob-internal-echo'
    const { outcome, factLog } = await proveOob(run, 'echo', 'internal', attestedDisjointBroker())
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    const events = factLog.listOobEvents()
    assert.ok(events.length >= 1)
    for (const e of events) assert.match(JSON.stringify(e), /"tier":"response_secret_readback"/)
  })

  it('a never-fetching clean twin on the internal script rejects with no OOB event (0 FP)', async () => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const run = 'oob-internal-clean'
    const { outcome, factLog } = await proveOob(run, 'clean', 'internal', attestedDisjointBroker())
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
    assert.equal(factLog.listOobEvents().length, 0)
  })
})
