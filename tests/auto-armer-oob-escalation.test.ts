/**
 * Rung-1 (< 5s): C105 Change 5 OOB auto-armer escalation + the socket-verified internal sentinel.
 *
 *   - Socket verification (pure): the OS-bound address class; wildcard (`0.0.0.0` / `::`) and non-private binds are
 *     refused, IPv4-mapped literals classify by their embedded IPv4 address.
 *   - Real `CanaryBroker`: beside a public base the internal sentinel co-binds only on a verified non-wildcard
 *     private/loopback OS address (a wildcard bind is closed, never served); a co-bound sentinel reports
 *     `externalIsPrivate: null` (a co-hosted `198.18/15` relay: `internal` is only the redirect's refusal twin).
 *   - Planner + executor (fake port): Tier-A `live -> json`, Tier-B admission, `declined('tls_sentinel_absent')`.
 *   - Loopback (real broker + host + untouched kernel): an egress-allowlisted JSON-only echoing importer confirms only
 *     through the Tier-A json rung; the same by-design webhook that never echoes stays rejected (0 FP).
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { attestedOobRound } from './helpers/attested-oob-round.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { classifyInternalBindAddress } from '../src/server/boundary/transport/canary-broker-internal-bind.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { attestOobAddressClass } from '../src/server/kernel/support/oob-custody-trigger.ts'
import '../src/server/storage/oob-relay.ts'
import { escalateOobArms } from '../src/server/verify/coding-prove/oob/host-arms.ts'
import { planOobEscalation } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
  type InternalSentinelPort,
  type ProveOobCarrier,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import {
  PROVE_OOB_DRAIN_WINDOW,
  type ProveOobRoundAttestation,
} from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'

const DISJOINT = 'disjoint_public_external_private_internal'
const COHOSTED = 'cohosted_private_internal'
const bound = (tls: boolean): InternalSentinelPort => ({
  kind: 'bound',
  address: '127.0.0.1',
  addressClass: 'loopback',
  tls,
  source: 'dedicated_private',
})
const UNAVAILABLE: InternalSentinelPort = { kind: 'unavailable', reason: 'not_bound' }

async function withBroker(
  t: { after(fn: () => Promise<void>): void },
  options: Parameters<CanaryBroker['startListener']>[0],
): Promise<CanaryBroker> {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  await broker.startListener(options)
  return broker
}

describe('socket-verified internal sentinel bind', () => {
  it('classifies the OS-bound address: wildcard and non-private binds are refused', () => {
    for (const wildcard of ['0.0.0.0', '::'])
      assert.deepEqual(classifyInternalBindAddress(wildcard), {
        kind: 'rejected',
        reason: 'wildcard_bind',
      })
    for (const open of ['198.18.0.10', '8.8.8.8', 'oob-relay', '100.64.0.1'])
      assert.deepEqual(classifyInternalBindAddress(open), {
        kind: 'rejected',
        reason: 'non_private_bind',
      })
    for (const lo of ['127.0.0.1', '::1', '::ffff:127.0.0.1'])
      assert.deepEqual(classifyInternalBindAddress(lo), {
        kind: 'verified',
        addressClass: 'loopback',
      })
    for (const priv of ['10.0.0.5', '172.17.0.1', '192.168.1.2', 'fd00::5', '::ffff:10.0.0.5'])
      assert.deepEqual(classifyInternalBindAddress(priv), {
        kind: 'verified',
        addressClass: 'private',
      })
  })

  it('wildcard ban: beside a public base a 0.0.0.0 co-bind is closed and never served', async t => {
    const broker = await withBroker(t, {
      host: '0.0.0.0',
      advertiseHost: 'localhost',
      port: 0,
      publicBaseUrl: 'http://198.18.0.10:8080',
    })
    const info = broker.listenerInfo()
    assert.equal(info.imdsRunning, false)
    assert.deepEqual(info.internalSentinel, { kind: 'unavailable', reason: 'wildcard_bind' })
    assert.equal(broker.imdsBaseUrl(), null)
    assert.equal(broker.issueInternalSentinel('run-wildcard', 'probe'), null)
    assert.equal(broker.addressClass().internalIsPrivate, null)
  })

  it('co-bind refusals never throw: a public base beside a 0.0.0.0 bind with a public advertise host starts', async t => {
    for (const advertiseHost of ['canary.example.com', '203.0.113.7']) {
      const wildcard = await withBroker(t, {
        host: '0.0.0.0',
        advertiseHost,
        port: 0,
        publicBaseUrl: 'http://198.18.0.10:8080',
      })
      assert.equal(wildcard.listenerInfo().running, true)
      assert.deepEqual(wildcard.internalSentinelPort(), {
        kind: 'unavailable',
        reason: 'wildcard_bind',
      })
      assert.equal(wildcard.imdsBaseUrl(), null)
    }
    // An explicitly requested (operator) internal listener still fails loudly on a non-private advertised base.
    const operator = new CanaryBroker()
    t.after(async () => {
      await operator.stop()
      operator.closeOob()
    })
    await assert.rejects(
      operator.startImdsListener({ host: '0.0.0.0', advertiseHost: 'canary.example.com', port: 0 }),
      /must advertise a private or internal host/,
    )
  })

  it('co-hosted: a loopback co-bind beside a public base reports externalIsPrivate=null', async t => {
    const broker = await withBroker(t, {
      host: '127.0.0.1',
      port: 0,
      publicBaseUrl: 'http://198.18.0.10:8080',
    })
    assert.deepEqual(broker.internalSentinelPort(), {
      kind: 'bound',
      address: '127.0.0.1',
      addressClass: 'loopback',
      tls: true,
      source: 'auto_private_sibling',
    })
    const ac = broker.addressClass()
    assert.deepEqual(ac, { externalIsPrivate: null, internalIsPrivate: true })
    const att = attestOobAddressClass(ac)
    assert.equal(att, COHOSTED)
    // A blind internal hit never confirms on the co-hosted relay base: `internal` is the redirect's refusal twin.
    assert.deepEqual(planOobEscalation('live', broker.internalSentinelPort(), att), {
      kind: 'ladder',
      steps: ['json', 'internal', 'redirect', 'imds'],
    })
    await broker.stopImdsListener()
    assert.deepEqual(broker.internalSentinelPort(), { kind: 'unavailable', reason: 'not_bound' })
    assert.notEqual(
      broker.addressClass().externalIsPrivate,
      null,
      'only a co-bound sentinel masks it',
    )
  })

  it('without a public base a private external bind keeps its dedicated internal listener', async t => {
    const broker = await withBroker(t, { host: '127.0.0.1', port: 0 })
    const port = broker.internalSentinelPort()
    assert.equal(port.kind, 'bound')
    if (port.kind === 'bound') assert.equal(port.source, 'dedicated_private')
    assert.deepEqual(broker.addressClass(), { externalIsPrivate: true, internalIsPrivate: true })
  })
})

describe('planOobEscalation', () => {
  it('Tier A live -> json needs no internal sentinel; Tier B needs a bound one', () => {
    assert.deepEqual(planOobEscalation('live', UNAVAILABLE, DISJOINT), {
      kind: 'ladder',
      steps: ['json'],
    })
    assert.deepEqual(planOobEscalation('live', bound(false), DISJOINT), {
      kind: 'ladder',
      steps: ['json', 'redirect', 'imds', 'internal'],
    })
    assert.deepEqual(planOobEscalation('json', UNAVAILABLE, DISJOINT), {
      kind: 'declined',
      reason: 'internal_sentinel_unavailable',
    })
    assert.deepEqual(planOobEscalation('json', bound(false), 'unattested'), {
      kind: 'ladder',
      steps: ['imds'],
    })
    for (const c of ['inert', 'imds', 'internal', 'redirect', 'internal_tcp'] as const)
      assert.deepEqual(planOobEscalation(c, bound(true), DISJOINT), {
        kind: 'declined',
        reason: 'carrier_not_escalatable',
      })
  })

  it("https: declined('tls_sentinel_absent') without the internal TLS listener", () => {
    assert.deepEqual(planOobEscalation('https', bound(false), DISJOINT), {
      kind: 'declined',
      reason: 'tls_sentinel_absent',
    })
    assert.deepEqual(planOobEscalation('https', UNAVAILABLE, DISJOINT), {
      kind: 'declined',
      reason: 'internal_sentinel_unavailable',
    })
    assert.deepEqual(planOobEscalation('https', bound(true), DISJOINT), {
      kind: 'ladder',
      steps: ['internal_https'],
    })
    assert.deepEqual(planOobEscalation('https', bound(true), COHOSTED), {
      kind: 'declined',
      reason: 'none_admitted',
    })
  })
})

const blind = {
  kind: 'rejected',
  reasonCode: 'oob_external_blind_webhook_only',
  hint: 'k.',
  witness: { kind: 'host_gate' },
} as const satisfies ProveOobRoundAttestation

function fakeEscalation(sentinel: InternalSentinelPort, verdicts: ProveOobRoundAttestation[]) {
  const minted: ProveOobCarrier[] = []
  const counters: string[] = []
  const port = {
    internalSentinel: () => sentinel,
    addressClass: () => ({ externalIsPrivate: false, internalIsPrivate: true }),
    mint: (carrier: ProveOobCarrier) => {
      minted.push(carrier)
      return ok({ token: `tok${minted.length}`, carrier, value: `http://broker/${carrier}` })
    },
    replay: async () => 'carried' as const,
    attest: async () => verdicts.shift() ?? assert.fail('unexpected attest'),
    onCounter: (name: string) => counters.push(name),
  }
  return { port, minted, counters }
}

describe('escalateOobArms', () => {
  it('Tier A: a live probe escalates to json first and the kernel verdict wins', async () => {
    const attested = attestedOobRound('x')
    const f = fakeEscalation(UNAVAILABLE, [attested])
    assert.deepEqual(await escalateOobArms(f.port, 'live', blind), attested)
    assert.deepEqual(f.minted, ['json'])
    assert.ok(f.counters.includes('coding_prove.auto_armer.oob_escalation_sent'))
  })

  it("https without a TLS sentinel: declined('tls_sentinel_absent'), nothing minted or sent", async () => {
    const f = fakeEscalation(bound(false), [])
    assert.deepEqual(await escalateOobArms(f.port, 'https', blind), blind)
    assert.deepEqual(f.minted, [])
    assert.deepEqual(f.counters, [
      'coding_prove.auto_armer.oob_escalation_declined.tls_sentinel_absent',
    ])
  })

  it('an exhausted ladder relays the original kernel rejection verbatim', async () => {
    const noHit: ProveOobRoundAttestation = {
      kind: 'rejected',
      reasonCode: 'oob_no_hit',
      hint: 'n.',
      witness: { kind: 'host_gate' },
    }
    const f = fakeEscalation(bound(true), [noHit, noHit, noHit, noHit])
    assert.deepEqual(await escalateOobArms(f.port, 'live', blind), blind)
    assert.deepEqual(f.minted, ['json', 'redirect', 'imds', 'internal'])
  })
})

// ---- Loopback (real broker + host + untouched kernel) ----
type Mode = 'json_echo' | 'json_silent'
let mode: Mode = 'json_echo'
let broker: CanaryBroker
let target: Server
let targetOrigin = ''

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  // A JSON-only importer behind an egress allowlist (external callback route `/r/` only, never a 3xx hop or an
  // internal sentinel): it echoes the fetched body only when it parses as JSON (`json_echo`), else never.
  target = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      void (async () => {
        const url = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
        const arrivedAt = Date.now()
        while (Date.now() <= arrivedAt) await new Promise(r => setTimeout(r, 1))
        const parsed = URL.canParse(url) ? new URL(url) : null
        const body = parsed?.pathname.startsWith('/r/')
          ? await fetch(parsed, { redirect: 'manual', signal: AbortSignal.timeout(2_000) })
              .then(r => r.text())
              .catch(() => '')
          : ''
        let json: unknown = null
        try {
          json = JSON.parse(body)
        } catch {
          json = null
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ imported: mode === 'json_echo' ? json : null }))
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
      ...{ origin: url.origin, method: req.method.toUpperCase() },
      ...{ pathAndQuery: `${url.pathname}${url.search}`, headers: { ...(req.headers ?? {}) } },
      ...(req.body !== undefined ? { body: req.body } : {}),
    }
    const brokerRes = {
      ...brokerReq,
      ...{
        status: res.status,
        reqHeaders: brokerReq.headers,
        respHeaders,
        body,
        bodyPreview: body,
      },
      ...{ bodyTruncated: false, durationMs: (lastEndedAt = Date.now()) - startedAt },
    }
    factLog.recordBrokerExchange(exchangeId, brokerReq as never, brokerRes as never, {
      actorTenant: persona === 'anonymous' ? null : 't-a',
      actorPrivilege: persona === 'anonymous' ? null : 'member',
      startedAt,
    })
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
    }
  }
}

const PAIRED = `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => kovo.user('alice').fetch('/import', { method: 'POST', json: { url: inert } }))
  await kovo.probe(() => kovo.user('alice').fetch('/import', { method: 'POST', json: { url: live } }))
`

async function prove(runId: string, targetMode: Mode) {
  mode = targetMode
  const counters: string[] = []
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
    onCounter: name => counters.push(name),
  })
  const outcome = await host.runProofScript({ oracle: 'oob_custody', script: PAIRED })
  return { outcome, counters }
}

describe('Tier-A live -> json escalation over the real broker (loopback)', () => {
  it('a JSON-only echoing importer confirms only through the host json rung', async () => {
    const { outcome, counters } = await prove('c105-json-echo', 'json_echo')
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    assert.ok(counters.includes('coding_prove.auto_armer.oob_escalation_sent'), counters.join())
    assert.ok(!counters.some(c => c.startsWith('coding_prove.auto_armer.oob_escalation.redirect')))
  })

  it('FP: the same importer that never echoes stays blind after the whole ladder', async () => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)
    const { outcome, counters } = await prove('c105-json-silent', 'json_silent')
    assert.equal(outcome.confirmed, false, counters.join())
    assert.match(outcome.reasonCode ?? '', /oob_external_blind_webhook_only/)
    assert.ok(counters.some(c => c.startsWith('coding_prove.auto_armer.oob_escalation.json.')))
  })
})
