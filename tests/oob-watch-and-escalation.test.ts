/**
 * Rung 1 (< 5s, `$0`): the host's control watch and its co-hosted escalation ladder.
 *
 *   - `pendingControlWatchMs` asks for the kernel's full grace past the probe's first HTTP callback when the broker
 *     served an internal hit or a 3xx hop, and the drain never waits past its registered window.
 *   - Through the real broker, prove host and kernel, that wait turns a blind internal hit on attested disjoint bases
 *     into `internal_service_boundary`; the same target that never fetches stays rejected.
 *   - A round with no inert control asks for no grace: the brokered control and probe re-run keep the drain window, so an
 *     echoed internal body still confirms by readback.
 *   - On a co-hosted private base the host never sends an `internal` rung: no round's drain window could credit it.
 *   - The inert control is brokered only after the kernel said `oob_control_missing`.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import { ok } from '../src/server/core/fx/result.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../src/server/run-safety-budgets.ts'
import '../src/server/storage/oob-relay.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  bindBrokerOobCustody,
  planOobEscalation,
} from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  attestOobRoundWithHostArms,
  type OobHostArmPort,
} from '../src/server/verify/coding-prove/oob/host-arms.ts'
import type { ProveOobRoundAttestation } from '../src/server/verify/coding-prove/oob/round-attestation.ts'
import {
  drainOobRound,
  openOobDrainWindow,
  PROVE_OOB_DRAIN_MS,
  PROVE_OOB_DRAIN_WINDOW,
} from '../src/server/verify/coding-prove/oob/round-drain.ts'
import { pendingControlWatchMs } from '../src/server/verify/coding-prove/oob/trigger-lineage.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
  type InternalSentinelPort,
  type ProveOobMint,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { valueOf } from './helpers/result-arms.ts'

const GRACE_MS = OOB_CUSTODY_GRACE_DEFAULT_MS
const COHOSTED = 'cohosted_private_internal'
const BOUND: InternalSentinelPort = {
  kind: 'bound',
  address: '127.0.0.1',
  addressClass: 'loopback',
  tls: false,
  source: 'dedicated_private',
}

/** A settled first-order round: probe sent at `t0`, called back `latencyMs` later, watched for `watchedMs`. */
function settled(a: {
  readonly receiptKinds: readonly string[]
  readonly t0?: number
  readonly latencyMs?: number
  readonly watchedMs: number
  readonly protocol?: string
  readonly control?: 'sent' | 'missing'
}) {
  const t0 = a.t0 ?? 1_000_000
  const hitMs = t0 + (a.latencyMs ?? 10)
  const protocol = a.protocol ?? 'http'
  const input = {
    probe: {
      ...{ startedAtMs: t0, endedAtMs: hitMs, observedUntilMs: t0 + a.watchedMs },
      oobHits: [
        { protocol, hmacVerified: true, receivedAtMs: hitMs + 500 },
        { protocol, hmacVerified: true, receivedAtMs: hitMs },
      ],
    },
    inertControl:
      a.control === 'missing'
        ? null
        : {
            startedAtMs: t0 - 20,
            endedAtMs: t0 - 10,
            observedUntilMs: t0 + a.watchedMs,
            oobHits: [],
          },
    ...(a.receiptKinds.length > 0
      ? { boundary: { imdsReceipts: a.receiptKinds.map(receiptKind => ({ receiptKind })) } }
      : {}),
  } as unknown as OobCustodyInput
  return { input, lineage: { kind: 'first_order' } } as const
}

async function startedBroker(
  t: TestContext,
  listener: Parameters<CanaryBroker['startListener']>[0],
  now: () => number = Date.now,
): Promise<CanaryBroker> {
  const broker = new CanaryBroker({ now })
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  await broker.startListener(listener)
  return broker
}

describe('pendingControlWatchMs: the grace an internal or redirect receipt needs', () => {
  for (const kind of ['internal_hit', 'redirect_served'])
    it(`${kind}: waits for first HTTP callback + grace - watched, then nothing`, () => {
      const wait = pendingControlWatchMs(settled({ receiptKinds: [kind], watchedMs: 1_000 }))
      assert.equal(wait, 10 + GRACE_MS - 1_000)
      const covered = settled({ receiptKinds: [kind], watchedMs: 10 + GRACE_MS })
      assert.equal(pendingControlWatchMs(covered), null)
    })

  it('asks for nothing more on an external-only, IMDS or raw TCP round', () => {
    for (const receiptKinds of [[], ['imds_hit'], ['readback_served']])
      assert.equal(pendingControlWatchMs(settled({ receiptKinds, watchedMs: 1_000 })), null)
    const tcp = settled({ receiptKinds: ['internal_hit'], watchedMs: 1_000, protocol: 'tcp' })
    assert.equal(pendingControlWatchMs(tcp), null)
  })

  it('asks for no grace without an inert control, only for the latency coverage', () => {
    for (const kind of ['internal_hit', 'redirect_served']) {
      const round = { receiptKinds: [kind], latencyMs: 400, control: 'missing' } as const
      assert.equal(pendingControlWatchMs(settled({ ...round, watchedMs: 500 })), 300)
      assert.equal(pendingControlWatchMs(settled({ ...round, watchedMs: 1_000 })), null)
    }
  })

  it('asks for the latency coverage first, so a grace past the window never costs it', () => {
    const short = settled({ receiptKinds: ['internal_hit'], latencyMs: 400, watchedMs: 500 })
    assert.equal(pendingControlWatchMs(short), 300)
  })

  it('the drain reports a grace its registered window cannot cover and does not wait for it', async t => {
    // The await spends 50ms of the window before the settlement asks for its grace (an escalation rung's position).
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(50)
    const broker = await startedBroker(t, { host: '127.0.0.1', port: 0 })
    const port = bindBrokerOobCustody(broker, 't1-oob-cap', undefined, OOB_DIRECT_TARGET)
    if (port.kind !== 'bound') assert.fail('the broker port is bound')
    const mint = valueOf(port.mintOobCallback('live', SECRET_READBACK_REPLY))
    const drain = openOobDrainWindow(new AbortController().signal)
    const startedAt = Date.now()
    let settles = 0
    const out = await drainOobRound({
      ...{ port, drain, armMints: [mint], probeOrigin: 'http://127.0.0.1:1' },
      capture: () => ({ kind: 'captured', watch: { callbacks: [] } }),
      settle: {
        run: () => (settles++, settled({ receiptKinds: ['internal_hit'], watchedMs: 20 })),
        pendingMs: pendingControlWatchMs,
      },
    })
    assert.equal(settles, 1)
    assert.ok(Date.now() - startedAt < PROVE_OOB_DRAIN_MS / 2)
    assert.equal(out.kind, 'drained')
    if (out.kind === 'drained') assert.equal(out.controlWatchShortfallMs, GRACE_MS - 10)
  })
})

/**
 * The broker and the sends stamp the round this long ago while the collector reads the real clock: the round closes this
 * long after its callback, so the drain's real remaining wait is about half a second.
 */
const ROUND_AGE_MS = GRACE_MS - 500
const roundNow = (): number => Date.now() - ROUND_AGE_MS

function recordedSend(
  factLog: HostFactLog,
  runId: string,
  now: () => number,
): CodingProveHostOptions['send'] {
  let seq = 0
  return async (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
    const url = new URL(req.url)
    // Real hops never share a millisecond: the kernel reads an equal stamp as no order.
    await new Promise(resolve => setTimeout(resolve, 3))
    const startedAt = now()
    const { method, headers = {}, body: sent } = req
    const res = await fetch(url, { method, headers, body: sent ?? null, signal })
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const exchangeId = `${runId}:x${++seq}`
    const wire = {
      ...{ origin: url.origin, method: method.toUpperCase(), headers: { ...headers } },
      ...{ pathAndQuery: `${url.pathname}${url.search}`, body: sent },
    }
    const reply = {
      ...{ ...wire, status: res.status, reqHeaders: wire.headers, respHeaders, body },
      ...{ bodyPreview: body, bodyTruncated: false, durationMs: now() - startedAt },
    }
    factLog.recordBrokerExchange(exchangeId, wire as never, reply as never, {
      ...{ actorTenant: persona === 'anonymous' ? null : 't-a', startedAt },
      actorPrivilege: persona === 'anonymous' ? null : 'member',
    })
    const out = { ...respHeaders, 'x-kovo-exchange-id': exchangeId }
    return { status: res.status, headers: out, body }
  }
}

/** One `/hook` round of `script` through the real broker, prove host and kernel; `reply` is the target's handler. */
async function proveHook(
  t: TestContext,
  a: {
    readonly runId: string
    readonly broker: CanaryBroker
    readonly now: () => number
    readonly reply: (url: string) => Promise<{ readonly status: number; readonly body: string }>
    readonly script: string
  },
) {
  const { runId, broker } = a
  const target = createServer((req, res) => {
    void (async () => {
      let raw = ''
      for await (const chunk of req) raw += String(chunk)
      await new Promise(resolve => setTimeout(resolve, 3))
      const { status, body } = await a.reply((JSON.parse(raw) as { url: string }).url)
      res.writeHead(status, { 'content-type': 'application/json' }).end(body)
    })()
  })
  await new Promise<void>(resolve => target.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    target.closeAllConnections()
    target.close()
  })
  const targetOrigin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  const factLog = createProveHostFactLog()
  const recording = bindRecordedEvidence(factLog, recordedSend(factLog, runId, a.now))
  const counters: string[] = []
  const host = createCodingProveHost({
    ...{ runId, targetOrigin, send: recording.send, kernel: createProveHostKernel() },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    ...proveHostTestPorts(recording.evidence),
    oobCustody: bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET),
    onCounter: name => counters.push(name),
  })
  const outcome = await host.runProofScript({ oracle: 'oob_custody', script: a.script })
  return { outcome, counters, events: JSON.stringify(factLog.listOobEvents()) }
}

const pairedScript = (liveMint: string): string => `
    const send = url => kovo.user('alice').fetch('/hook', { method: 'POST', json: { url } })
    await kovo.control(() => send(kovo.mint('oobCanary', { carrier: 'inert' })))
    await kovo.probe(() => send(${liveMint}))
  `

const fetchText = async (url: string): Promise<string> =>
  (await fetch(url, { signal: AbortSignal.timeout(2_000) })).text()

/** A broker whose public external base and private internal base the host attests disjoint. */
async function disjointBroker(t: TestContext, now: () => number): Promise<CanaryBroker> {
  const listener = {
    ...{ host: '127.0.0.1', port: 0, publicBaseUrl: 'http://198.18.0.7:8080' },
    imds: { host: '127.0.0.1', port: 0 },
  }
  const broker = await startedBroker(t, listener, now)
  assert.deepEqual(broker.addressClass(), { externalIsPrivate: false, internalIsPrivate: true })
  return broker
}

async function proveBlindInternal(t: TestContext, runId: string, fetches: boolean) {
  const broker = await disjointBroker(t, roundNow)
  return proveHook(t, {
    ...{ runId, broker, now: roundNow },
    reply: async url => {
      if (fetches && url.startsWith('http://')) await fetchText(url)
      return { status: 202, body: '{"queued":true}' }
    },
    script: pairedScript("kovo.mint('oobCanary', { carrier: 'internal' })"),
  })
}

describe('a blind internal hit through the real broker, prove host and kernel', () => {
  it('confirms once the drain watched the control for the grace; the silent twin rejects (0 FP)', async t => {
    const hit = await proveBlindInternal(t, 't1-oob-blind', true)
    assert.equal(hit.outcome.confirmed, true, `${hit.outcome.reasonCode}: ${hit.outcome.hint}`)
    assert.match(hit.events, /"tier":"internal_service_boundary"/)
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const clean = await proveBlindInternal(t, 't1-oob-clean', false)
    assert.equal(clean.outcome.confirmed, false)
    assert.equal(clean.outcome.reasonCode, 'oob_no_connection_hit')
    assert.equal(clean.events, '[]')
  })
})

describe('an internal probe sent without an inert control', () => {
  // Real clocks: a first settlement that waited for the grace would leave the re-run no window for its latency coverage.
  const prove = async (t: TestContext, runId: string, echoes: boolean) =>
    proveHook(t, {
      ...{ runId, broker: await disjointBroker(t, Date.now), now: Date.now },
      reply: async url => {
        await new Promise(resolve => setTimeout(resolve, 300))
        const fetched = echoes && url.startsWith('http://') ? await fetchText(url) : null
        return { status: 202, body: JSON.stringify({ fetched }) }
      },
      script: `
        const send = url => kovo.user('alice').fetch('/hook', { method: 'POST', json: { url } })
        await kovo.probe(() => send(kovo.mint('oobCanary', { carrier: 'internal' })))
      `,
    })

  it('the brokered control and re-run confirm the echoed body; the silent twin rejects (0 FP)', async t => {
    const hit = await prove(t, 't1-oob-echo', true)
    assert.equal(hit.outcome.confirmed, true, `${hit.outcome.reasonCode}: ${hit.outcome.hint}`)
    assert.match(hit.events, /"tier":"response_secret_readback"/)
    assert.ok(hit.counters.includes('coding_prove.oob.inert_control_brokered'), hit.counters.join())
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const clean = await prove(t, 't1-oob-echo-clean', false)
    assert.equal(clean.outcome.confirmed, false)
    assert.equal(clean.events, '[]')
  })
})

const rejected = (reasonCode: string): ProveOobRoundAttestation => ({
  ...{ kind: 'rejected', reasonCode, hint: 'k.' },
  witness: { kind: 'host_gate' },
})

/** One recorded `/fetch` exchange carrying `body`. */
const exchange = (exchangeId: string, body: string): RecordedProveExchange => ({
  ...{ exchangeId, seq: 0, origin: 'https://app-a.example', method: 'POST', path: '/fetch' },
  ...{ pathAndQuery: '/fetch', query: {}, rawRequestUrl: '/fetch', status: 202 },
  ...{ rawRequestHeaders: {}, rawRequestBody: body, requestHeaders: {}, requestBody: body },
  ...{ requestJson: null, responseHeaders: {}, responseBody: '', responseJson: null },
  ...{ actorPersona: 'alice', actorTenant: 't-a', actorRole: 'member' },
  ...{ credentialFingerprint: null, usedHandles: [] },
})

/** A co-hosted round whose script sent one live probe; `log` is the order of host sends and kernel settlements. */
function cohostedRound(verdicts: ProveOobRoundAttestation[]) {
  const mintOf = (carrier: ProveOobMint['carrier'], n: number): ProveOobMint => {
    const token = `tok${n}`
    return { token, carrier, value: `http://broker.test/${carrier}/${token}` }
  }
  const mints = [mintOf('live', 0)]
  const xs = [exchange('p', JSON.stringify({ url: mints[0]!.value }))]
  const log: string[] = []
  const port: OobHostArmPort = {
    internalSentinel: () => BOUND,
    addressClass: () => ({ externalIsPrivate: null, internalIsPrivate: true }),
    exchanges: () => xs,
    mints: () => mints,
    handleOf: () => null,
    mint: carrier => {
      const m = mintOf(carrier, mints.length)
      mints.push(m)
      return ok(m)
    },
    dispatch: async (_persona, req) => {
      const sent = exchange(`h${xs.length}`, req.body ?? '')
      xs.push(sent)
      log.push(`send:${mints.find(m => req.body?.includes(m.token))?.carrier}`)
      return sent
    },
    attest: async rung => {
      log.push(`attest:${rung.kind === 'minted' ? rung.mint.carrier : rung.kind}`)
      return verdicts.shift() ?? assert.fail('unexpected attest')
    },
    sinkPersonasOf: () => [],
    onCounter: () => {},
  }
  return { port, log }
}

describe('co-hosted escalation', () => {
  it('plans no internal rung on a co-hosted private base', () => {
    assert.deepEqual(planOobEscalation('live', BOUND, COHOSTED), {
      kind: 'ladder',
      steps: ['json', 'redirect', 'imds'],
    })
  })

  // The kernel credits a refused direct-internal twin only once it was watched for the grace past its own end. A twin
  // the host sends after round close ends after the drain window's anchor, so that one window never covers it.
  for (const { shape, echoes, redirectCode } of [
    { shape: 'blind', echoes: false, redirectCode: 'oob_internal_control_overlap' },
    { shape: 'full-read', echoes: true, redirectCode: 'oob_redirect_direct_internal_unrefused' },
  ])
    it(`sends a ${shape} redirect follower no direct internal URL (real broker, host and kernel)`, async t => {
      using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)
      const publicBaseUrl = 'http://198.18.0.10:8080'
      const broker = await startedBroker(t, { host: '127.0.0.1', port: 0, publicBaseUrl })
      assert.deepEqual(broker.addressClass(), { externalIsPrivate: null, internalIsPrivate: true })
      const relay = broker.listenerInfo().localBaseUrl ?? assert.fail('the broker listens')
      const refused: string[] = []
      const { outcome, counters } = await proveHook(t, {
        ...{ runId: `t1-oob-cohosted-${shape}`, broker, now: Date.now },
        reply: async url => {
          if (!url.startsWith('http://')) return { status: 202, body: '{"queued":true}' }
          if (!url.startsWith(publicBaseUrl)) {
            refused.push(url)
            return { status: 403, body: '{"error":"private address"}' }
          }
          // The public base relays to the loopback listener; a 3xx from there is followed without a second check.
          const res = await fetch(url.replace(publicBaseUrl, relay), {
            signal: AbortSignal.timeout(2_000),
          })
          const body = await res.text()
          const fetched = echoes && res.redirected ? body : null
          return { status: 202, body: JSON.stringify({ queued: true, fetched }) }
        },
        script: pairedScript("kovo.mint('oobCanary')"),
      })
      const rung = 'coding_prove.auto_armer.oob_escalation'
      assert.equal(outcome.confirmed, false)
      assert.ok(counters.includes(`${rung}.redirect.${redirectCode}`), counters.join())
      assert.equal(refused.length, 1, 'only the metadata rung addresses a private URL')
      assert.match(refused[0]!, /\/latest\/meta-data\//)
      const sent = counters.filter(c => c === `${rung}_sent`)
      assert.equal(sent.length, 3, 'json, redirect, imds')
    })
})

describe('the inert control stays reactive', () => {
  it('no control is sent before the first settlement, nor after one that did not ask for it', async () => {
    const other = rejected('oob_no_connection_hit')
    const f = cohostedRound([other])
    assert.deepEqual(await attestOobRoundWithHostArms(f.port), other)
    assert.deepEqual(f.log, ['attest:script'])
  })

  it('oob_control_missing brokers it: the control, then the probe again, then one settlement', async () => {
    const f = cohostedRound([rejected('oob_control_missing'), rejected('oob_no_connection_hit')])
    await attestOobRoundWithHostArms(f.port)
    assert.deepEqual(f.log, ['attest:script', 'send:inert', 'send:live', 'attest:live'])
  })
})
