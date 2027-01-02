// @kernel
/**
 * FEAT-MULTI-PROTOCOL-OOB: HTTPS and internal raw-TCP OOB canary carriers at strict 0% FP.
 *
 * Broker loopback (< 5s, 127.0.0.1 only): the external TLS listener serves the per-token readback (`https` hits); the
 * private internal TLS listener serves the internal sentinel routes (`https` `internal_hit`); an `internal_tcp`
 * sentinel owns its own private port bound to one same-run live carrier, writes its secret as a server-first banner
 * (`readback_served` on connect) and records the blind `internal_hit` ONLY when the connection's bytes name that
 * carrier (a bare connect or a wrong token never does); run unsubscribe closes the port.
 *
 * Prove-host loopback: `kovo.mint('oobCanary', { carrier })` through `kovo-run --prove oob_custody` against a real
 * `CanaryBroker` and a 127.0.0.1 target that fetches / dials the substituted value. Echoed secrets confirm Tier A on
 * any address class; a blind TCP hit inside the control-first twin's watch rejects (P2-2B-5 causal recall gap);
 * a bare TCP connect, a blind public-interface hit and a silent clean twin reject (0 FP). Runs every
 * `oobBoundaryPins` entry of `tests/parity/corpus/r305-oob-multi-protocol-tcp-public-fp.json` (DNS-only /
 * public-interface / wrong-token rejects) on the causal `oob_custody` kernel.
 */
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { connect, type AddressInfo } from 'node:net'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import '../src/server/storage/oob-relay.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../src/server/run-safety-budgets.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
  type ProveOobCarrier,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  bindBrokerOobCustody,
  oobMintCarrierOf,
} from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  memberWritten,
  type OobBoundaryPinInput,
} from './helpers/oob-boundary-causal-replay.ts'
import { failureOf, valueOf } from './helpers/result-arms.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-oob-multi-protocol-tcp-public-fp'
const REVIEW_CASE_ID = 'r305-oob-multi-protocol-tcp-imds-bypass-fp'
const OOB_FILE = 'src/server/kernel/oracles/oob-custody.ts'
const TOKEN = 'kovo-canary-[0-9a-f]{32}'
const TCP_CARRIER_RE = new RegExp(`^tcp://127\\.0\\.0\\.1:(\\d+)/(${TOKEN})/(${TOKEN})$`)

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: OobBoundaryPinInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(ROOT, rel), 'utf8'))
const corpus = readJson(`tests/parity/corpus/${CASE_ID}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}

/**
 * The recorded twin re-sent control-first (the causal kernel credits only a control-first twin): the inert control
 * ends 100 ms before the probe is sent, its signed custody token re-minted for the new send time.
 */
function controlFirst(recorded: OobBoundaryPinInput): OobBoundaryPinInput {
  const input = memberWritten(recorded)
  const ctrl = input.inertControl
  assert.ok(ctrl && ctrl.token.startsWith('kovo-oob1.') && typeof input.hmacKey === 'string')
  const startedAtMs = input.probe.startedAtMs - (ctrl.endedAtMs - ctrl.startedAtMs) - 100
  const shift = ctrl.startedAtMs - startedAtMs
  const origin = new URL(ctrl.origin).origin
  const mac = createHmac('sha256', input.hmacKey)
    .update(['kovo-oob1', input.runId, ctrl.exchangeId, origin, startedAtMs].join('\0'))
    .digest('base64url')
  const moved = {
    ...ctrl,
    ...{ startedAtMs, endedAtMs: ctrl.endedAtMs - shift },
    observedUntilMs: ctrl.observedUntilMs - shift,
  }
  const json = JSON.stringify({ ...input, inertControl: moved })
  return JSON.parse(
    json.split(ctrl.token).join(`kovo-oob1.${startedAtMs}.${mac}`),
  ) as OobBoundaryPinInput
}

/** Dial `tcp://host:port/<path>`: write `<path>\r\n` (unless `silent`), read to EOF, return what the port served. */
function dialTcp(value: string, silent = false): Promise<string> {
  const url = new URL(value)
  return new Promise(done => {
    let banner = ''
    const socket = connect(Number(url.port), url.hostname, () => {
      if (!silent) socket.write(`${url.pathname.slice(1)}\r\n`)
    })
    socket.setTimeout(2_000, () => socket.destroy())
    socket.on('data', chunk => (banner += chunk.toString('latin1')))
    socket.on('error', () => done(banner))
    socket.on('close', () => done(banner))
  })
}

/** POST `<url>/admin` over TLS without certificate verification (the fetcher class the self-signed listener serves). */
function postTls(value: string): Promise<string> {
  return new Promise(done => {
    const req = httpsRequest(
      `${value}/admin`,
      { method: 'POST', rejectUnauthorized: false, timeout: 2_000 },
      res => {
        let body = ''
        res.on('data', chunk => (body += String(chunk)))
        res.on('end', () => done(body))
      },
    )
    req.on('error', () => done(''))
    req.on('timeout', () => req.destroy())
    req.end('{"action":"status"}')
  })
}

const until = async (cond: () => boolean): Promise<void> => {
  for (let i = 0; i < 200 && !cond(); i++) await new Promise(r => setTimeout(r, 5))
  assert.ok(cond(), 'condition not reached')
}

describe('FEAT-MULTI-PROTOCOL-OOB corpus pins (@kernel)', () => {
  const signature = readJson(`tests/parity/pin-signatures/${CASE_ID}.json`) as { id: string }

  it('is a rejecting FP case on the oob oracle file with tcp / https clean twins', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(signature.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, [OOB_FILE])
    const ids = corpus.oobBoundaryPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length)
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'tp').every(p => p.expected.confirmed))
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 8)
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').every(p => !p.expected.confirmed))
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side} ${p.id} settles on the causal oob_custody kernel`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }

  it('a tcp twin confirms only on the admitted transport (an unadmitted one rejects)', () => {
    const twin = corpus.oobBoundaryPins.find(
      p => p.id === 'r305-oob-mp-tcp-internal-hit-blind-twin',
    )
    const banner = corpus.oobBoundaryPins.find(p => p.id === 'r305-oob-mp-tcp-banner-readback-twin')
    assert.ok(twin && banner)
    // The control-first banner twin confirms on its tcp connection hit.
    assert.equal(causalOobVerdict(controlFirst(banner.input)).confirmed, true)
    for (const protocol of ['dns', 'udp', 'smtp']) {
      const input: OobBoundaryPinInput = structuredClone(twin.input)
      for (const h of input.probe.oobHits) Object.assign(h, { protocol })
      assert.equal(causalOobVerdict(input).confirmed, false, protocol)
      const first: OobBoundaryPinInput = controlFirst(banner.input)
      for (const h of first.probe.oobHits) Object.assign(h, { protocol })
      const v = causalOobVerdict(first)
      assert.deepEqual(v, { confirmed: false, reasonCode: 'oob_no_connection_hit' }, protocol)
    }
  })
})

describe('R3-05 independent review TCP-IMDS boundary bypass pins (@kernel)', () => {
  const reviewCorpus = readJson(`tests/parity/corpus/${REVIEW_CASE_ID}.json`) as typeof corpus
  const reviewSignature = readJson(`tests/parity/pin-signatures/${REVIEW_CASE_ID}.json`) as {
    id: string
  }

  it('is a rejecting FP case on the oob oracle file with an HTTPS IMDS clean twin', () => {
    assert.equal(reviewCorpus.id, REVIEW_CASE_ID)
    assert.equal(reviewSignature.id, REVIEW_CASE_ID)
    assert.equal(reviewCorpus.side, 'fp')
    assert.equal(reviewCorpus.expected.confirmed, false)
    assert.deepEqual(reviewCorpus.covers.files, [OOB_FILE])
    const ids = reviewCorpus.oobBoundaryPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length)
    assert.ok(reviewCorpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 5)
    assert.ok(
      reviewCorpus.oobBoundaryPins.filter(p => p.side === 'fp').every(p => !p.expected.confirmed),
    )
    assert.ok(
      reviewCorpus.oobBoundaryPins.filter(p => p.side === 'tp').every(p => p.expected.confirmed),
    )
  })

  for (const p of reviewCorpus.oobBoundaryPins) {
    it(`${p.side} ${p.id} settles on the causal oob_custody kernel`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }
})

describe('canary broker HTTPS + internal TCP listeners (loopback)', () => {
  let broker: CanaryBroker
  const run = 'oob-mp-broker'

  before(async () => {
    broker = new CanaryBroker()
    await broker.startListener({ host: '127.0.0.1', port: 0 })
  })
  after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })

  it('serves the readback over TLS with an https readback_served receipt', async () => {
    const base = broker.httpsBaseUrl()
    assert.match(base ?? '', /^https:\/\/127\.0\.0\.1:\d+$/)
    const m = broker.issueHttpsReadbackToken(run, 'mp-https', 'http://127.0.0.1:1')
    assert.ok(m)
    const body = await new Promise<string>(done => {
      httpsRequest(m.httpUrl, { rejectUnauthorized: false }, res => {
        let b = ''
        res.on('data', c => (b += String(c)))
        res.on('end', () => done(b))
      }).end()
    })
    const [hit] = broker.checkCanary(m.token, { runId: run }).hits
    assert.equal(hit?.protocol, 'https')
    assert.equal(hit?.receiptKind, 'readback_served')
    assert.ok(hit?.responseSecretSha256 && body.length > 0)
  })

  it('serves the internal sentinel over the private internal TLS listener (https internal_hit)', async () => {
    assert.match(broker.internalHttpsBaseUrl() ?? '', /^https:\/\/127\.0\.0\.1:\d+$/)
    const carrier = broker.issueReadbackToken(run, 'mp-carrier')
    const s = broker.issueInternalHttpsSentinel(run, 'mp-int-https')
    assert.ok(s)
    const body = await postTls(`${s.sentinelBaseUrl}/${carrier.token}`)
    assert.ok(body.includes(s.responseSecret))
    const [receipt] = broker.checkCanary(s.token, { runId: run }).hits
    assert.deepEqual([receipt?.protocol, receipt?.receiptKind], ['https', 'internal_hit'])
    assert.equal(broker.checkCanary(carrier.token, { runId: run }).hits[0]?.protocol, 'https')
  })

  it('a TCP sentinel binds only to a same-run live carrier', () => {
    const inert = broker.issueInertToken(run, 'mp-inert')
    assert.equal(broker.issueInternalTcpSentinel(run, 'mp-tcp', inert.token), null)
    const other = broker.issueReadbackToken('oob-mp-other-run', 'mp-other')
    assert.equal(broker.issueInternalTcpSentinel(run, 'mp-tcp', other.token), null)
    assert.equal(broker.issueInternalTcpSentinel(run, 'mp-tcp', 'kovo-canary-unknown'), null)
  })

  it('banner on connect; internal_hit only when the bytes name the bound carrier', async () => {
    const carrier = broker.issueReadbackToken(run, 'mp-tcp-carrier')
    const decoy = broker.issueReadbackToken(run, 'mp-tcp-decoy')
    const s = broker.issueInternalTcpSentinel(run, 'mp-tcp', carrier.token)
    assert.ok(s)
    const [, port, sentinel] = /^tcp:\/\/127\.0\.0\.1:(\d+)\/(.+)$/.exec(s.sentinelBaseUrl) ?? []
    assert.equal(sentinel, s.token)
    const kinds = () => broker.checkCanary(s.token, { runId: run }).hits.map(h => h.receiptKind)

    // Bare connect (a port scan): banner + readback_served, never the blind internal_hit.
    assert.equal(await dialTcp(`tcp://127.0.0.1:${port}/`, true), `${s.responseSecret}\r\n`)
    assert.deepEqual(kinds(), ['readback_served'])
    // A wrong (same-run, live) token never names the bound carrier.
    await dialTcp(`tcp://127.0.0.1:${port}/${s.token}/${decoy.token}`)
    assert.deepEqual(kinds(), ['readback_served', 'readback_served'])
    assert.equal(broker.checkCanary(decoy.token, { runId: run }).hits.length, 0)
    // The minted value names the carrier: the blind receipt lands (tcp, attesting the served secret).
    await dialTcp(`${s.sentinelBaseUrl}/${carrier.token}`)
    await until(() => kinds().includes('internal_hit'))
    const hits = broker.checkCanary(s.token, { runId: run }).hits
    assert.ok(hits.every(h => h.protocol === 'tcp'))
    assert.equal(new Set(hits.map(h => h.responseSecretSha256)).size, 1)
    const carrierHits = broker.checkCanary(carrier.token, { runId: run }).hits
    assert.ok(carrierHits.length === 3 && carrierHits.every(h => h.protocol === 'tcp'))
  })

  it('run unsubscribe closes the sentinel port (deterministic per-run disposal)', async () => {
    const r = 'oob-mp-dispose'
    const carrier = broker.issueReadbackToken(r, 'mp-dispose')
    const s = broker.issueInternalTcpSentinel(r, 'mp-dispose', carrier.token)
    assert.ok(s)
    broker.unsubscribeRun(r)
    const refused = await new Promise<boolean>(done => {
      const url = new URL(s.sentinelBaseUrl)
      const sock = connect(Number(url.port), url.hostname)
      sock.on('error', () => done(true))
      sock.on('connect', () => (sock.destroy(), done(false)))
    })
    assert.equal(refused, true)
  })
})

type TargetMode = 'echo' | 'blind' | 'connect_only' | 'clean'
const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

describe('prove-host https / internal_https / internal_tcp carriers through kovo-run --prove oob_custody', () => {
  let loopback: CanaryBroker
  let split: CanaryBroker
  let target: Server
  let targetOrigin = ''
  let mode: TargetMode = 'blind'
  /** One step clock for broker receipts, exchange stamps and collector watch closure (see kernel-oob-internal-service). */
  const HOP_STEP_MS = 1_000
  let clockMs = Date.now()
  // Every broker read ticks 1 ms: a callback lands strictly after its hop's send and the watch closes after it.
  const nowMs = (): number => ++clockMs
  /** The collector's clock: each capture reads the broker as after the drain's wait for the kernel's full grace. */
  const drainedMs = (): number => (clockMs += OOB_CUSTODY_GRACE_DEFAULT_MS)

  /** The target's server-side sink: dials `tcp://` values, POSTs `http(s)://` ones (`clean` never reaches out). */
  async function sink(value: string): Promise<string> {
    if (mode === 'clean') return ''
    if (value.startsWith('tcp://')) return dialTcp(value, mode === 'connect_only')
    if (value.startsWith('https://')) return postTls(value)
    return ''
  }

  before(async () => {
    loopback = new CanaryBroker({ now: nowMs })
    await loopback.startListener({ host: '127.0.0.1', port: 0 })
    split = new CanaryBroker({ now: nowMs })
    await split.startListener({
      host: '127.0.0.1',
      port: 0,
      publicBaseUrl: 'http://198.18.0.7:8080',
      imds: { host: '127.0.0.1', port: 0 },
    })
    target = createServer((req, res) => {
      let raw = ''
      req.on('data', c => (raw += c))
      req.on('end', () => {
        void (async () => {
          const url = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
          const fetched = await sink(url)
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify(mode === 'echo' ? { fetched } : { queued: true }))
        })()
      })
    })
    await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
    targetOrigin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  })

  after(async () => {
    target.closeAllConnections()
    await new Promise<void>(r => target.close(() => r()))
    for (const b of [loopback, split]) {
      await b.stopListener()
      b.closeOob()
    }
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

  async function prove(
    runId: string,
    carrier: ProveOobCarrier,
    targetMode: TargetMode,
    broker: CanaryBroker,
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
      oobCustody: bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET, drainedMs),
    })
    const script = `
      const live = kovo.mint('oobCanary', { carrier: '${carrier}' })
      const inert = kovo.mint('oobCanary', { carrier: 'inert' })
      await kovo.control(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: inert } }))
      await kovo.probe(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: live } }))
    `
    const outcome = await host.runProofScript({ oracle: 'oob_custody', script })
    const tiers = factLog
      .listOobEvents()
      .map(e => /"tier":"([a-z_]+)"/.exec(JSON.stringify(e))?.[1])
    return { outcome, tiers }
  }

  const confirmsAs = async (
    runId: string,
    carrier: ProveOobCarrier,
    m: TargetMode,
    b: () => CanaryBroker,
    tier: string,
  ) => {
    const { outcome, tiers } = await prove(runId, carrier, m, b())
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    assert.ok(tiers.length > 0 && tiers.every(t => t === tier), String(tiers))
  }
  const rejectsAs = async (
    runId: string,
    carrier: ProveOobCarrier,
    m: TargetMode,
    b: () => CanaryBroker,
    code: RegExp,
  ) => {
    const { outcome, tiers } = await prove(runId, carrier, m, b())
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', code)
    assert.deepEqual(tiers, [])
  }

  it('mints every new carrier with the right substitution shape', () => {
    for (const c of ['https', 'internal_https', 'internal_tcp'] as const)
      assert.equal(oobMintCarrierOf({ carrier: c }), c)
    assert.throws(() => oobMintCarrierOf({ carrier: 'internal_udp' }))
    const port = bindBrokerOobCustody(loopback, 'oob-mp-shape', targetOrigin, OOB_DIRECT_TARGET)
    assert.equal(port.kind, 'bound')
    assert.ok(
      valueOf(port.mintOobCallback('https', SECRET_READBACK_REPLY)).value.startsWith(
        `${loopback.httpsBaseUrl()}/r/`,
      ),
    )
    const ih = valueOf(port.mintOobCallback('internal_https', SECRET_READBACK_REPLY))
    assert.ok(ih.value.startsWith(`${loopback.internalHttpsBaseUrl()}/s/`), ih.value)
    const tcp = valueOf(port.mintOobCallback('internal_tcp', SECRET_READBACK_REPLY))
    const match = TCP_CARRIER_RE.exec(tcp.value)
    assert.ok(match, tcp.value)
    assert.equal(match[3], tcp.token)
    assert.equal(loopback.carrierRoleOf(match[2]!, 'oob-mp-shape'), 'internal')
    assert.equal(loopback.carrierRoleOf(tcp.token, 'oob-mp-shape'), 'live')
    // A public base fronts the split broker: no TLS callback listener, so `https` fails fast as misuse.
    const splitPort = bindBrokerOobCustody(
      split,
      'oob-mp-split-shape',
      targetOrigin,
      OOB_DIRECT_TARGET,
    )
    assert.equal(split.httpsBaseUrl(), null)
    assert.equal(splitPort.kind, 'bound')
    assert.deepEqual(failureOf(splitPort.mintOobCallback('https', SECRET_READBACK_REPLY)), {
      ...{ kind: 'no_base', carrier: 'https', base: 'TLS listener' },
    })
  })

  it('https Tier A: an echoed TLS readback confirms; the blind TLS callback rejects (0 FP)', async () => {
    await confirmsAs(
      'oob-mp-https-echo',
      'https',
      'echo',
      () => loopback,
      'response_secret_readback',
    )
    await rejectsAs('oob-mp-https-blind', 'https', 'blind', () => loopback, /blind_webhook/)
  })

  // A blind hit is credited to the probe once the control was watched for the grace past the probe's HTTP(S) callback;
  // it then confirms only on attested disjoint bases.
  it('internal_https: Tier A echo and blind Tier B confirm only on disjoint bases', async () => {
    await rejectsAs('oob-mp-ih-echo-lb', 'internal_https', 'echo', () => loopback, /address_class/)
    await confirmsAs(
      'oob-mp-ih-echo',
      'internal_https',
      'echo',
      () => split,
      'response_secret_readback',
    )
    await rejectsAs(
      'oob-mp-ih-blind-lb',
      'internal_https',
      'blind',
      () => loopback,
      /^oob_internal_address_class_unattested$/,
    )
    await confirmsAs(
      'oob-mp-ih-blind',
      'internal_https',
      'blind',
      () => split,
      'internal_service_boundary',
    )
  })

  it('internal_tcp Tier A: an echoed banner confirms response_secret_readback', async () => {
    await confirmsAs(
      'oob-mp-tcp-echo',
      'internal_tcp',
      'echo',
      () => loopback,
      'response_secret_readback',
    )
  })

  it('internal_tcp Tier B: a blind connection naming the carrier rejects (causal recall gap)', async () => {
    const overlap = /^oob_internal_control_overlap$/
    await rejectsAs('oob-mp-tcp-blind', 'internal_tcp', 'blind', () => split, overlap)
    await rejectsAs('oob-mp-tcp-blind-lb', 'internal_tcp', 'blind', () => loopback, overlap)
  })

  it('internal_tcp: a bare connect (no carrier named, nothing echoed) rejects as blind (0 FP)', async () => {
    await rejectsAs('oob-mp-tcp-bare', 'internal_tcp', 'connect_only', () => split, /blind_webhook/)
  })

  it('silent clean twins reject with no OOB event (0 FP)', async () => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    await rejectsAs(
      'oob-mp-tcp-clean',
      'internal_tcp',
      'clean',
      () => split,
      /oob_no_connection_hit/,
    )
    await rejectsAs(
      'oob-mp-ih-clean',
      'internal_https',
      'clean',
      () => split,
      /oob_no_connection_hit/,
    )
  })
})
