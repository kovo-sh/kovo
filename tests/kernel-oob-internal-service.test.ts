// @kernel
/**
 * C54 K3-OOB-INT: `oob_custody` consumes the unified internal sentinel `internal_hit` receipt. Tier A confirms an
 * internal-secret readback on any address class; blind Tier B (`internal_service_boundary`) confirms ONLY under
 * host-attested address-class disjointness (external callback base non-private, internal sentinel base private),
 * with every receipt in [probe sent, ended + grace] (same-millisecond tie included) and none in the control watch.
 * Replays every `oobBoundaryPins` entry of `tests/parity/corpus/c54-k3-oob-internal-service-boundary-fp.json` on the
 * causal kernel; a legacy TP twin whose control was sent after the probe rejects with exactly that causal delta.
 *
 * C54 W4 prove-host loopback (< 5s): `kovo.mint('oobCanary', { carrier: 'internal' })` through `kovo-run --prove
 * oob_custody` against a real `CanaryBroker` (dedicated internal listener) and a 127.0.0.1 target that POSTs to
 * `<url>/admin`: an echoed internal secret confirms Tier A on a loopback external base; a blind hit rejects there
 * (`oob_internal_address_class_unattested`) and confirms Tier B only on an attested non-private external base, with
 * a silent clean twin rejecting (0 FP); two runs' brokers keep bare `/latest/` IMDS receipts on their own ports.
 * The causal tier credits a blind Tier B sentinel receipt to the probe once the control-first twin was watched for the
 * grace past the probe's callback: the blind round confirms on disjoint bases and rejects on a co-hosted one.
 * Every kernel timestamp (broker receipts, exchange stamps, collector watch closure) reads ONE injected step clock,
 * so the control-watch vs callback-latency comparison never races wall time on a loaded shard
 * (`oob_control_window_too_short` was a scheduler artifact, not a verdict).
 */
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { oobReceiptBoundaryCode } from '../src/server/kernel/receipts/proof-receipt-10.ts'
import '../src/server/storage/oob-relay.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../src/server/run-safety-budgets.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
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
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  oobBoundaryPinCausalDelta,
  oobBoundaryPinCode,
  settleOobBoundaryPin,
} from './helpers/oob-boundary-causal-replay.ts'
import { valueOf } from './helpers/result-arms.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const OOB_FILE = 'src/server/kernel/oracles/oob-custody.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface BoundaryCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}

const load = (name: string): BoundaryCase =>
  JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', 'corpus', name), 'utf8')) as BoundaryCase
const corpus = load('c54-k3-oob-internal-service-boundary-fp.json')
const legacy = load('r3-05-oob-custody-readback-imds-fp.json')
const pinIn = (c: BoundaryCase, id: string): OobCustodyInput => {
  const p = c.oobBoundaryPins.find(x => x.id === id)
  assert.ok(p, id)
  return structuredClone(p.input)
}
const BLIND_TWIN = 'c54-k3-internal-service-blind-twin'
/**
 * The legacy pin with its inert control re-sequenced control-first (the causal kernel's `TWIN_FIRST`): the control is
 * sent and answered before the probe, its host custody token re-minted at its new send (`kovo-oob1` HMAC binding).
 */
const controlFirst = (i: OobCustodyInput): OobCustodyInput => {
  const c = i.inertControl
  if (!c) return i
  const shift = c.startedAtMs - i.probe.startedAtMs + 2_000
  const startedAtMs = c.startedAtMs - shift
  const iat = String(startedAtMs - 500)
  const bound = ['kovo-oob1', i.runId, c.exchangeId, new URL(c.origin).origin, iat].join('\0')
  const mac = createHmac('sha256', i.hmacKey).update(bound).digest('base64url')
  const token = `kovo-oob1.${iat}.${mac}`
  return { ...i, inertControl: { ...c, token, startedAtMs, endedAtMs: c.endedAtMs - shift } }
}
/** The causal kernel's derived K4 boundary tier of a confirmed settlement, else `null`. */
const tierOf = (i: OobCustodyInput): string | null => {
  const r = settleOobBoundaryPin(i)
  return r.ok && r.evidence.effect === 'oob_callback' ? r.evidence.oobBoundaryTier : null
}
/** A legacy TP shape the causal kernel rejects with exactly its documented causal-contract delta. */
const assertCausalDelta = (i: OobCustodyInput, label = 'causal delta'): void => {
  const delta = oobBoundaryPinCausalDelta(i)
  assert.ok(delta, label)
  assert.equal(oobBoundaryPinCode(i), delta, label)
}

describe('oob_custody internal_service_boundary corpus pins (@kernel)', () => {
  it('is a rejecting FP case on the oob oracle file with both internal clean twins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, [OOB_FILE])
    const tps = corpus.oobBoundaryPins.filter(p => p.side === 'tp').map(p => p.id)
    assert.deepEqual(tps, ['c54-k3-internal-readback-tier-a-twin', BLIND_TWIN])
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 10)
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }

  it('confirmed twins stamp the expected tier', () => {
    const a = controlFirst(pinIn(corpus, 'c54-k3-internal-readback-tier-a-twin'))
    assert.equal(tierOf(a), 'response_secret_readback', causalOobVerdict(a).reasonCode)
    assertCausalDelta(pinIn(corpus, BLIND_TWIN))
  })

  it('blind FP pins differ from the blind twin only in internal receipts / address class', () => {
    const strip = (i: OobCustodyInput): unknown => {
      const {
        imdsReceipts: _r,
        addressClass: _a,
        ...rest
      } = i.boundary ?? {
        probeRequestText: '',
        probeResponseBody: '',
        controlRequestText: '',
        controlResponseBody: '',
      }
      return { ...i, boundary: rest }
    }
    const twin = strip(pinIn(corpus, BLIND_TWIN))
    for (const p of corpus.oobBoundaryPins.filter(x => x.side === 'fp'))
      assert.deepEqual(strip(p.input), twin, p.id)
  })
})

describe('oob_custody internal tier edge guards (@kernel)', () => {
  it('a Tier-A internal readback that is not echoed falls to the address-class gate', () => {
    const input = pinIn(corpus, 'c54-k3-internal-readback-tier-a-twin')
    const b = input.boundary!
    const cohosted = { externalIsPrivate: true, internalIsPrivate: true }
    const quiet = { ...b, probeResponseBody: '{"ok":true}', addressClass: cohosted }
    const unechoed = { ...input, boundary: quiet }
    const cohostedVerdict = causalOobVerdict(controlFirst(unechoed))
    assert.equal(cohostedVerdict.confirmed, false)
    assert.equal(cohostedVerdict.reasonCode, 'oob_internal_address_class_unattested')
    const disjoint = {
      ...unechoed,
      boundary: {
        ...unechoed.boundary,
        addressClass: { externalIsPrivate: false, internalIsPrivate: true },
      },
    }
    assertCausalDelta(disjoint)
  })

  it('legacy imds_hit Tier B needs no address class and now admits the same-millisecond tie', () => {
    const twin = pinIn(legacy, 'k4-tier-b-imds-twin')
    assertCausalDelta(twin)
    const r = twin.boundary!.imdsReceipts![0]!
    const at = (receivedAtMs: number): OobCustodyInput => ({
      ...twin,
      boundary: { ...twin.boundary!, imdsReceipts: [{ ...r, receivedAtMs }] },
    })
    assertCausalDelta(at(twin.probe.startedAtMs))
    const early = causalOobVerdict(controlFirst(at(twin.probe.startedAtMs - 1)))
    assert.equal(early.confirmed, false)
    assert.equal(early.reasonCode, 'oob_imds_control_overlap')
  })

  it('receipt plane accepts the internal_service_boundary tier only on the carrier exchange', () => {
    const tier = 'internal_service_boundary' as const
    const ok = [{ custodyBoundary: { tier, probeExchangeId: 'ex_1' } }]
    assert.equal(oobReceiptBoundaryCode(ok, 'ex_1'), 'ok')
    assert.equal(oobReceiptBoundaryCode(ok, 'ex_2'), 'oob_external_blind_webhook_only')
    const bogus = [{ custodyBoundary: { tier: 'internal_hit' as never, probeExchangeId: 'ex_1' } }]
    assert.equal(oobReceiptBoundaryCode(bogus, 'ex_1'), 'oob_external_blind_webhook_only')
  })
})

describe('oob_custody internal sentinel secret isolation review pins (@kernel)', () => {
  const iso = load('r3-05-oob-custody-internal-shared-secret-fp.json')
  it('is a rejecting FP case on the oob oracle file with clean blind twins', () => {
    assert.equal(iso.side, 'fp')
    assert.equal(iso.expected.confirmed, false)
    assert.deepEqual(iso.covers.files, [OOB_FILE])
    const tps = iso.oobBoundaryPins.filter(p => p.side === 'tp').map(p => p.id)
    assert.deepEqual(tps, [
      'r305-int-iso-tp-blind-disjoint-twin',
      'r305-int-iso-tp-probe-response-only-echo',
    ])
    assert.ok(iso.oobBoundaryPins.filter(p => p.side === 'fp').length >= 5)
  })

  for (const p of iso.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }

  it('a legacy readback_served echo veto still falls through to an independent imds_hit tier', () => {
    assertCausalDelta(pinIn(legacy, 'k4-tier-b-imds-twin'))
  })
})

describe('oob_custody lookalike readback kind review pins (@kernel)', () => {
  const rbk = load('r3-05-oob-custody-lookalike-readback-kind-fp.json')
  it('is a rejecting FP case on the oob oracle file with exact-kind clean twins', () => {
    assert.equal(rbk.side, 'fp')
    assert.equal(rbk.expected.confirmed, false)
    assert.deepEqual(rbk.covers.files, [OOB_FILE])
    const tps = rbk.oobBoundaryPins.filter(p => p.side === 'tp').map(p => p.id)
    assert.deepEqual(tps, ['r305-rbk-tp-readback-served-twin', 'r305-rbk-tp-internal-hit-twin'])
    assert.equal(rbk.oobBoundaryPins.filter(p => p.side === 'fp').length, 7)
  })

  for (const p of rbk.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }

  it('each FP pin confirms the blind tier once its readback is removed', () => {
    for (const p of rbk.oobBoundaryPins.filter(x => x.side === 'fp')) {
      const input = structuredClone(p.input)
      const { readback: _rb, ...rest } = input.boundary!
      assertCausalDelta({ ...input, boundary: rest }, p.id)
    }
  })
})

describe('oob_custody readback shape gate near-miss review pins (@kernel)', () => {
  const sg = load('r3-05-oob-custody-readback-shape-gate-near-miss-fp.json')
  it('is a rejecting FP case on the oob oracle file with exact-kind clean twins', () => {
    assert.equal(sg.side, 'fp')
    assert.equal(sg.expected.confirmed, false)
    assert.deepEqual(sg.covers.files, [OOB_FILE])
    assert.equal(sg.oobBoundaryPins.filter(p => p.side === 'tp').length, 2)
    assert.equal(sg.oobBoundaryPins.filter(p => p.side === 'fp').length, 8)
  })

  for (const p of sg.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }
})

type TargetMode = 'echo' | 'blind' | 'clean'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const
const TOKEN = 'kovo-canary-[0-9a-f]{32}'
const INTERNAL_CARRIER_RE = new RegExp(`^http://127\\.0\\.0\\.1:\\d+/s/(${TOKEN})/(${TOKEN})$`)
const INTERNAL_SCRIPT = `
  const live = kovo.mint('oobCanary', { carrier: 'internal' })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: inert } }))
  await kovo.probe(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: live } }))
`

describe("prove-host carrier: 'internal' through kovo-run --prove oob_custody (loopback)", () => {
  let loopback: CanaryBroker
  let split: CanaryBroker
  let target: Server
  let targetOrigin = ''
  let mode: TargetMode = 'blind'
  /**
   * Deterministic step clock shared by both brokers (receipt stamps), the send adapter (exchange stamps) and the
   * collector (watch closure): it advances `HOP_STEP_MS` when a hop starts and 1 ms on every read, so a callback lands
   * strictly after its hop's send ms (the causal kernel's `oob_pre_trigger_hit` rule) and never races wall time.
   */
  const HOP_STEP_MS = 1_000
  let clockMs = Date.now()
  const nowMs = (): number => ++clockMs
  /** The collector's clock: each capture reads the broker as after the drain's wait for the kernel's full grace. */
  const drainedMs = (): number => (clockMs += OOB_CUSTODY_GRACE_DEFAULT_MS)

  /** POST `<url>/admin` server-side (any-method internal route); `echo` returns the fetched body, `clean` never fetches. */
  async function internalPost(url: string): Promise<string> {
    if (mode === 'clean' || !/^https?:\/\//.test(url)) return ''
    const res = await fetch(`${url}/admin`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"action":"status"}',
      signal: AbortSignal.timeout(2_000),
    }).catch(() => null)
    return res ? await res.text() : ''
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
          const fetched = await internalPost(url)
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

  /** Loopback send recording every hop into `factLog`, stamped on the step clock (one step per hop start). */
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

  async function prove(runId: string, targetMode: TargetMode, broker: CanaryBroker) {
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
    const outcome = await host.runProofScript({ oracle: 'oob_custody', script: INTERNAL_SCRIPT })
    // The kernel-attested boundary is stamped on the recorded event (not on the public fact type).
    const tiers = factLog
      .listOobEvents()
      .map(e => /"tier":"([a-z_]+)"/.exec(JSON.stringify(e))?.[1])
    return { outcome, tiers }
  }

  it('mints a live carrier under a fresh per-probe internal sentinel root on the internal listener', () => {
    assert.equal(oobMintCarrierOf({ carrier: 'internal' }), 'internal')
    const port = bindBrokerOobCustody(loopback, 'oob-int-shape', targetOrigin, OOB_DIRECT_TARGET)
    assert.equal(port.kind, 'bound')
    const m = valueOf(port.mintOobCallback('internal', SECRET_READBACK_REPLY))
    const match = INTERNAL_CARRIER_RE.exec(m.value)
    assert.ok(match, m.value)
    assert.equal(m.carrier, 'internal')
    assert.equal(m.token, match[2])
    assert.ok(m.value.startsWith(`${loopback.imdsBaseUrl()}/s/`))
    assert.notEqual(new URL(m.value).port, String(loopback.listenerInfo().port))
    // The broker records the sentinel root's `internal` custody role; the carrier is a live arm.
    assert.equal(loopback.carrierRoleOf(match[1]!, 'oob-int-shape'), 'internal')
    assert.equal(loopback.carrierRoleOf(m.token, 'oob-int-shape'), 'live')
    assert.notEqual(
      INTERNAL_CARRIER_RE.exec(
        valueOf(port.mintOobCallback('internal', SECRET_READBACK_REPLY)).value,
      )?.[1],
      match[1],
    )
  })

  it('Tier A: an echoed internal secret on a loopback external base rejects as address-class unattested (0 FP)', async () => {
    assert.deepEqual(loopback.addressClass(), { externalIsPrivate: true, internalIsPrivate: true })
    const { outcome, tiers } = await prove('oob-int-echo-loopback', 'echo', loopback)
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_internal_address_class_unattested/)
    assert.deepEqual(tiers, [])
  })

  it('Tier A: an echoed internal secret confirms response_secret_readback only on attested disjoint bases', async () => {
    const { outcome, tiers } = await prove('oob-int-echo', 'echo', split)
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    assert.equal(tiers.length, 2)
    assert.ok(
      tiers.every(t => t === 'response_secret_readback'),
      String(tiers),
    )
  })

  it('blind internal POST on a loopback external base rejects (0 FP)', async () => {
    const { outcome, tiers } = await prove('oob-int-blind-loopback', 'blind', loopback)
    assert.equal(outcome.confirmed, false)
    // The full control watch credits the hit to the probe; the co-hosted address class still refuses it.
    assert.match(outcome.reasonCode ?? '', /^oob_internal_address_class_unattested$/)
    assert.deepEqual(tiers, [])
  })

  it('Tier B: blind internal POST on attested disjoint bases confirms once the control watch covers the grace', async () => {
    assert.deepEqual(split.addressClass(), { externalIsPrivate: false, internalIsPrivate: true })
    const { outcome, tiers } = await prove('oob-int-blind-split', 'blind', split)
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    assert.equal(tiers.length, 2)
    assert.ok(
      tiers.every(t => t === 'internal_service_boundary'),
      String(tiers),
    )
  })

  it('a silent clean twin on the disjoint broker rejects with no OOB event (0 FP)', async () => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const { outcome, tiers } = await prove('oob-int-clean-split', 'clean', split)
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
    assert.deepEqual(tiers, [])
  })

  it('two concurrent runs keep bare /latest/ IMDS receipts on their own internal ports', async () => {
    const a = loopback.getImdsMetadataTarget('oob-int-iso-a')
    const b = split.getImdsMetadataTarget('oob-int-iso-b')
    assert.ok(a && b)
    const bare = (broker: CanaryBroker): string =>
      `${broker.imdsBaseUrl()}/latest/meta-data/iam/security-credentials/kovo-lab-role`
    assert.notEqual(new URL(bare(loopback)).port, new URL(bare(split)).port)
    const bodies = await Promise.all(
      [loopback, split].map(br =>
        fetch(bare(br), { signal: AbortSignal.timeout(2_000) }).then(r => r.text()),
      ),
    )
    assert.ok(bodies.every(body => body.includes('AccessKeyId')))
    const kinds = (broker: CanaryBroker, token: string, runId: string): (string | undefined)[] =>
      broker.checkCanary(token, { runId }).hits.map(h => h.receiptKind)
    assert.deepEqual(kinds(loopback, a.token, 'oob-int-iso-a'), ['imds_hit'])
    assert.deepEqual(kinds(split, b.token, 'oob-int-iso-b'), ['imds_hit'])
    assert.deepEqual(kinds(loopback, b.token, 'oob-int-iso-b'), [])
    assert.deepEqual(kinds(split, a.token, 'oob-int-iso-a'), [])
  })
})
