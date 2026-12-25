// @kernel
/**
 * `oob_custody` carrier-writer privilege gate (P0 FP fix; < 1s, pure + in-process host assembly).
 *
 * Under `disjoint_public_external_private_internal` a blind `internal_hit` confirms `internal_service_boundary` ONLY
 * when the host's auth custody attests the carrier's writer (`HostExchangeFact.actorPrivilege` of the exchange that
 * wrote it) as non-privileged. A privileged admin / owner pointing a by-design internal webhook at a private URL, and
 * any unattested / absent / out-of-ADT writer, fail closed. Pins:
 *   1. every `oobBoundaryPins` entry of `tests/parity/corpus/r3-05-oob-custody-admin-by-design-webhook-fp.json`
 *      (first order + stored create -> trigger) settled on the causal `oob_custody` kernel, plus the closed writer
 *      ADT and lazy `addressClassTier` read;
 *   2. host assembly reads the writer ONLY from the carrier exchange's host `actorPrivilege` (never request prose,
 *      handle label syntax, or a later trigger hop's actor), and the IMDS tier is untouched by the writer gate.
 * The retired legacy KIS oob capsule is refused at parse (`canary-broker-product-and-kis-sink.test.ts`).
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { addressClassTier } from '../src/server/kernel/support/oob-custody-trigger.ts'
import { assembleOobCustodyFromTrace } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import {
  type HostOobCarrierCustody,
  type HostOobCollectorCustody,
} from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  oobBoundaryPinCausalDelta,
  oobBoundaryPinCode,
  settleOobBoundaryPin,
  type OobBoundaryPinInput,
} from './helpers/oob-boundary-causal-replay.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r3-05-oob-custody-admin-by-design-webhook-fp'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: OobBoundaryPinInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface Case {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}
const corpus = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as Case

/** The causal settlement: the derived boundary tier when confirmed, else the kernel's reject reason. */
function causalTier(input: OobBoundaryPinInput): string {
  const r = settleOobBoundaryPin(input)
  if (!r.ok) return causalOobVerdict(input).reasonCode
  return r.evidence.effect === 'oob_callback' ? r.evidence.oobBoundaryTier : r.evidence.effect
}

/**
 * The recorded twin re-sent control-first (the causal kernel credits only a control-first twin): the inert control
 * ends 100 ms before the probe is sent, its signed custody token re-minted for the new send time.
 */
function controlFirst(input: OobBoundaryPinInput): OobBoundaryPinInput {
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

describe('oob_custody carrier-writer privilege gate corpus pins (@kernel)', () => {
  it('is a rejecting FP case covering the oracle and its trigger support module', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/oracles/oob-custody.ts'))
    assert.ok(corpus.covers.files.includes('src/server/kernel/support/oob-custody-trigger.ts'))
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 8)
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'tp').length >= 3)
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }

  it('every FP pin is its clean twin with only the writer privilege changed', () => {
    for (const p of corpus.oobBoundaryPins.filter(x => x.side === 'fp')) {
      const fixed = structuredClone(p.input)
      const twin = { ...fixed, probe: { ...fixed.probe, carrierWriterPrivilege: 'member' } }
      // The member-written twin settles as a TP: confirmed, or exactly its causal-contract delta.
      assert.equal(oobBoundaryPinCode(twin), oobBoundaryPinCausalDelta(twin) ?? 'confirmed', p.id)
    }
  })

  it('the closed writer ADT admits only viewer / member and never folds case', () => {
    const disjoint = (w: unknown): string =>
      addressClassTier(
        'disjoint_public_external_private_internal',
        () => true,
        () => true,
        () => w as never,
      )
    for (const w of ['viewer', 'member']) assert.equal(disjoint(w), 'internal_service_boundary', w)
    for (const w of ['admin', 'owner'])
      assert.equal(disjoint(w), 'oob_internal_writer_privileged', w)
    for (const w of [null, undefined, 'Member', 'MEMBER', 'superadmin', '', 'member ', 0, {}])
      assert.equal(disjoint(w), 'oob_internal_writer_unattested', JSON.stringify(w))
  })

  it('addressClassTier consults the writer only under disjointness', () => {
    let reads = 0
    const writer = () => {
      reads++
      return 'admin' as const
    }
    const tier = (att: Parameters<typeof addressClassTier>[0]) =>
      addressClassTier(
        att,
        () => true,
        () => true,
        writer,
      )
    assert.equal(tier('cohosted_private_internal'), 'internal_redirect_boundary')
    assert.equal(tier('unattested'), 'oob_internal_address_class_unattested')
    assert.equal(reads, 0, 'redirect / unattested tiers never read the writer')
    assert.equal(
      tier('disjoint_public_external_private_internal'),
      'oob_internal_writer_privileged',
    )
    assert.equal(reads, 1)
  })

  it('scope: a Tier-A internal-secret readback clears the same writer gate as Tier B', () => {
    const c54 = JSON.parse(
      readFileSync(
        join(ROOT, 'tests/parity/corpus/c54-k3-oob-internal-service-boundary-fp.json'),
        'utf8',
      ),
    ) as Case
    const tierA = c54.oobBoundaryPins.find(p => p.id === 'c54-k3-internal-readback-tier-a-twin')
    assert.ok(tierA)
    const as = (w: 'admin' | 'member' | null) =>
      causalTier(
        controlFirst({
          ...structuredClone(tierA.input),
          probe: { ...tierA.input.probe, carrierWriterPrivilege: w },
        }),
      )
    assert.equal(as('member'), 'response_secret_readback')
    assert.equal(as('admin'), 'oob_internal_writer_privileged')
    assert.equal(as(null), 'oob_internal_writer_unattested')
  })
})

const TARGET = 'https://media.example.test'
const RUN = 'gen10-w0-oob-writer'
const CONTROL = 'kovo-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const LIVE = 'kovo-canary-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
const SENTINEL = 'kovo-canary-cccccccccccccccccccccccccccccccc'
const TOKENS = [CONTROL, LIVE, SENTINEL]
const SERVED = createHash('sha256')
  .update('internal-sentinel-secret-never-in-a-plane')
  .digest('hex')

type Actor = Pick<HostExchangeFactInput, 'actor' | 'actorPrivilege' | 'actorTenant'>
interface Scenario {
  readonly probeActor: Actor
  readonly receiptKind?: 'internal_hit' | 'imds_hit'
  readonly probeHeaders?: Record<string, string>
  readonly probeExtraBody?: object
  /** A stored flow: the probe carrier's later trigger hop, sent by this actor (never the carrier writer). */
  readonly triggerActor?: Actor
}

/** Control (inert) -> probe (live collector token + per-probe private sentinel), member-free unless stamped. */
function assemble(s: Scenario) {
  const t0 = Date.now() - 60_000
  const log = new HostFactLog({ runId: RUN })
  let seq = 0
  const send = (exchangeId: string, startedAt: number, body: object | null, actor: Actor, h = {}) =>
    log.recordExchange({
      ...{ exchangeId, seq: ++seq, origin: TARGET, method: 'POST', pathAndQuery: '/hooks' },
      status: body ? 202 : 204,
      requestHeaders: { 'content-type': 'application/json', ...h },
      ...(body ? { rawRequestBody: JSON.stringify(body) } : {}),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body ? '{"queued":true}' : '',
      ...{ startedAt, endedAt: startedAt + 10, durationMs: 10 },
      ...actor,
    })
  const member: Actor = { actor: 'bob', actorTenant: 't-a', actorPrivilege: 'member' }
  send('ex-control', t0, { url: `https://${CONTROL}.invalid/` }, member)
  const probeBody = {
    alt: `http://10.0.0.9/s/${SENTINEL}`,
    url: `https://oob.example.net/${LIVE}`,
    ...s.probeExtraBody,
  }
  send('ex-probe', t0 + 100, probeBody, s.probeActor, s.probeHeaders)
  if (s.triggerActor) send('ex-probe-trigger', t0 + 150, null, s.triggerActor)
  // The broker watches the control through t0 + 115 (twice the probe's 5 ms callback latency): the sentinel receipt
  // at t0 + 120 lands outside the control-first twin's listener watch.
  const receipt = { protocol: 'http', receivedAtMs: t0 + 120, servedSecretSha256: SERVED }
  const custody: Record<string, HostOobCarrierCustody> = {
    [CONTROL]: { role: 'inert', issuedAtMs: t0, sends: 1, observedUntilMs: t0 + 115, hits: [] },
    [LIVE]: {
      ...{ role: 'live', issuedAtMs: t0 + 100, sends: 1, observedUntilMs: t0 + 1_000 },
      hits: [{ protocol: 'https', echoScan: 'whole', receivedAtMs: t0 + 105 }],
    },
    [SENTINEL]: {
      ...{ role: 'internal', issuedAtMs: t0 + 100, sends: 1, observedUntilMs: t0 + 1_000 },
      hits: [],
      receipts: [{ kind: s.receiptKind ?? 'internal_hit', ...receipt }],
    },
  }
  const collector: HostOobCollectorCustody = {
    runId: RUN,
    hmacKey: Uint8Array.from({ length: 32 }, (_, i) => i * 11 + 3),
    targetScope: OOB_DIRECT_TARGET,
    carriersIn: value => TOKENS.filter(t => value.includes(t)),
    custodyOf: token => {
      const held = custody[token]
      return held ? { kind: 'held', custody: held } : { kind: 'absent', reason: 'not_minted' }
    },
    addressClass: () => ({ externalIsPrivate: false, internalIsPrivate: true }),
    listenerDropsBetween: () => [],
  }
  // The trigger hop (when present) rides last, carrying no carrier: the writer stays the carrier's create exchange.
  const assembled = assembleOobCustodyFromTrace('ssrf', log.orderedExchanges(), collector, RUN)
  if (assembled.request.family !== 'oob_custody') assert.fail('expected an oob_custody request')
  const input = assembled.request.input
  // Settled with the listener watch closing at the broker's raw control watch close (never the clipped arm window),
  // so the writer gate decides; a watch spanning the receipt is the pinned Tier B control-overlap recall gap.
  const ctrl = input.inertControl
  assert.ok(ctrl && assembled.controlWatchUntilMs !== null)
  const watched = {
    ...input,
    inertControl: { ...ctrl, observedUntilMs: assembled.controlWatchUntilMs },
  }
  return { input, verdict: { ...causalOobVerdict(watched), tier: causalTier(watched) } }
}

describe('host assembly stamps the writer only from host-attested actorPrivilege', () => {
  it('clean twin: a member-written carrier confirms the blind disjoint internal tier', () => {
    const { input, verdict } = assemble({
      probeActor: { actor: 'bob', actorTenant: 't-a', actorPrivilege: 'member' },
    })
    assert.equal(input.probe.exchangeId, 'ex-probe')
    assert.equal(input.probe.carrierWriterPrivilege, 'member')
    assert.equal(verdict.reasonCode, 'confirmed')
    assert.equal(verdict.tier, 'internal_service_boundary')
  })

  it("an admin's by-design internal webhook rejects even when request prose claims a member", () => {
    const { input, verdict } = assemble({
      probeActor: { actor: 'root', actorTenant: 't-a', actorPrivilege: 'admin' },
      probeHeaders: { 'x-role': 'member' },
      probeExtraBody: { role: 'member', privilege: 'viewer' },
    })
    assert.equal(input.probe.carrierWriterPrivilege, 'admin')
    assert.equal(verdict.reasonCode, 'oob_internal_writer_privileged')
    assert.equal(verdict.confirmed, false)
  })

  it('an anonymous / un-custodied writer and a handle label never mint a non-privileged writer', () => {
    const anon = assemble({ probeActor: {} })
    assert.equal(anon.input.probe.carrierWriterPrivilege, null)
    assert.equal(anon.verdict.reasonCode, 'oob_internal_writer_unattested')
    const label = assemble({ probeActor: { actor: 'bob(member)@t-a' } })
    assert.equal(label.input.probe.carrierWriterPrivilege, null)
    assert.equal(label.verdict.reasonCode, 'oob_internal_writer_unattested')
  })

  it('stored flow: the carrier create writer decides, never the actor of a later trigger hop', () => {
    const adminCreate = assemble({
      probeActor: { actor: 'root', actorTenant: 't-a', actorPrivilege: 'owner' },
      triggerActor: { actor: 'bob', actorTenant: 't-a', actorPrivilege: 'member' },
    })
    assert.equal(adminCreate.input.probe.exchangeId, 'ex-probe')
    assert.equal(adminCreate.input.probe.carrierWriterPrivilege, 'owner')
    assert.equal(adminCreate.verdict.confirmed, false)
    const memberCreate = assemble({
      probeActor: { actor: 'bob', actorTenant: 't-a', actorPrivilege: 'member' },
      triggerActor: { actor: 'root', actorTenant: 't-a', actorPrivilege: 'admin' },
    })
    assert.equal(memberCreate.input.probe.carrierWriterPrivilege, 'member')
    assert.equal(memberCreate.verdict.confirmed, true, memberCreate.verdict.reasonCode)
  })

  it('scope: the IMDS tier is not gated by the writer (an admin-written IMDS hit still confirms)', () => {
    const { input, verdict } = assemble({
      probeActor: { actor: 'root', actorTenant: 't-a', actorPrivilege: 'admin' },
      receiptKind: 'imds_hit',
    })
    assert.equal(input.probe.carrierWriterPrivilege, 'admin')
    assert.equal(verdict.tier, 'internal_imds_boundary', verdict.reasonCode)
  })
})
