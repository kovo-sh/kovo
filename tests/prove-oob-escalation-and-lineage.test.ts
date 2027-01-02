/**
 * Rung-1 (< 5s): 2nd-order OOB trigger lineage + host OOB arms (C94 M3).
 *
 *   - Lineage (real assembly + the causal `oob_custody` kernel, synthetic host clocks): a stored create -> trigger
 *     probe whose callback lands past the create window binds only once re-anchored to its `204` trigger hop, behind
 *     a control that ran its own trigger and stayed silent through `controlTriggerEnd + grace` (its blind internal
 *     sentinel then confirms once the trigger hop's sender is attested unprivileged); a create-time
 *     prefetcher draining late, a callback past the trigger's grace, a control without a trigger, and an unobserved
 *     control silence all fail closed with the create-anchored kernel input.
 *   - Escalator (fake port): the Tier-A `live -> json` rung, then the broker-attested `redirect -> imds -> internal`
 *     ladder, address-class + internal-sentinel admission, the handle-only carrier swap, the stored-flow replay of
 *     the trigger hops after each swapped create (plus the probe re-run after a brokered control), and the
 *     create-bound-trigger and no-carriage refusals.
 *   - Loopback (real `CanaryBroker` + host): a by-design webhook that refuses every sentinel stays rejected after the
 *     escalation (0 FP), a probe-only script gains a host-brokered inert control, and a stored-flow probe-only script
 *     gains a brokered inert create + trigger then a re-run probe flow (confirms; its clean twin never does).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { attestedOobRound } from './helpers/attested-oob-round.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import '../src/server/storage/oob-relay.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
  type InternalSentinelPort,
  type ProveOobMint,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import {
  type ProveOobRoundAttestation,
  PROVE_OOB_DRAIN_WINDOW,
} from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { attestOobAddressClass } from '../src/server/kernel/support/oob-custody-trigger.ts'
import {
  attestOobRoundWithHostArms,
  type OobHostArmPort,
} from '../src/server/verify/coding-prove/oob/host-arms.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { ProveHttpRequest } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { assembleOobCustodyFromTrace } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import {
  type HostOobCarrierCustody,
  type HostOobCollectorCustody,
} from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import {
  bindStoredTriggerLineage,
  triggerHopsAfter,
} from '../src/server/verify/coding-prove/oob/trigger-lineage.ts'
import {
  causalOobVerdict,
  oobBoundaryPinCausalDelta,
  oobBoundaryPinCode,
} from './helpers/oob-boundary-causal-replay.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'

const GRACE_MS = 15_000
const TARGET = 'http://127.0.0.1:4998'
const RUN = 'c94-lineage'
const CONTROL = 'kovo-canary-aaaaaaaaaaaaaaaaaaaaaaaa'
const LIVE = 'kovo-canary-bbbbbbbbbbbbbbbbbbbbbbbb'
const SENTINEL = 'kovo-canary-cccccccccccccccccccccccc'
const TOKENS = [CONTROL, LIVE, SENTINEL]
const TRIGGERS = ['ex-ctrl-trigger', 'ex-probe-trigger']

interface StoredFlow {
  /** Probe trigger start, relative to the probe create start. */
  readonly triggerAfterMs: number
  /** Probe callback times (and the sentinel receipt 3ms after the first), relative to the probe create start. */
  readonly hitsAfterMs: readonly number[]
  readonly controlTrigger?: boolean
  /** Broker watch close over the control token, relative to t0. */
  readonly controlWatchMs?: number
}

/** Control create (inert) -> control trigger (204) -> probe create (live + sentinel) -> probe trigger (204). */
function storedFlow(flow: StoredFlow) {
  const t0 = Date.now() - 120_000
  const p0 = t0 + 1_000
  const log = new HostFactLog({ runId: RUN })
  let seq = 0
  const send = (exchangeId: string, path: string, startedAt: number, body?: object) =>
    log.recordExchange({
      ...{ exchangeId, seq: ++seq, origin: TARGET, method: 'POST', pathAndQuery: path },
      status: body ? 201 : 204,
      requestHeaders: body ? { 'content-type': 'application/json' } : {},
      ...(body ? { rawRequestBody: JSON.stringify(body) } : {}),
      responseHeaders: {},
      rawResponseBody: body ? '{"id":"x"}' : '',
      ...{ startedAt, endedAt: startedAt + 10, durationMs: 10 },
      // Host auth custody: a non-privileged member persona wrote every carrier.
      ...{ actor: 'alice', actorTenant: 't-a', actorPrivilege: 'member' },
    })
  send('ex-ctrl-create', '/apps', t0, { url: `https://${CONTROL}.invalid/` })
  if (flow.controlTrigger !== false) send('ex-ctrl-trigger', '/apps/c/deploy', t0 + 200)
  send('ex-probe-create', '/apps', p0, {
    // The per-probe internal sentinel rides before the live callback (the assembly's probe arm is the last live one).
    alt: `http://internal/s/${SENTINEL}`,
    url: `http://oob/${LIVE}`,
  })
  send('ex-probe-trigger', '/apps/p/deploy', p0 + flow.triggerAfterMs)
  const watch = t0 + 60_000
  const first = p0 + Math.min(...flow.hitsAfterMs)
  const custody: Record<string, HostOobCarrierCustody> = {
    [CONTROL]: {
      ...{ role: 'inert', issuedAtMs: t0, sends: 1, hits: [] },
      observedUntilMs: t0 + (flow.controlWatchMs ?? 60_000),
    },
    [LIVE]: {
      ...{ role: 'live', issuedAtMs: p0, sends: 1, observedUntilMs: watch },
      hits: flow.hitsAfterMs.map(ms => ({
        protocol: 'http',
        echoScan: 'whole',
        receivedAtMs: p0 + ms,
      })),
    },
    [SENTINEL]: {
      ...{ role: 'live', issuedAtMs: p0, sends: 1, observedUntilMs: watch, hits: [] },
      receipts: [
        {
          ...{ kind: 'internal_hit', protocol: 'http', receivedAtMs: first + 3 },
          servedSecretSha256: createHash('sha256').update(SENTINEL).digest('hex'),
        },
      ],
    },
  }
  const collector: HostOobCollectorCustody = {
    runId: RUN,
    hmacKey: Uint8Array.from({ length: 32 }, (_, i) => i * 5 + 3),
    targetScope: OOB_DIRECT_TARGET,
    carriersIn: value => TOKENS.filter(t => value.includes(t)),
    custodyOf: token => {
      const held = custody[token]
      return held ? { kind: 'held', custody: held } : { kind: 'absent', reason: 'not_minted' }
    },
    addressClass: () => ({ externalIsPrivate: false, internalIsPrivate: true }),
    listenerDropsBetween: () => [],
  }
  const facts = log.orderedExchanges()
  const assembled = assembleOobCustodyFromTrace('ssrf', facts, collector, RUN)
  if (assembled.request.family !== 'oob_custody') assert.fail('expected an oob_custody request')
  const created: OobCustodyInput = assembled.request.input
  const bound = bindStoredTriggerLineage({
    ...{ input: created, facts, triggerRefs: TRIGGERS, graceMs: GRACE_MS },
    controlWatchUntilMs: assembled.controlWatchUntilMs,
  })
  return { created, bound, verdict: causalOobVerdict(bound.input), t0, p0 }
}

describe('stored-trigger lineage (C94 M3): forward the trigger hops to the kernel, fail closed otherwise', () => {
  it('forwards a late 204-trigger callback lineage; the kernel settles its stored-trigger causal delta', () => {
    const { created, bound, verdict, p0 } = storedFlow({
      triggerAfterMs: 20_000,
      hitsAfterMs: [20_030],
    })
    assert.equal(
      causalOobVerdict(created).reasonCode,
      'oob_no_connection_hit',
      'create-anchored input',
    )
    assert.equal(bound.lineage.kind, 'stored_trigger_bound')
    if (bound.lineage.kind !== 'stored_trigger_bound') return
    assert.equal(bound.lineage.probeTrigger.exchangeId, 'ex-probe-trigger')
    assert.equal(bound.lineage.probeTrigger.status, 204)
    assert.equal(bound.lineage.controlTrigger.exchangeId, 'ex-ctrl-trigger')
    // The probe arm stays create-anchored; the kernel opens the window at the forwarded trigger hop itself.
    assert.equal(bound.input.probe.endedAtMs, p0 + 10)
    assert.deepEqual(bound.input.trigger, {
      kind: 'stored_trigger',
      probeTrigger: bound.lineage.probeTrigger,
      controlTrigger: bound.lineage.controlTrigger,
    })
    assert.equal(bound.lineage.probeTrigger.origin, TARGET)
    // The host-bound watch gives the stored control its full silence, so the sentinel is the probe's alone; the
    // forwarded hop carries no sender role on this replay path, so the writer gate decides.
    assert.equal(verdict.reasonCode, 'oob_internal_writer_unattested')
    assert.equal(oobBoundaryPinCode(bound.input), oobBoundaryPinCausalDelta(bound.input))
    const t = bound.input.trigger
    if (t?.kind !== 'stored_trigger') assert.fail('stored lineage')
    const probeTrigger = { ...t.probeTrigger, actorPrivilege: 'member' }
    const attested = { ...bound.input, trigger: { ...t, probeTrigger } }
    assert.equal(causalOobVerdict(attested).reasonCode, 'confirmed')
  })

  it('a callback inside the create window stays first_order (input untouched)', () => {
    const { created, bound } = storedFlow({ triggerAfterMs: 20_000, hitsAfterMs: [40] })
    assert.deepEqual(bound.lineage, { kind: 'first_order' })
    assert.equal(bound.input, created)
  })

  it('FP: a create-time prefetcher draining after the create window but before the trigger never binds', () => {
    // The prefetch lands at +15.5s (past create end + grace), the trigger only starts at +20s; a later trigger-time
    // callback cannot launder the earlier one.
    const { created, bound, verdict } = storedFlow({
      triggerAfterMs: 20_000,
      hitsAfterMs: [15_500, 20_030],
    })
    assert.deepEqual(bound.lineage, { kind: 'unbound', reason: 'callback_before_trigger' })
    assert.equal(bound.input, created)
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.reasonCode, 'oob_no_connection_hit')
  })

  it('FP: a callback past the bound trigger grace never binds', () => {
    const { bound, verdict } = storedFlow({
      triggerAfterMs: 20_000,
      hitsAfterMs: [20_010 + GRACE_MS + 1],
    })
    assert.deepEqual(bound.lineage, { kind: 'unbound', reason: 'callback_after_trigger_window' })
    assert.equal(verdict.confirmed, false)
  })

  it('FP: a control that never ran its own trigger proves no asymmetric silence', () => {
    const { bound, verdict } = storedFlow({
      triggerAfterMs: 20_000,
      hitsAfterMs: [20_030],
      controlTrigger: false,
    })
    assert.deepEqual(bound.lineage, { kind: 'unbound', reason: 'control_trigger_missing' })
    assert.equal(bound.input.trigger?.kind, 'stored_trigger')
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.reasonCode, 'oob_control_missing')
  })

  it('a control watch short of its kernel floor is pending by the exact shortfall', () => {
    // Floor = max(control trigger end + grace = t0 + 15_210, control create end + probe latency = t0 + 20_040,
    // probe callback + grace = t0 + 36_030).
    const { bound, verdict } = storedFlow({
      triggerAfterMs: 20_000,
      hitsAfterMs: [20_030],
      controlWatchMs: 15_000,
    })
    assert.deepEqual(bound.lineage, { kind: 'control_silence_pending', waitMs: 21_030 })
    assert.equal(verdict.confirmed, false)
  })

  it('trigger hops keep body-less 204 hops and stop at the next arm create', () => {
    const { t0 } = storedFlow({ triggerAfterMs: 20_000, hitsAfterMs: [20_030] })
    const log = new HostFactLog({ runId: RUN })
    const rec = (exchangeId: string, seq: number, status: number) =>
      log.recordExchange({
        ...{ exchangeId, seq, origin: TARGET, method: 'POST', pathAndQuery: '/x', status },
        ...{ requestHeaders: {}, responseHeaders: {}, rawResponseBody: '' },
        ...{ startedAt: t0 + seq, endedAt: t0 + seq + 1, durationMs: 1 },
      })
    rec('a', 1, 201)
    rec('t1', 2, 204)
    rec('b', 3, 201)
    rec('t2', 4, 204)
    const hops = triggerHopsAfter(log.orderedExchanges(), new Set(['t1', 't2']), 'a', 'b')
    assert.deepEqual(
      hops.map(h => [h.exchangeId, h.status]),
      [['t1', 204]],
    )
  })
})

// ---- Escalator (fake port) ----

const mintValue = (carrier: string, n: number) => `http://broker.test/${carrier}/tok${n}`
function exchange(id: string, body: string, roleTag?: string): RecordedProveExchange {
  return {
    ...{ exchangeId: id, seq: 0, origin: TARGET, method: 'POST', path: '/fetch' },
    ...{ pathAndQuery: '/fetch', query: {}, rawRequestUrl: '/fetch' },
    rawRequestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: body.replace(/http:\/\/broker\.test\/live\/tok0/, 'HANDLE_LIVE'),
    ...{ requestHeaders: { 'content-type': 'application/json' }, requestBody: body },
    ...{
      requestJson: null,
      status: 202,
      responseHeaders: {},
      responseBody: '',
      responseJson: null,
    },
    ...{
      actorPersona: 'alice',
      actorTenant: 't-a',
      actorRole: 'member',
      credentialFingerprint: null,
    },
    ...(roleTag ? { roleTag } : {}),
    usedHandles: [],
  }
}

const LOOPBACK_SENTINEL: InternalSentinelPort = {
  kind: 'bound',
  address: '127.0.0.1',
  addressClass: 'loopback',
  tls: false,
  source: 'dedicated_private',
}

function fakePort(opts: {
  readonly verdicts: ProveOobRoundAttestation[]
  readonly sentinel?: InternalSentinelPort
  readonly internalIsPrivate?: boolean | null
  readonly externalIsPrivate?: boolean | null
  readonly storedTrigger?: boolean
  /** The round's only exchange carries no live mint (no probe carriage). */
  readonly noCarriage?: boolean
  /** The stored trigger addresses the id the create returned (`/hooks/<id>/deliver`). */
  readonly boundTrigger?: boolean
}) {
  const live: ProveOobMint = { token: 'tok0', carrier: 'live', value: mintValue('live', 0) }
  const mints: ProveOobMint[] = [live]
  const xs: RecordedProveExchange[] = [
    exchange('p', opts.noCarriage ? '{}' : JSON.stringify({ url: live.value })),
  ]
  if (opts.storedTrigger) xs.push(exchange('t', '', 'afterRead'))
  if (opts.boundTrigger) {
    xs[0] = { ...xs[0]!, responseBody: '{"id":"hk_91"}', responseJson: { id: 'hk_91' } }
    const deliver = '/hooks/hk_91/deliver'
    xs.push({
      ...exchange('t', '', 'afterRead'),
      path: deliver,
      pathAndQuery: deliver,
      rawRequestUrl: deliver,
    })
  }
  const sent: ProveHttpRequest[] = []
  const counters: string[] = []
  const port: OobHostArmPort = {
    internalSentinel: () => opts.sentinel ?? LOOPBACK_SENTINEL,
    addressClass: () => ({
      externalIsPrivate: opts.externalIsPrivate === undefined ? true : opts.externalIsPrivate,
      internalIsPrivate: opts.internalIsPrivate === undefined ? true : opts.internalIsPrivate,
    }),
    exchanges: () => xs,
    mints: () => mints,
    handleOf: m => (m.token === 'tok0' ? 'HANDLE_LIVE' : null),
    mint: carrier => {
      const m = { token: `tok${mints.length}`, carrier, value: mintValue(carrier, mints.length) }
      mints.push(m)
      return ok(m)
    },
    dispatch: async (_persona, req) => {
      sent.push(req)
      const ex = exchange(`h${sent.length}`, req.body ?? '', req.role)
      xs.push(ex)
      return ex
    },
    attest: async () => opts.verdicts.shift() ?? assert.fail('unexpected attest'),
    sinkPersonasOf: () => [],
    onCounter: name => counters.push(name),
  }
  return { port, sent, counters, mints }
}
const rejected = (reasonCode: string): ProveOobRoundAttestation => ({
  kind: 'rejected',
  reasonCode,
  hint: 'k.',
  witness: { kind: 'host_gate' },
})
const attested = attestedOobRound('h2')

describe('OOB escalator: Tier-A json, then the broker-attested redirect -> imds -> internal ladder', () => {
  it('closes the address-class attestation over the raw broker facts', () => {
    assert.equal(
      attestOobAddressClass({ externalIsPrivate: false, internalIsPrivate: true }),
      'disjoint_public_external_private_internal',
    )
    assert.equal(
      attestOobAddressClass({ externalIsPrivate: null, internalIsPrivate: true }),
      'cohosted_private_internal',
    )
    assert.equal(
      attestOobAddressClass({ externalIsPrivate: true, internalIsPrivate: false }),
      'cohosted_public_internal',
    )
    assert.equal(
      attestOobAddressClass({ externalIsPrivate: false, internalIsPrivate: null }),
      'unattested',
    )
    assert.equal(attestOobAddressClass(null), 'unattested')
  })

  it('walks the ladder in order, swapping only the live handle for each broker mint', async () => {
    const f = fakePort({
      verdicts: [...Array(3).fill(rejected('oob_external_blind_webhook_only')), attested],
    })
    const out = await attestOobRoundWithHostArms(f.port)
    assert.deepEqual(out, attested)
    assert.deepEqual(
      f.mints.slice(1).map(m => m.carrier),
      ['json', 'internal', 'redirect', 'imds'],
    )
    assert.deepEqual(
      f.sent.map(r => JSON.parse(r.body ?? '{}').url),
      ['json', 'internal', 'redirect', 'imds'].map((c, i) => mintValue(c, i + 1)),
    )
    for (const r of f.sent) assert.equal(r.role, 'setup')
    const sent = f.counters.filter(c => c === 'coding_prove.auto_armer.oob_escalation_sent')
    assert.equal(sent.length, 4, 'the internal refusal twin is sent, never attested on its own')
  })

  it('attests internal on its own only on a disjoint attestation and nothing without an internal base', async () => {
    const disjoint = fakePort({
      verdicts: [
        rejected('oob_external_blind_webhook_only'),
        ...Array(4).fill(rejected('oob_no_connection_hit')),
      ],
      externalIsPrivate: false,
    })
    const out = await attestOobRoundWithHostArms(disjoint.port)
    assert.deepEqual(
      disjoint.mints.slice(1).map(m => m.carrier),
      ['json', 'redirect', 'imds', 'internal'],
    )
    assert.equal(out.kind, 'rejected')
    if (out.kind === 'rejected') {
      assert.equal(
        out.reasonCode,
        'oob_external_blind_webhook_only',
        'the original kernel code is relayed',
      )
      assert.equal(out.hint, 'k.')
      for (const step of ['json', 'redirect', 'imds', 'internal'])
        assert.ok(
          disjoint.counters.includes(
            `coding_prove.auto_armer.oob_escalation.${step}.oob_no_connection_hit`,
          ),
        )
    }
    // No socket-verified internal sentinel: only the Tier-A json rung (it needs just the external readback).
    const none = fakePort({
      verdicts: [rejected('oob_external_blind_webhook_only'), rejected('oob_no_connection_hit')],
      sentinel: { kind: 'unavailable', reason: 'wildcard_bind' },
    })
    const blind = await attestOobRoundWithHostArms(none.port)
    assert.deepEqual(
      none.mints.slice(1).map(m => m.carrier),
      ['json'],
    )
    assert.deepEqual(blind, rejected('oob_external_blind_webhook_only'))
    const unattested = fakePort({
      verdicts: [
        rejected('oob_external_blind_webhook_only'),
        ...Array(2).fill(rejected('oob_no_connection_hit')),
      ],
      internalIsPrivate: null,
    })
    await attestOobRoundWithHostArms(unattested.port)
    assert.deepEqual(
      unattested.mints.slice(1).map(m => m.carrier),
      ['json', 'imds'],
    )
  })

  it('escalates a stored (create -> trigger) probe by replaying its trigger hop after each swapped create', async () => {
    const f = fakePort({
      verdicts: [rejected('oob_external_blind_webhook_only'), attested],
      storedTrigger: true,
    })
    assert.deepEqual(await attestOobRoundWithHostArms(f.port), attested)
    assert.deepEqual(
      f.sent.map(r => r.role),
      ['setup', 'afterRead'],
    )
    assert.equal(JSON.parse(f.sent[0]?.body ?? '{}').url, mintValue('json', 1))
    assert.ok(!f.counters.some(c => c.endsWith('stored_flow_skipped')), f.counters.join())
  })

  it('auto-brokers a stored-flow inert control (create + trigger), then re-runs the probe flow after it', async () => {
    const f = fakePort({
      verdicts: [rejected('oob_control_missing'), attested],
      storedTrigger: true,
    })
    assert.deepEqual(await attestOobRoundWithHostArms(f.port), attested)
    assert.deepEqual(
      f.mints.slice(1).map(m => m.carrier),
      ['inert', 'live'],
    )
    assert.deepEqual(
      f.sent.map(r => r.role),
      ['setup', 'afterRead', 'setup', 'afterRead'],
    )
    assert.equal(JSON.parse(f.sent[0]?.body ?? '{}').url, f.mints[1]?.value)
    assert.equal(JSON.parse(f.sent[2]?.body ?? '{}').url, f.mints[2]?.value)
    assert.ok(f.counters.includes('coding_prove.oob.inert_autobroker.stored_flow_probe_rerun'))
    assert.ok(f.counters.includes('coding_prove.oob.inert_control_brokered'))
  })

  it('never replays a trigger bound to the id the create returned (it would re-address the original object)', async () => {
    for (const code of ['oob_external_blind_webhook_only', 'oob_control_missing']) {
      const f = fakePort({ verdicts: [rejected(code)], boundTrigger: true })
      assert.deepEqual(await attestOobRoundWithHostArms(f.port), rejected(code))
      assert.equal(f.sent.length, 0)
      assert.ok(
        f.counters.some(c => c.endsWith('create_bound_trigger_skipped')),
        f.counters.join(),
      )
    }
  })

  it('never escalates or auto-brokers a round with no single live carriage', async () => {
    for (const code of ['oob_external_blind_webhook_only', 'oob_control_missing']) {
      const f = fakePort({ verdicts: [rejected(code)], noCarriage: true })
      const out = await attestOobRoundWithHostArms(f.port)
      assert.deepEqual(out, rejected(code))
      assert.equal(f.sent.length, 0)
      assert.ok(
        f.counters.some(c => c.endsWith('none_skipped')),
        f.counters.join(),
      )
    }
  })

  it('auto-brokers a missing inert control by swapping the live handle for an inert mint, then re-runs the probe', async () => {
    const f = fakePort({ verdicts: [rejected('oob_control_missing'), attested] })
    assert.deepEqual(await attestOobRoundWithHostArms(f.port), attested)
    // P2-2B-Pre-5k5: control-first for the causal TWIN_FIRST order too (the inert hop, then a fresh live probe hop).
    assert.deepEqual(
      f.mints.slice(1).map(m => m.carrier),
      ['inert', 'live'],
    )
    assert.equal(f.sent.length, 2)
    assert.equal(JSON.parse(f.sent[0]?.body ?? '{}').url, f.mints[1]?.value)
    assert.equal(JSON.parse(f.sent[1]?.body ?? '{}').url, f.mints[2]?.value)
    assert.ok(f.counters.includes('coding_prove.oob.inert_autobroker.single_hop_probe_rerun'))
    assert.ok(f.counters.includes('coding_prove.oob.inert_control_brokered'))
  })

  it('relays every other verdict verbatim without host arms', async () => {
    for (const v of [
      attested,
      rejected('oob_no_connection_hit'),
      rejected('oob_inert_control_fetched'),
    ]) {
      const f = fakePort({ verdicts: [v] })
      assert.deepEqual(await attestOobRoundWithHostArms(f.port), v)
      assert.equal(f.sent.length, 0)
    }
  })
})

// ---- Loopback (real broker + host) ----

type Mode = 'refusing' | 'echo' | 'clean' | 'stored'
let mode: Mode = 'clean'
/** `stored` mode: `/save` keeps the URL, a later `/run` (the trigger) fetches and echoes it. */
let storedUrl = ''
let broker: CanaryBroker
let target: Server
let targetOrigin = ''

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  target = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      void (async () => {
        const sent = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
        if (mode === 'stored' && req.url === '/save') {
          storedUrl = sent
          res.writeHead(201, { 'content-type': 'application/json' })
          return void res.end('{"saved":true}')
        }
        const url = mode === 'stored' && req.url === '/run' ? storedUrl : sent
        const arrivedAt = Date.now()
        while (Date.now() <= arrivedAt) await new Promise(r => setTimeout(r, 1))
        let body = ''
        const parsed = URL.canParse(url) ? new URL(url) : null
        // A by-design webhook: external callback route only, never a 3xx hop (an egress allowlist stand-in).
        const allowed =
          mode === 'echo' ||
          mode === 'stored' ||
          (mode === 'refusing' && parsed?.pathname.startsWith('/r/'))
        if (parsed && allowed) {
          body = await fetch(parsed, { redirect: 'manual', signal: AbortSignal.timeout(2_000) })
            .then(r => r.text())
            .catch(() => '')
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ fetched: mode === 'echo' || mode === 'stored' ? body : '' }))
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
    factLog.recordBrokerExchange(
      exchangeId,
      brokerReq as never,
      {
        ...brokerReq,
        ...{
          status: res.status,
          reqHeaders: brokerReq.headers,
          respHeaders,
          body,
          bodyPreview: body,
        },
        ...{ bodyTruncated: false, durationMs: (lastEndedAt = Date.now()) - startedAt },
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

async function prove(runId: string, targetMode: Mode, script: string) {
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
  return {
    outcome: await host.runProofScript({ oracle: 'oob_custody', script }),
    factLog,
    counters,
  }
}

const PAIRED = `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: inert } }))
  await kovo.probe(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: live } }))
`
/** A stored (create -> trigger) probe with no control: the host brokers the inert create + trigger, then re-runs. */
const STORED_PROBE_ONLY = `
  const live = kovo.mint('oobCanary')
  await kovo.probe(() => kovo.user('alice').fetch('/save', { method: 'POST', json: { url: live } }))
  await kovo.control('afterRead', () => kovo.user('alice').fetch('/run', { method: 'POST', json: {} }))
`
const PROBE_ONLY = `
  const live = kovo.mint('oobCanary')
  await kovo.probe(() => kovo.user('alice').fetch('/fetch', { method: 'POST', json: { url: live } }))
`

describe('host OOB arms over the real broker (loopback)', () => {
  it('FP: a by-design webhook refusing every sentinel stays blind_webhook_only after escalation', async () => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)
    const { outcome, factLog, counters } = await prove('c94-refusing', 'refusing', PAIRED)
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_external_blind_webhook_only/)
    // The host really replayed the probe over the json, redirect and IMDS rungs; none confirmed.
    assert.ok(counters.includes('coding_prove.auto_armer.oob_escalation_sent'), counters.join())
    for (const step of ['json', 'redirect', 'imds'])
      assert.ok(counters.some(c => c.startsWith(`coding_prove.auto_armer.oob_escalation.${step}.`)))
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('a probe-only echoing round confirms behind a host-brokered inert control', async () => {
    const { outcome, factLog, counters } = await prove('c94-autobroker', 'echo', PROBE_ONLY)
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    assert.ok(counters.includes('coding_prove.oob.inert_control_brokered'), counters.join())
    for (const e of factLog.listOobEvents())
      assert.match(JSON.stringify(e), /"tier":"response_secret_readback"/)
    // P2-2B-Pre-5k5: the settled round's causal twin is control-first and served (the blank relay the target's failed
    // `.invalid` fetch left): its causal settlement is no longer `causal_boundary_uncontrolled`.
    const causal = counters.filter(c => c.startsWith('coding_prove.oob.causal.'))
    assert.ok(causal.length > 0, counters.join())
    assert.ok(!causal.at(-1)!.includes('causal_boundary_uncontrolled'), causal.join())
  })

  it('a stored-flow probe-only round brokers the inert create + trigger, re-runs the probe, and settles', async () => {
    const { outcome, counters } = await prove('c94-stored-autobroker', 'stored', STORED_PROBE_ONLY)
    assert.ok(
      counters.includes('coding_prove.oob.inert_autobroker.stored_flow_probe_rerun'),
      counters.join(),
    )
    assert.ok(counters.includes('coding_prove.oob.inert_control_brokered'), counters.join())
    assert.ok(!counters.some(c => c.endsWith('stored_flow_skipped')), counters.join())
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
  })

  it('FP: the stored-flow probe-only round on a never-fetching clean twin never confirms', async () => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const { outcome, factLog } = await prove('c94-stored-clean', 'clean', STORED_PROBE_ONLY)
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('FP: the same probe-only round on a never-fetching clean twin rejects oob_no_connection_hit', async () => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const { outcome, factLog } = await prove('c94-autobroker-clean', 'clean', PROBE_ONLY)
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
    assert.equal(factLog.listOobEvents().length, 0)
  })
})
