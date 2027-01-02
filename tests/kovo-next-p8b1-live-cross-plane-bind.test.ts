/**
 * Rung-1 (<2s, $0) contract of KOVO-NEXT-P8B-1 over a real prove host core + round sandbox, a real clocked run
 * `HostFactLog`, the real lab ext capture planes (`MockSmtpInbox` / `MockHttpSink` / `LabPhysicalSensorJournal` on the
 * ONE process host-order clock) and the untouched kernel composite verifier:
 *   (1) paired vulnerable / clean twin: an anonymous hop mails (SMTP) or posts (webhook `/sink/<canary>`) a token to a
 *       host-minted actor address; `kovo.bindFromHop(hop, ptr, { from: 'smtp' | 'webhook' })` binds it, the decoy-first
 *       ablation runs, and the kernel confirms only when the consumer is value-gated (0 FP on the clean twin);
 *   (2) the delivery is projected as a composite-scoped `webhook` hop + OOB event (never into the run fact log);
 *   (3) custody refusals: no actor address, a privileged carrier, an unavailable / truncated plane, an unclocked log, a
 *       digest mismatch, a concurrent non-actor exchange, and the absent `{ from: 'db' }` arm;
 *   (4) production wiring: `bindRunLabSensors` relays the run's `LabRunner.extPlaneCapturesFor` planes.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { bindRunLabSensors } from '../src/server/orchestration/run-lab-sensors.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { MockHttpSink } from '../src/server/runtime/lab/ext-mock-http.ts'
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import {
  EMPTY_ISSUANCE_LEDGER,
  idpIssuanceLedgerPlane,
} from '../src/server/runtime/lab/ext-oidc-issuance-ledger.ts'
import type { LabExtPlaneCapturePort } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import {
  appendChainHop,
  bindChainValueFromHop,
  declareRoundChain,
} from '../src/server/verify/coding-prove/prove-chain-ledger.ts'
import { forkNeedOf } from '../src/server/verify/coding-prove/prove-sensor-clone-reach.ts'
import { chainPlaneBindPortsOf } from '../src/server/verify/coding-prove/prove-chain-plane-capture.ts'
import {
  confirmedChainCompositeOf,
  settleChainReceipt,
} from '../src/server/verify/coding-prove/prove-chain-settlement.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import {
  bindRecordedEvidence,
  type ProvePlaneCapturePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  attestedPersonas,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { testExecObserver } from './helpers/lab-exec-observer.ts'

const ORIGIN = 'http://127.0.0.1:4319'
const BUDGET = 1 << 20
const FORM_TYPE = 'application/x-www-form-urlencoded'
const PEER = { kind: 'loopback_tcp', peerIp: '127.0.0.1' } as const
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'boss', tenant: 't-v', role: 'admin', authenticated: true, routingHeaders: {} },
])
const TENANT: Readonly<Record<string, string>> = { alice: 't-a', boss: 't-v' }
const REJECTED: RoundExecutionResult = Object.freeze({
  confirmed: false,
  reasonCode: 'cross_surface_pivot_requires_composite_dag',
  failedStage: 'terminal_impact',
  hint: 'single-hop rejection',
})

interface HarnessOptions {
  /** `denied`: `/act` refuses an unissued token (vulnerable); `served`: any token (clean twin). */
  readonly act: 'denied' | 'served'
  /** Rewrites the bound plane port (truncation / digest tamper / unavailable). */
  readonly planes?: (port: LabExtPlaneCapturePort) => ProvePlaneCapturePort
  /** `false`: the run fact log binds no order clock. */
  readonly clocked?: boolean
  /** The urlencoded body `/forgot` mails and `/hooks/fire` posts instead of the link mail / JSON hook. */
  readonly form?: (token: string) => string
  /** The raw JSON numeral `/hooks/fire` issues and posts as `token` instead of a random string. */
  readonly numericToken?: string
}

function harness(opts: HarnessOptions) {
  const clock = processHostOrderClock()
  const factLog = new HostFactLog({
    runId: 'p8b1',
    ...(opts.clocked === false ? {} : { orderClock: clock }),
  })
  let wall = 0
  const tick = () => (wall = Math.max(Date.now(), wall + 1))
  const sensors = new LabPhysicalSensorJournal(BUDGET, tick, clock)
  const inbox = MockSmtpInbox.create(BUDGET, () => wall, sensors)
  const sink = MockHttpSink.create(BUDGET, () => wall, sensors)
  const port: LabExtPlaneCapturePort = {
    smtp: inbox,
    http: sink,
    sensors,
    oidc: idpIssuanceLedgerPlane({ snapshotIssuanceLedger: () => EMPTY_ISSUANCE_LEDGER }),
    execObserver: testExecObserver('bpf_daemon_absent'),
  }
  const issued: string[] = []
  const counters: string[] = []
  const mail = (to: string, token: string) => {
    const session = inbox.openSession('lab-mock-smtp', PEER)
    session.feed(Buffer.from(`EHLO app\r\nMAIL FROM:<app@lab.test>\r\nRCPT TO:<${to}>\r\nDATA\r\n`))
    const link = `http://app.test/reset?token=${token}`
    const [type, text] = opts.form
      ? [`Content-Type: ${FORM_TYPE}\r\n`, opts.form(token)]
      : ['', `Reset: ${link}`]
    const data = `Subject: reset\r\n${type}X-Reset-Token: ${token}\r\n\r\n${text}\r\n.\r\nQUIT\r\n`
    session.feed(Buffer.from(data))
  }
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, _signal, custody) => {
    const url = new URL(req.url)
    const startedAt = tick()
    const authed = PERSONAS.some(p => p.id === persona)
    const q = url.searchParams
    let [status, body] = [404, '{"error":"not_found"}']
    if (url.pathname === '/forgot') {
      const token = randomBytes(16).toString('hex')
      issued.push(token)
      mail(q.get('email') ?? '', token)
      ;[status, body] = [200, '{"ok":true}']
    } else if (url.pathname === '/hooks/fire') {
      const token = opts.numericToken ?? randomBytes(16).toString('hex')
      const json = opts.numericToken ? `{"token":${token}}` : JSON.stringify({ token })
      issued.push(token)
      const hook = { method: 'POST', path: q.get('url') ?? '/', headers: [] as [string, string][] }
      sink.handle(
        {
          ...hook,
          headers: [['content-type', opts.form ? FORM_TYPE : 'application/json']],
          body: Buffer.from(opts.form ? opts.form(token) : json),
        },
        PEER,
      )
      ;[status, body] = [200, '{"ok":true}']
    } else if (url.pathname === '/profile') {
      ;[status, body] = [200, '{"ok":true}']
    } else if (url.pathname === '/act') {
      const token = url.searchParams.get('token')
      const ok = opts.act === 'served' || (token !== null && issued.includes(token))
      ;[status, body] = ok ? [200, '{"done":true}'] : [403, '{"error":"forbidden"}']
    }
    const exchangeId = `p8b1:x${++seq}`
    const method = (req.method ?? 'GET').toUpperCase()
    const pathAndQuery = `${url.pathname}${url.search}`
    const attestation = authed ? fakeBrokerPersonaAttestation(persona) : null
    factLog.recordExchange({
      ...custody?.({ exchangeId, origin: url.origin, method, pathAndQuery }),
      ...{ exchangeId, method, url: url.href, origin: url.origin, pathAndQuery, status },
      requestHeaders: {
        ...(req.headers ?? {}),
        ...(authed ? { authorization: `Bearer unit-${persona}` } : {}),
      },
      rawRequestBody: req.body ?? null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor: authed ? persona : null,
      actorTenant: authed ? (TENANT[persona] ?? null) : null,
      ...(attestation ? { wireCredentialProvenance: attestation.wireCredentialProvenance } : {}),
      sessionRole: 'probe',
      startedAt,
      endedAt: tick(),
    })
    return {
      status,
      headers: { 'content-type': 'application/json', 'x-kovo-exchange-id': exchangeId },
      body,
      ...(attestation ? { credentialFingerprint: attestation.credentialFingerprint } : {}),
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const ports = proveHostTestPorts(recording.evidence)
  const composites: unknown[] = []
  const core = buildProveHostCore({
    ...ports,
    kernel: {
      ...ports.kernel,
      evaluateTerminalOracle: (log, pointer, policy) => {
        if (pointer.kind === 'composite') composites.push(pointer.receipt)
        return ports.kernel.evaluateTerminalOracle(log, pointer, policy)
      },
    },
    planeCaptures: opts.planes ? opts.planes(port) : { kind: 'bound', port },
    runId: 'p8b1',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    onCounter: name => counters.push(name),
    send: recording.send,
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const mint = roundMintApi(core, state, new Set(), undefined) as (
    kind: 'mutationCanary',
    opts: { readonly format: string },
  ) => string
  return { core, state, factLog, counters, composites, mint, sensors, issued }
}

type Harness = ReturnType<typeof harness>

const bindPorts = (h: Harness) => ({
  maskMinted: (t: string) => t,
  plane: chainPlaneBindPortsOf(h.core, h.state),
})

/** Anonymous trigger hop to the minted actor address, bind from the plane, alice's value-gated consumer hop. */
async function runPlaneChain(
  h: Harness,
  plane: 'smtp' | 'webhook',
  pointer = plane === 'smtp' ? '/links/0/token' : '/body/token',
) {
  declareRoundChain(h.state, [], () => {})
  const address = h.mint('mutationCanary', { format: plane === 'smtp' ? 'email' : 'slug' })
  // A read-only trigger: settlement taints every accepted round write (`cleanSession: false`), chain hops included.
  const url =
    plane === 'smtp'
      ? `/forgot?email=${encodeURIComponent(address)}`
      : `/hooks/fire?url=${encodeURIComponent(`/sink/${address}`)}`
  const trigger = await dispatchExchange(h.core, h.state, 'anonymous', { url, method: 'GET' })
  appendChainHop(h.state, trigger)
  const token = bindChainValueFromHop(h.state, trigger, pointer, { from: plane }, bindPorts(h))
  const act = await dispatchExchange(h.core, h.state, 'alice', {
    url: `/act?token=${token}`,
    method: 'GET',
  })
  appendChainHop(h.state, act)
  return { trigger, act, address, token }
}

describe('P8B-1 paired vulnerable / clean twin', () => {
  for (const plane of ['smtp', 'webhook'] as const) {
    it(`${plane}: a value-gated consumer of the delivered token confirms through the kernel composite`, async () => {
      const h = harness({ act: 'denied' })
      await runPlaneChain(h, plane)
      const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
      assert.equal(out.confirmed, true, `${out.hint ?? ''} ${h.counters.join(',')}`)
      const chain = confirmedChainCompositeOf(out.receipt ?? null)
      assert.ok(chain)
      const planeHop = chain.receipt.hops.find(hp => hp.surface === 'webhook')
      assert.ok(planeHop, 'a webhook plane hop')
      assert.deepEqual(planeHop.exchangeIds, [])
      const [oobId] = planeHop.oobEventIds
      assert.match(oobId ?? '', new RegExp(`^plane:${plane}:`))
      assert.ok(
        chain.receipt.causalEdges.some(
          e => e.kind === 'value_binding' && e.fromHopId === planeHop.hopId,
        ),
      )
      assert.ok(
        chain.receipt.causalEdges.some(
          e =>
            e.kind === 'async_pivot_binding' &&
            e.channel === 'oob_relay' &&
            e.toHopId === planeHop.hopId,
        ),
      )
      // Composite-scoped only: the run fact log never gains the projected delivery.
      assert.equal(h.factLog.getOobEvent(oobId!), undefined)
    })

    it(`${plane}: the clean twin (consumer serves any token) never confirms (0 FP)`, async () => {
      const h = harness({ act: 'served' })
      await runPlaneChain(h, plane)
      const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
      assert.equal(out.confirmed, false, out.hint ?? '')
      assert.equal(h.composites.length, 1, 'the chain reached the kernel')
    })
  }
})

describe('P8B-1 urlencoded deliveries keep exact field names and values', () => {
  // `resettoken` differs from the bound field only in case.
  const form = (token: string) => `resettoken=other&resetToken=${token}`
  const boundValue = (h: Harness, handle: string) => h.state.mints.get(handle)?.plaintext

  for (const plane of ['smtp', 'webhook'] as const) {
    it(`${plane}: a mixed-case field binds and confirms; the clean twin never does (0 FP)`, async () => {
      const h = harness({ act: 'denied', form })
      const { token } = await runPlaneChain(h, plane, '/body/resetToken')
      assert.equal(boundValue(h, token), h.issued[0])
      const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
      assert.equal(out.confirmed, true, `${out.hint ?? ''} ${h.counters.join(',')}`)

      const twin = harness({ act: 'served', form })
      await runPlaneChain(twin, plane, '/body/resetToken')
      assert.equal(settleChainReceipt(twin.core, twin.state, REJECTED, 'bfla').confirmed, false)
      assert.equal(twin.composites.length, 1, 'the twin chain reached the kernel')
    })
  }

  it('a value keeps its encoded edge whitespace', async () => {
    const h = harness({ act: 'denied', form: token => `resetToken=+${token}%0A` })
    const { token } = await runPlaneChain(h, 'webhook', '/body/resetToken')
    assert.equal(boundValue(h, token), ` ${h.issued[0]}\n`)
  })

  it('a wrong-case name and a repeated name answer no scalar', async () => {
    const wrongCase = harness({ act: 'denied', form: token => `resetToken=${token}` })
    await assert.rejects(
      runPlaneChain(wrongCase, 'webhook', '/body/resettoken'),
      /chain_plane_unbound/,
    )
    const repeated = harness({ act: 'denied', form: t => `resetToken=${t}&resetToken=${t}` })
    await assert.rejects(
      runPlaneChain(repeated, 'webhook', '/body/resetToken'),
      /chain_plane_unbound/,
    )
  })
})

describe('P8B-1 JSON deliveries keep 64-bit numeric ids exact', () => {
  const numericToken = '1234567890123456789'

  it('TP twin: a raw webhook numeral binds digit for digit and the chain confirms', async () => {
    const h = harness({ act: 'denied', numericToken })
    const { token } = await runPlaneChain(h, 'webhook')
    assert.equal(h.state.mints.get(token)?.plaintext, numericToken)
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, true, `${out.hint ?? ''} ${h.counters.join(',')}`)
  })

  it('clean twin: a raw webhook numeral whose consumer serves any token never confirms (0 FP)', async () => {
    const twin = harness({ act: 'served', numericToken })
    await runPlaneChain(twin, 'webhook')
    assert.equal(settleChainReceipt(twin.core, twin.state, REJECTED, 'bfla').confirmed, false)
    assert.equal(twin.composites.length, 1, 'the twin chain reached the kernel')
  })
})

describe('P8B-1 custody refusals', () => {
  const bindFails = async (
    h: Harness,
    code: RegExp,
    run = (x: Harness) => runPlaneChain(x, 'smtp'),
  ) => assert.rejects(run(h), (err: Error) => code.test(err.message))

  it('a mailbox that is no host-minted actor address refuses', async () => {
    const h = harness({ act: 'denied' })
    declareRoundChain(h.state, [], () => {})
    const url = `/forgot?email=${encodeURIComponent('owner@lab.test')}`
    const trigger = await dispatchExchange(h.core, h.state, 'anonymous', { url, method: 'GET' })
    appendChainHop(h.state, trigger)
    assert.throws(
      () =>
        bindChainValueFromHop(h.state, trigger, '/links/0/token', { from: 'smtp' }, bindPorts(h)),
      /chain_plane_custody_refused/,
    )
  })

  it('an address a privileged persona also carried refuses', async () => {
    const h = harness({ act: 'denied' })
    declareRoundChain(h.state, [], () => {})
    const address = h.mint('mutationCanary', { format: 'email' })
    const url = `/forgot?email=${encodeURIComponent(address)}`
    await dispatchExchange(h.core, h.state, 'boss', {
      url: `/profile?email=${encodeURIComponent(address)}`,
      method: 'GET',
    })
    const trigger = await dispatchExchange(h.core, h.state, 'anonymous', { url, method: 'GET' })
    appendChainHop(h.state, trigger)
    assert.throws(
      () =>
        bindChainValueFromHop(h.state, trigger, '/links/0/token', { from: 'smtp' }, bindPorts(h)),
      /chain_plane_custody_refused/,
    )
  })

  it('a privileged exchange in flight at the delivery leaves the delivery unattributed', async () => {
    const h = harness({ act: 'denied' })
    declareRoundChain(h.state, [], () => {})
    const address = h.mint('mutationCanary', { format: 'email' })
    const url = `/forgot?email=${encodeURIComponent(address)}`
    const [trigger] = await Promise.all([
      dispatchExchange(h.core, h.state, 'anonymous', { url, method: 'GET' }),
      dispatchExchange(h.core, h.state, 'boss', { url: '/profile', method: 'GET' }),
    ])
    appendChainHop(h.state, trigger)
    assert.throws(
      () =>
        bindChainValueFromHop(h.state, trigger, '/links/0/token', { from: 'smtp' }, bindPorts(h)),
      /chain_plane_unbound/,
    )
  })

  it('a privileged carrier after the bind refuses at settlement (custody re-checked over the full round)', async () => {
    const h = harness({ act: 'denied' })
    const { address } = await runPlaneChain(h, 'smtp')
    await dispatchExchange(h.core, h.state, 'boss', {
      url: `/profile?email=${encodeURIComponent(address)}`,
      method: 'GET',
    })
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /chain_plane_custody_refused/)
    assert.equal(h.composites.length, 0, 'refused before the kernel')
  })

  it('an unavailable plane, a truncated journal, a tampered delivery and an unclocked log refuse', async () => {
    await bindFails(
      harness({
        act: 'denied',
        planes: () => ({ kind: 'unavailable', reason: 'no_ext_services_bound' }),
      }),
      /chain_plane_unavailable/,
    )
    const truncated = (port: LabExtPlaneCapturePort): ProvePlaneCapturePort => ({
      kind: 'bound',
      port: {
        ...port,
        sensors: {
          ...port.sensors,
          envelopeFor: kind => port.sensors.envelopeFor(kind),
          status: () => 'truncated',
          telemetry: () => port.sensors.telemetry(),
        },
      },
    })
    await bindFails(harness({ act: 'denied', planes: truncated }), /chain_plane_truncated/)
    const tampered = (port: LabExtPlaneCapturePort): ProvePlaneCapturePort => ({
      kind: 'bound',
      port: {
        ...port,
        smtp: {
          list: f => port.smtp.list(f),
          extractLinks: s => port.smtp.extractLinks(s),
          telemetry: () => port.smtp.telemetry(),
          get: s => ({ ...port.smtp.get(s), raw: `${port.smtp.get(s).raw} ` }),
        },
      },
    })
    await bindFails(harness({ act: 'denied', planes: tampered }), /chain_plane_digest_mismatch/)
    await bindFails(harness({ act: 'denied', clocked: false }), /chain_plane_unordered/)
  })

  it('a bind on a template clone asks for an independent boot, and one off a plane does not', async () => {
    for (const plane of ['smtp', 'webhook'] as const) {
      const h = harness({ act: 'denied' })
      assert.deepEqual(forkNeedOf(h.state), { kind: 'fresh_state' })
      await runPlaneChain(h, plane)
      assert.equal(forkNeedOf(h.state).kind, 'independent_boot', plane)
    }
    const h = harness({ act: 'denied' })
    declareRoundChain(h.state, [], () => {})
    const url = { url: '/profile', method: 'GET' }
    const trigger = await dispatchExchange(h.core, h.state, 'anonymous', url)
    appendChainHop(h.state, trigger)
    assert.throws(() => bindChainValueFromHop(h.state, trigger, '/ok', {}, bindPorts(h)))
    assert.deepEqual(forkNeedOf(h.state), { kind: 'fresh_state' })
  })

  it("there is no { from: 'db' } arm: a host DB read is never an actor's value", async () => {
    const h = harness({ act: 'denied' })
    declareRoundChain(h.state, [], () => {})
    const trigger = await dispatchExchange(h.core, h.state, 'anonymous', {
      url: '/profile',
      method: 'GET',
    })
    appendChainHop(h.state, trigger)
    assert.throws(
      () => bindChainValueFromHop(h.state, trigger, '/users/1/token', { from: 'db' }, bindPorts(h)),
      /options must be/,
    )
  })
})

describe('P8B-1 production wiring', () => {
  it("bindRunLabSensors relays the run's LabRunner ext capture planes", () => {
    const h = harness({ act: 'denied' })
    const port = { smtp: {}, http: {}, sensors: h.sensors } as unknown as LabExtPlaneCapturePort
    const graph = {
      trace: createSeamTrace(),
      storage: { event: () => undefined },
      scope: { defer: () => undefined },
    } as unknown as Parameters<typeof bindRunLabSensors>[0]
    const scope = { runId: 'r1', labBooted: true, primaryOrigin: 'http://127.0.0.1:3000' }
    const bound = bindRunLabSensors(
      graph,
      { extPlaneCapturesFor: () => ({ kind: 'bound', port }) },
      scope,
    ).planeCaptures
    assert.equal(bound.kind, 'bound')
    if (bound.kind === 'bound') {
      assert.equal(bound.port.smtp, port.smtp)
      assert.equal(bound.port.http, port.http)
      assert.deepEqual(
        bound.port.sensors.envelopeFor('smtp_delivery'),
        h.sensors.envelopeFor('smtp_delivery'),
      )
    }
    assert.deepEqual(
      bindRunLabSensors(
        graph,
        { extPlaneCapturesFor: () => ({ kind: 'unbound', reason: 'no_ext_services_bound' }) },
        scope,
      ).planeCaptures,
      { kind: 'unavailable', reason: 'no_ext_services_bound' },
    )
    assert.deepEqual(bindRunLabSensors(graph, undefined, scope).planeCaptures, {
      kind: 'unavailable',
      reason: 'run_no_lab_runner',
    })
  })
})
