/**
 * Rung-1 loopback (< 5s): `coding-prove` host OOB custody, single-hop receipt target selection, builtin wrapper-prefix
 * interception and the RBAC missing-premise witness-count diagnostic.
 *
 *   (a) `kovo.mint('oobCanary')` substitutes to a REAL loopback broker callback URL; a vulnerable 127.0.0.1 target that
 *       fetches it (and echoes the per-token readback secret) confirms `oob_custody` with the host-recorded OOB event
 *       cited on the receipt, while a clean twin that never fetches, a probe-first twin (TWIN_FIRST) and a blind
 *       fetcher (the pinned P2-2B-5 Tier-B recall gap) all reject.
 *   (b) a `single_hop` round with `setup` + `probe` + trailing `control` targets the probe exchange, and auxiliary tags
 *       never ride the transcript's default `probe` arm.
 *   (c) `timeout 120 kovo-run --help` (and stacked `env` / `timeout -k`) parses as the host builtin.
 *   (d) `missing_role_restriction_premise` surfaces `denialWitnessCount=0`.
 *   (e) an `oob_custody` round that never calls `kovo.mint('oobCanary')` rejects `oob_missing_live_mint` + usage.
 *   (f) a compiled two-step `ctx.prove.oob` create -> trigger round (per-arm `{{created.id}}` continuation, independent
 *       live + inert carriers) confirms on a vulnerable target, rejects on a silent clean twin (0 FP), and a missing
 *       inert carrier rejects `oob_control_missing` with the assembly-eligibility diagnostic.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import '../src/server/storage/oob-relay.ts'
import type { TerminalOraclePointerRef } from '../src/server/terminal-oracle-registry.ts'
import { kovoRunChain } from '../scripts/lib/kovo-run-prove-script.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
  NO_ROLE_DENIAL_WITNESSES,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  bindBrokerOobCustody,
  OOB_MINT_USAGE,
} from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_MS } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  settleTerminalOracle,
  type TerminalEvidenceExchange,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import {
  NO_SESSION_JARS,
  attestedPersonas,
  proveHostTestPorts,
  boundRoleWitnessTestPort,
} from './helpers/prove-host-test-ports.ts'
import { recordedEvidence } from './helpers/real-never-casts.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { NO_REDEEMED_TOKEN_BROKER } from '../src/server/verify/coding-prove/prove-redeemed-token-custody.ts'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { TEST_SOURCE_REPO } from './helpers/source-repo.ts'
import { valueOf } from './helpers/result-arms.ts'

type TargetMode = 'vulnerable' | 'delayed' | 'prefetch' | 'clean' | 'blind'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

const OOB_SCRIPT = `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: inert } }))
  await kovo.probe(() => kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: live } }))
`

const PROBE_FIRST_SCRIPT = `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.probe(() => kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: live } }))
  await kovo.control('benignControl', () => kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: inert } }))
`

let broker: CanaryBroker
let target: Server
let targetOrigin = ''
let mode: TargetMode = 'vulnerable'
/** The run the target's egress preamble binds (set by `proveOob`). */
let liveRunId = ''
const hooks = new Map<string, string>()
/**
 * The target's own outbound egress, attested the way the lab egress relay stamps it: the host-HMAC preamble bound to
 * the live run (`peerAttestation: attested`), so a real external callback is never a host self-hit.
 */
function targetEgressHeaders(runId: string): Record<string, string> {
  const [name = '', value = ''] = labEgressPreambleHeaderLine({
    runId,
    containerId: 'c-target',
    connId: 'k1',
  })
    .trim()
    .split(': ')
  return { [name]: value }
}

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  target = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      void (async () => {
        const bodyUrl = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
        // Two-step webhook: create stores the URL (201 + id, no fetch); deliver fetches the stored URL.
        if (req.url === '/api/hooks') {
          const id = `h${hooks.size + 1}`
          hooks.set(id, bodyUrl)
          res.writeHead(201, { 'content-type': 'application/json' })
          return void res.end(JSON.stringify({ id }))
        }
        const deliver = /^\/api\/hooks\/([^/]+)\/deliver$/.exec(req.url ?? '')
        const url = deliver ? (hooks.get(decodeURIComponent(deliver[1]!)) ?? '') : bodyUrl
        let fetched = ''
        // The prefetch twin calls the broker back on the inert token its `.invalid` twin URL carries.
        const inertToken = /^https:\/\/(kovo-canary-[0-9a-f]{32})\.invalid\/$/.exec(url)?.[1]
        if (mode === 'prefetch' && inertToken) {
          const base = broker.listenerInfo().effectiveBaseUrl
          assert.ok(base)
          setTimeout(() => {
            const headers = targetEgressHeaders(liveRunId)
            void fetch(`${base}/c/${inertToken}`, {
              headers,
              signal: AbortSignal.timeout(2_000),
            }).then(hit => {
              assert.equal(hit.status, 200)
            })
          }, 40)
        }
        // The vulnerable / blind targets fetch any absolute URL server-side; the clean twin never does.
        if (mode !== 'clean' && /^https?:\/\//.test(url) && !url.includes('/...?x=')) {
          if (mode === 'delayed' || mode === 'prefetch')
            await new Promise(resolve => setTimeout(resolve, 60))
          else {
            // The kernel window is strictly after the probe send (ms clock); a loopback hop can land in the same ms.
            const arrivedAt = Date.now()
            while (Date.now() <= arrivedAt) await new Promise(resolve => setTimeout(resolve, 1))
          }
          const headers = targetEgressHeaders(liveRunId)
          fetched = await (await fetch(url, { headers, signal: AbortSignal.timeout(2_000) })).text()
        }
        res.writeHead(url.includes('://') ? 200 : 403, { 'content-type': 'application/json' })
        res.end(
          JSON.stringify({
            ok: true,
            ...(['vulnerable', 'delayed', 'prefetch'].includes(mode) ? { preview: fetched } : {}),
          }),
        )
      })().catch(err => {
        if (!res.headersSent) res.statusCode = 500
        res.end(String(err))
      })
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

/** Single-hop loopback send recording every hop into `factLog` (seam transport parity). */
function loopbackSend(
  factLog: HostFactLog,
  runId: string,
  probeClockOffsetMs = 0,
): CodingProveHostOptions['send'] {
  let seq = 0
  return async (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
    const url = new URL(req.url)
    const startedAt = Date.now() - (req.body?.includes('/r/') ? probeClockOffsetMs : 0)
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
      brokerReq,
      {
        ...brokerReq,
        personaHandle: null,
        status: res.status,
        reqHeaders: brokerReq.headers,
        respHeaders,
        body,
        bodyTruncated: false,
        durationMs: Date.now() - startedAt,
      },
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

/** The real broker port; `drainMs` narrows the host drain window (a silent target otherwise waits it out in full). */
function brokerPort(runId: string, drainMs?: number): CodingProveHostOptions['oobCustody'] {
  const port = bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET)
  if (port.kind !== 'bound' || drainMs === undefined) return port
  return {
    ...port,
    drainOobEvents: (tokens, bound) =>
      port.drainOobEvents(tokens, {
        ...bound,
        deadlineMs: Math.min(bound.deadlineMs, Date.now() + drainMs),
      }),
  }
}

async function proveOob(
  runId: string,
  targetMode: TargetMode,
  drainMs?: number,
  script = OOB_SCRIPT,
  probeClockOffsetMs = 0,
  settle: { readonly oracle: string; readonly factLog: 'bound' | 'unbound' } = {
    oracle: 'oob_custody',
    factLog: 'bound',
  },
) {
  mode = targetMode
  liveRunId = runId
  const factLog = createProveHostFactLog()
  const recording = bindRecordedEvidence(factLog, loopbackSend(factLog, runId, probeClockOffsetMs))
  const real = createProveHostKernel()
  /** Terminal receipt evaluations (`single_hop` -> `verifyReceipt`): an OOB round must make none. */
  const receiptCalls: string[] = []
  const kernel: typeof real = {
    ...real,
    evaluateTerminalOracle: (log, ref, policy) => {
      receiptCalls.push(ref.kind)
      return real.evaluateTerminalOracle(log, ref, policy)
    },
  }
  const host = createCodingProveHost({
    runHorizon: { kind: 'unbounded', reason: 'test_round_timeout_only' },
    accountStanding: { kind: 'incomplete', why: 'no_set_up_record' },
    runId,
    targetOrigin,
    personas: attestedPersonas([...PERSONAS]),
    send: recording.send,
    evidence:
      settle.factLog === 'bound'
        ? recording.evidence
        : { kind: 'unbound', reason: 'test_no_fact_log' },
    runtime: liveHostRuntime,
    kernel,
    endSession: NO_SESSION_JARS,
    sessionEndingRounds: { kind: 'unavailable', reason: 'test_no_run_broker' },
    redeemedTokens: NO_REDEEMED_TOKEN_BROKER,
    oobCustody: brokerPort(runId, drainMs),
    sourceRepo: TEST_SOURCE_REPO,
    declaredRoutes: { kind: 'unavailable', reason: 'test_no_declared_routes' },
    kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    forkRoleWitnesses: { kind: 'unavailable', reason: 'test_no_role_denial_ledger' },
    browserPort: { kind: 'unavailable', reason: 'test_no_rendered_browser' },
    sendWebsocket: { kind: 'unavailable', reason: 'test_no_websocket_transport' },
    originQuiesce: proveHostTestPorts().originQuiesce,
    fsSentinels: proveHostTestPorts().fsSentinels,
    credentialVault: proveHostTestPorts().credentialVault,
    targetLogs: proveHostTestPorts().targetLogs,
    dbSnapshots: proveHostTestPorts().dbSnapshots,
    planeCaptures: proveHostTestPorts().planeCaptures,
    statementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
    forkUniverse: proveHostTestPorts().forkUniverse,
  })
  const outcome = await host.runProofScript({ oracle: settle.oracle, script })
  assert.deepEqual(receiptCalls, [], `${settle.oracle}: an OOB round never reaches verifyReceipt`)
  return { outcome, factLog }
}

/** A synth `ctx.prove.oob` create -> trigger claim compiled onto its real `kovo-run --prove` proof script. */
function twoStepScript(): string {
  const oob = {
    persona: 'alice',
    inject: { method: 'POST', path: '/api/hooks', json: { url: '{{oobUrl}}' } },
    trigger: { method: 'POST', path: '/api/hooks/{{created.id}}/deliver' },
  }
  const [step] = kovoRunChain([
    { tool: 'verify_finding', args: { script: `await ctx.prove.oob(${JSON.stringify(oob)})` } },
  ])
  assert.equal(step?.tool, 'kovo_prove')
  assert.equal(step.args['oracle'], 'oob_custody')
  return String(step.args['script'])
}

describe('(a) real host OOB custody for kovo.mint("oobCanary")', () => {
  it('mints a routable loopback broker callback URL (and a non-routable .invalid inert twin URL)', async () => {
    const port = bindBrokerOobCustody(broker, 'oob-mint-shape', targetOrigin, OOB_DIRECT_TARGET)
    assert.equal(port.kind, 'bound')
    const live = valueOf(port.mintOobCallback('live', SECRET_READBACK_REPLY))
    const inert = valueOf(port.mintOobCallback('inert', SECRET_READBACK_REPLY))
    assert.match(live.value, /^http:\/\/127\.0\.0\.1:\d+\/r\/kovo-canary-[0-9a-f]{32}$/)
    assert.ok(live.value.endsWith(live.token))
    assert.equal(inert.value, `https://${inert.token}.invalid/`)
    assert.equal(broker.carrierRoleOf(inert.token, 'oob-mint-shape'), 'inert')
    assert.equal(broker.carrierRoleOf(live.token, 'oob-mint-shape'), 'live')
    assert.equal((await fetch(live.value)).status, 200, 'the minted URL is a live broker route')
  })

  it('a vulnerable fetcher confirms oob_custody with host-recorded oobEventIds on the receipt', async () => {
    const { outcome, factLog } = await proveOob('oob-vuln', 'vulnerable')
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    const round = (outcome.receipt?.['round2'] ?? outcome.receipt?.['round1']) as Record<
      string,
      unknown
    >
    const ids = round['oobEventIds'] as string[]
    assert.equal(ids.length, 1)
    const event = factLog.listOobEvents().find(e => e.id === ids[0])
    assert.ok(event?.delivered, 'the cited OOB event is the host-recorded broker callback')
  })

  for (const oracle of ['oob', 'ssrf', 'blind_ssrf', 'xxe', 'blind_oob']) {
    it(`alias ${oracle}: the causal verdict confirms the fetcher and rejects its clean twin`, async () => {
      const settle = { oracle, factLog: 'bound' } as const
      const vuln = await proveOob(`${oracle}-v`, 'vulnerable', undefined, OOB_SCRIPT, 0, settle)
      assert.equal(vuln.outcome.confirmed, true, `${vuln.outcome.reasonCode}`)
      const clean = await proveOob(`${oracle}-c`, 'clean', 150, OOB_SCRIPT, 0, settle)
      assert.equal(clean.outcome.confirmed, false)
      assert.equal(clean.outcome.reasonCode, 'oob_no_connection_hit')
      assert.equal(clean.factLog.listOobEvents().length, 0)
    })
  }

  it('an OOB round with no bound fact log fails closed as fact_log_unbound, even on a vulnerable target', async () => {
    const { outcome, factLog } = await proveOob(
      'oob-unbound-log',
      'vulnerable',
      150,
      OOB_SCRIPT,
      0,
      {
        oracle: 'oob_custody',
        factLog: 'unbound',
      },
    )
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'fact_log_unbound')
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('blind_exec settles on its own causal arm, never the terminal one', () => {
    assert.equal(resolveOracleRoute('blind_exec')?.settlement, 'blind_exec_sentinel')
  })

  it('T1: probe before its benign control rejects control_twin_unordered with control-first advice (TWIN_FIRST)', async () => {
    // P2-2B-5: the causal kernel credits only a control-first twin; a probe-first round is never a confirmation.
    const { outcome } = await proveOob(
      'oob-trailing-vuln',
      'delayed',
      undefined,
      PROBE_FIRST_SCRIPT,
    )
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'control_twin_unordered')
    assert.match(outcome.hint ?? '', /control BEFORE the probe/)
  })

  it('T2: delayed inert-token prefetch still rejects after the full control watch (0 FP)', async () => {
    const { outcome, factLog } = await proveOob('oob-trailing-prefetch', 'prefetch')
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'oob_benign_control_fired')
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('T3: a probe-first clean twin has no callback and no confirmation (0 FP)', async () => {
    const { outcome, factLog } = await proveOob(
      'oob-trailing-clean',
      'clean',
      150,
      PROBE_FIRST_SCRIPT,
    )
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'control_twin_unordered')
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('T4: an inert mint re-wrapped in another URL is still the control (mint custody role, not value text)', async () => {
    const script = `
      const live = kovo.mint('oobCanary')
      const inert = kovo.mint('oobCanary', { carrier: 'inert' })
      await kovo.control(() =>
        kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: 'http://127.0.0.1/...?x=' + inert } }))
      await kovo.probe(() => kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: live } }))
    `
    const { outcome } = await proveOob('oob-wrapped-inert', 'vulnerable', undefined, script)
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
  })

  it('T5: a probe whose recorded clock precedes its control-first twin rejects oob_control_unordered (0 FP)', async () => {
    // A measured transport clock offset backdates the probe past its control: the causal leaf refuses a reversed twin.
    const { outcome, factLog } = await proveOob(
      'oob-long-probe',
      'vulnerable',
      undefined,
      OOB_SCRIPT,
      PROVE_OOB_DRAIN_MS + 150,
    )
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'oob_control_unordered')
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('T6: compiled two-step create -> trigger with live + inert carriers confirms on a vulnerable target', async () => {
    const script = twoStepScript()
    assert.match(
      script,
      /oobControlCreated = await kovo\.control\(async \(\) => [^\n]*oobInert[^\n]*\nawait kovo\.control\("afterRead", /,
    )
    assert.match(
      script,
      /oobProbeCreated = \(await kovo\.probe\(async \(\) => [^\n]*oobLive[^\n]*\)\.probe\nawait kovo\.control\("afterRead", /,
    )
    const { outcome, factLog } = await proveOob(
      'oob-two-step-vuln',
      'vulnerable',
      undefined,
      script,
    )
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    const round = (outcome.receipt?.['round2'] ?? outcome.receipt?.['round1']) as Record<
      string,
      unknown
    >
    const ids = round['oobEventIds'] as string[]
    assert.equal(ids.length, 1)
    assert.ok(factLog.listOobEvents().some(e => e.id === ids[0] && e.delivered))
  })

  it('T7: the identical two-step flow on a silent clean twin rejects (0 FP)', async () => {
    const { outcome, factLog } = await proveOob('oob-two-step-clean', 'clean', 150, twoStepScript())
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'oob_no_connection_hit')
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('T8: a two-step callback with no inert carrier sent rejects oob_control_missing + arm hint', async () => {
    const script = `
      const live = kovo.mint('oobCanary')
      kovo.mint('oobCanary', { carrier: 'inert' })
      const c = await kovo.control(() => kovo.user('alice').fetch('/api/hooks', { method: 'POST', json: { url: 'none' } }))
      await kovo.control('afterRead', async () => kovo.user('alice').fetch('/api/hooks/' + (await c.json()).id + '/deliver', { method: 'POST' }))
      let p
      await kovo.probe(async () => (p = await kovo.user('alice').fetch('/api/hooks', { method: 'POST', json: { url: live } })), {
        after: async () => kovo.user('alice').fetch('/api/hooks/' + (await p.json()).id + '/deliver', { method: 'POST' }) })
    `
    const { outcome, factLog } = await proveOob(
      'oob-two-step-no-inert',
      'vulnerable',
      undefined,
      script,
    )
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'oob_control_missing')
    const hint = outcome.hint ?? ''
    assert.match(hint, /minted but never sent in a recorded request/)
    assert.match(hint, /create -> trigger flow run the control arm's create/)
    assert.ok(!/kovo-canary-[0-9a-f]/.test(hint), 'the diagnostic never echoes a minted token')
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('a clean twin that never fetches rejects (0 FP) and records no OOB event', async () => {
    const { outcome, factLog } = await proveOob('oob-clean', 'clean', 150)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'oob_no_connection_hit')
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('a blind fetcher (callback, no readback echo) confirms its probe-exclusive Tier-B IMDS sentinel', async () => {
    // The causal tier settles the control-first watch on a direct trigger and credits the probe-exclusive sentinel.
    const { outcome, factLog } = await proveOob('oob-blind', 'blind')
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    const events = factLog.listOobEvents()
    assert.ok(events.length >= 1, 'the confirmation cites host-recorded OOB events')
    for (const e of events) assert.match(JSON.stringify(e), /"tier":"internal_imds_boundary"/)
  })

  it('an oob_custody round without kovo.mint("oobCanary") rejects oob_missing_live_mint with mint usage', async () => {
    mode = 'vulnerable'
    const runId = 'oob-no-mint'
    const factLog = createProveHostFactLog()
    const recording = bindRecordedEvidence(factLog, loopbackSend(factLog, runId))
    const host = createCodingProveHost({
      runHorizon: { kind: 'unbounded', reason: 'test_round_timeout_only' },
      accountStanding: { kind: 'incomplete', why: 'no_set_up_record' },
      runId,
      targetOrigin,
      personas: attestedPersonas([...PERSONAS]),
      send: recording.send,
      evidence: recording.evidence,
      runtime: liveHostRuntime,
      kernel: createProveHostKernel(),
      endSession: NO_SESSION_JARS,
      sessionEndingRounds: { kind: 'unavailable', reason: 'test_no_run_broker' },
      redeemedTokens: NO_REDEEMED_TOKEN_BROKER,
      oobCustody: brokerPort(runId, 150),
      sourceRepo: TEST_SOURCE_REPO,
      declaredRoutes: { kind: 'unavailable', reason: 'test_no_declared_routes' },
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
      forkRoleWitnesses: { kind: 'unavailable', reason: 'test_no_role_denial_ledger' },
      browserPort: { kind: 'unavailable', reason: 'test_no_rendered_browser' },
      sendWebsocket: { kind: 'unavailable', reason: 'test_no_websocket_transport' },
      originQuiesce: proveHostTestPorts().originQuiesce,
      fsSentinels: proveHostTestPorts().fsSentinels,
      credentialVault: proveHostTestPorts().credentialVault,
      targetLogs: proveHostTestPorts().targetLogs,
      dbSnapshots: proveHostTestPorts().dbSnapshots,
      planeCaptures: proveHostTestPorts().planeCaptures,
      statementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
      forkUniverse: proveHostTestPorts().forkUniverse,
    })
    const script = `await kovo.probe(() => kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: '/x' } }))`
    const outcome = await host.runProofScript({ oracle: 'oob_custody', script })
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'oob_missing_live_mint')
    assert.ok(
      outcome.hint?.includes(OOB_MINT_USAGE),
      `hint carries mint usage: ${outcome.hint ?? ''}`,
    )
    assert.equal(factLog.listOobEvents().length, 0)
  })

  it('an unavailable broker settles glue verify_backend_unavailable, never a refutation', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'oob-unbound',
      targetOrigin,
      personas: attestedPersonas([...PERSONAS]),
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })
    const outcome = await host.runProofScript({ oracle: 'oob_custody', script: OOB_SCRIPT })
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'verify_backend_unavailable')
  })
})

const ORIGIN = 'http://127.0.0.1:9'
const ex = (
  exchangeId: string,
  method: string,
  pathAndQuery: string,
  status: number,
  roleTag?: string,
): TerminalEvidenceExchange => ({
  exchangeId,
  origin: ORIGIN,
  method,
  pathAndQuery,
  status,
  actorPersona: 'alice',
  actorRole: 'member',
  roleTag,
})

function spyKernel() {
  const calls: TerminalOraclePointerRef[] = []
  const real = createKernel()
  const kernel = {
    ...real,
    evaluateTerminalOracle: (_fl: HostFactLog, ref: TerminalOraclePointerRef) => {
      calls.push(ref)
      return { confirmed: false, kind: ref.kind, familyOrRule: 'spy', reason: 'spy_rejected' }
    },
  } as typeof real
  return { kernel, calls }
}

describe('(b) single-hop receipt target + auxiliary tag arms', () => {
  const settle = (exchanges: readonly TerminalEvidenceExchange[]) => {
    const { kernel, calls } = spyKernel()
    const res = settleTerminalOracle(
      {
        kernel,
        evidence: recordedEvidence(exchanges),
        runId: 'r',
        kernelVulnClassOf: () => 'path_traversal',
      },
      { oracle: 'file_boundary' },
      exchanges,
      undefined,
    )
    const ref = calls[0]
    return { res, ref: ref?.kind === 'single_hop' ? ref : undefined }
  }

  it('setup + probe + trailing control targets the probe; setup / control never ride the probe arm', () => {
    const { ref } = settle([
      ex('s1', 'POST', '/api/files', 201, 'setup'),
      ex('p1', 'GET', '/api/files/download?name=..%2f..%2fsentinel', 200, 'probe'),
      ex('c1', 'GET', '/api/files/download?name=..%2f..%2fsentinel', 403, 'control'),
    ])
    assert.ok(ref)
    const receipt = ref.receipt as { target: { method: string; pathAndQuery: string } }
    assert.deepEqual(receipt.target.method, 'GET')
    assert.equal(receipt.target.pathAndQuery, '/api/files/download?name=..%2f..%2fsentinel')
    assert.equal(ref.armOverrides?.get('s1'), 'setup')
    assert.equal(ref.armOverrides?.get('p1'), 'probe')
    assert.equal(ref.armOverrides?.get('c1'), 'control')
  })

  it('without a probe tag the last non-control, non-auxiliary exchange is the target', () => {
    const { ref } = settle([
      ex('v1', 'POST', '/api/docs', 201, 'victimSetup'),
      ex('x1', 'GET', '/api/docs/1/raw', 200),
      ex('a1', 'GET', '/api/docs', 200, 'afterRead'),
      ex('k1', 'DELETE', '/api/docs/1', 204, 'cleanup'),
      ex('c1', 'GET', '/api/docs/1/raw', 401, 'control'),
    ])
    assert.ok(ref)
    assert.equal(
      (ref.receipt as { target: { pathAndQuery: string } }).target.pathAndQuery,
      '/api/docs/1/raw',
    )
    assert.equal(ref.armOverrides?.get('v1'), 'setup')
    assert.equal(ref.armOverrides?.get('a1'), 'setup')
    assert.equal(ref.armOverrides?.get('k1'), 'cleanup')
  })

  it('an all-control round never targets a control exchange (no kernel call)', () => {
    const { res, ref } = settle([ex('c1', 'GET', '/api/me', 403, 'control')])
    assert.equal(ref, undefined)
    assert.equal(res.confirmed, false)
    assert.equal(res.failedStage, 'missing_probe_exchange')
  })
})

describe('(c) shell wrapper prefixes before a host builtin', () => {
  for (const command of [
    'timeout 120 kovo-run --help',
    'timeout -k 5 120s kovo-run --help',
    'timeout --signal=KILL 2m env FOO=1 BAR=2 kovo-run --help',
    'env FOO=1 timeout 120 kovo-run --help',
  ]) {
    it(`"${command}" is intercepted as the kovo-run host builtin`, () => {
      const parsed = parseCodingSwarmCommand(command, undefined, 'execute')
      assert.equal(parsed.kind, 'builtin')
      assert.ok(parsed.kind === 'builtin')
      assert.equal(parsed.builtin, 'kovo-run')
      assert.deepEqual(parsed.argv, ['--help'])
    })
  }

  it('a wrapped non-builtin stays a shell command; a malformed timeout prefix is not peeled', () => {
    assert.equal(parseCodingSwarmCommand('timeout 120 ls -la', undefined, 'execute').kind, 'shell')
    assert.equal(
      parseCodingSwarmCommand('timeout kovo-run --help', undefined, 'execute').kind,
      'shell',
    )
  })

  it('a wrapped builtin in a compound command is a relay call (the sandbox bash runs the wrapper)', () => {
    const parsed = parseCodingSwarmCommand(
      'timeout 120 kovo-run --help && ls',
      undefined,
      'execute',
    )
    assert.equal(parsed.kind, 'relay')
    assert.ok(parsed.kind === 'relay')
    assert.deepEqual(parsed.steps, [{ builtin: 'kovo-run', argv: ['--help'], stdin: undefined }])
  })
})

describe('(d) RBAC open-policy diagnostic', () => {
  it('effect_policy_open surfaces denialWitnessCount=0', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'rbac-flat',
      targetOrigin: ORIGIN,
      personas: attestedPersonas([
        { id: 'owner1', tenant: 't-a', role: 'owner', authenticated: true, routingHeaders: {} },
        { id: 'member1', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      getRoleDenialWitnesses: boundRoleWitnessTestPort(() => []),
      forkRoleWitnesses: { kind: 'unavailable', reason: 'test_no_role_denial_ledger' },
      send: async () => ({ status: 200, headers: {}, body: '{"ok":true}' }),
    })
    const outcome = await host.runProofScript({
      oracle: 'intra_tenant_rbac',
      script: `
        await kovo.control('privilegedControl', () => kovo.user('owner1').fetch('/api/settings', { method: 'POST', json: { a: 1 } }))
        await kovo.probe(() => kovo.user('member1').fetch('/api/settings', { method: 'POST', json: { a: 1 } }))
      `,
    })
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'effect_policy_open')
    assert.match(outcome.hint ?? '', /denialWitnessCount=0\b/)
  })
})
