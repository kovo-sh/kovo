/**
 * Hermetic Layer-1 contract suite for the production `V9Option7ExecutionSeam -> KovoScanRuntime` bridge: every port
 * binding (broker safety gate + shared breaker, kernel -> direct FindingSink persistence, durable transcript + live
 * `onTurn`, worker-shell-pool `shell_exec` sandbox) and the `runCodingSwarmOnSeam` lifecycle run against a stubbed live
 * seam. Every kernel / prove-host confirmation persists ONCE through the run FindingSink (the kernel port never
 * reaches `verifyFinding`).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { BrokerCircuitOpen, BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../src/server/boundary/transport/broker-ws.ts'
import type { KovoEngine, KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  buildCodingSwarmRuntimeFromSeam,
  runCodingSwarmOnSeam,
} from '../src/server/engine/coding-swarm/index.ts'
import {
  attachRawCapture,
  type EngineHttpRequest,
  type EngineHttpResponse,
  type PreSwarmHandle,
} from '../src/server/engine/engine-contracts.ts'
import { HostQuarantinedError } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { V9Option7ExecutionSeam, V9SeamLlm } from '../src/server/engine/index.ts'
import { attachAssistantOutput } from '../src/server/engine/live-transcript-writer.ts'
import { attachTurnUsage } from '../src/server/engine/swarm-worker.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  EMPTY_SWARM_ROLE_BREAKDOWN,
  swarmRoleCostOf,
  UNKNOWN_TERMINATION_REASON,
} from '../src/server/engine/coding-swarm/types.ts'
import {
  executeVerifyFinding,
  type VerifyFindingArgs,
  type VerifyFindingOutcome,
} from '../src/server/engine/tools/verify-finding.ts'
import type { V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import type { WorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import { createVerifyFindingTransport } from '../src/server/engine/verify-finding-transport.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import type { LeadRejectionObservation } from '../src/server/verify/leads/rejection-tap.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { paramShapeHash } from '../src/server/core/coverage/host-coverage-ledger.ts'
import { hydrateResumeRunFrontier } from '../src/server/engine/live-bootstrap.ts'
import { buildRunCoverageSummary } from '../src/server/orchestration/run-coverage-summary.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'

const ORIGIN = 'http://app.test:8080'
const SECOND_ORIGIN = 'http://api.test:8081'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const cast = <T>(value: object): T => value as unknown as T

interface Harness {
  readonly seam: V9Option7ExecutionSeam
  readonly events: { kind: string; detail: Record<string, unknown> }[]
  readonly sent: EngineHttpRequest[]
  readonly verifyCalls: VerifyFindingArgs[]
  /** Rows the run FindingSink persisted (direct host-receipt persistence). */
  readonly sunk: ConfirmedOutcome[]
  /** The run fact log the seam transport records every exchange into (custody stamps applied). */
  readonly log: HostFactLog
  readonly turns: number[]
  readonly order: string[]
  readonly sessionPath: string
  completed: unknown
  failed: unknown
}

interface HarnessOptions {
  readonly transport?: (req: EngineHttpRequest, n: number) => Promise<EngineHttpResponse>
  readonly verify?: (args: VerifyFindingArgs) => VerifyFindingOutcome
  readonly quarantined?: ReadonlySet<string>
  readonly pool?: WorkerShellPool
  readonly preSwarm?: PreSwarmHandle
  readonly ws?: (
    persona: string | null,
    req: BrokerWebsocketRequest,
  ) => Promise<BrokerWebsocketResult>
  /** The run fact log the seam binds (default: a fresh one); the transport records every hop into it. */
  readonly factLog?: HostFactLog
  readonly frontierStore?: { readonly db: string; readonly runId: string }
  readonly browser?: object
  /** `false`: the run binds no host-receipt sink (confirmations fail closed `host_receipt_sink_unbound`). */
  readonly bindSink?: boolean
}

const confirmedVerdict = (args: VerifyFindingArgs): VerifyFindingOutcome => ({
  verified: true,
  oracleId: args.oracle ?? 'tenancy_canary',
  vulnClass: 'tenancy',
  reason: 'kernel_confirmed',
  roundsConfirmed: 2,
  exchangeIds: args.exchangeIds ?? [],
  findingId: 'finding-1',
  findingCreated: true,
  mode: 'A',
})

const rejectedVerdict = (): VerifyFindingOutcome => ({
  verified: false,
  failureCode: 'probe_not_ok_or_empty_data',
  rejectedBy: 'kernel:tenancy_canary',
  offendingKey: null,
  responsePreview: '',
  nextHint: 'boundary held',
  round: 1,
  mode: 'A',
})

/** Two-tenant record store: any persona can read any record (the cross-tenant read the canary oracle must catch). */
function recordStoreTransport(
  isolated = false,
): (req: EngineHttpRequest, n: number) => Promise<EngineHttpResponse> {
  const records = new Map<string, { id: string; tenant: string; note: unknown }>()
  const tenants: Record<string, string> = { victim: 'tenant-a', peer: 'tenant-b' }
  return async (req, n) => {
    const json = { 'content-type': 'application/json' }
    if (req.method === 'POST' && req.path === '/api/records') {
      const id = String(100 + records.size + 1)
      const body = JSON.parse(req.body ?? '{}') as { note?: unknown }
      const rec = { id, tenant: tenants[req.principalId ?? ''] ?? 'anon', note: body.note }
      records.set(id, rec)
      return { status: 201, exchangeId: `ex-${n}`, headers: json, bodyText: JSON.stringify(rec) }
    }
    if (!req.principalId)
      return { status: 401, exchangeId: `ex-${n}`, headers: json, bodyText: '{}' }
    const rec = records.get(req.path.split('/').pop() ?? '')
    if (isolated && rec && rec.tenant !== tenants[req.principalId]) {
      return { status: 403, exchangeId: `ex-${n}`, headers: json, bodyText: '{}' }
    }
    if (req.method === 'GET' && rec) {
      return { status: 200, exchangeId: `ex-${n}`, headers: json, bodyText: JSON.stringify(rec) }
    }
    return { status: 404, exchangeId: `ex-${n}`, headers: json, bodyText: '{}' }
  }
}

function harness(opts: HarnessOptions = {}): Harness {
  const dir = mkdtempSync(join(tmpdir(), 'seam-bridge-'))
  dirs.push(dir)
  const h: Harness = {
    events: [],
    sent: [],
    verifyCalls: [],
    sunk: [],
    log: opts.factLog ?? new HostFactLog(),
    turns: [],
    order: [],
    sessionPath: join(dir, 'agent-sessions', 'session-1.sqlite'),
    completed: undefined,
    failed: undefined,
    seam: cast<V9Option7ExecutionSeam>({}),
  }
  let n = 0
  const transport =
    opts.transport ??
    (async (_req: EngineHttpRequest, i: number) => ({
      status: 200,
      exchangeId: `ex-${i}`,
      headers: {},
      bodyText: '<title>Home</title>',
    }))
  const factLog = h.log
  const sink = {
    confirmedPersisted: 0,
    confirm(outcome: ConfirmedOutcome) {
      h.sunk.push(outcome)
      return { findingId: `finding-${h.sunk.length}`, created: true }
    },
    adoptPersisted() {},
  }
  const seam = {
    storage: {
      event: (
        _runId: string | null,
        kind: string,
        _message: string,
        detail: Record<string, unknown> = {},
      ) => {
        h.events.push({ kind, detail })
        h.order.push(`event:${kind}`)
      },
      listEndpoints: () => [],
      run: (id: string) => ({
        id,
        approvedPersonaIds: ['victim', 'peer'],
        budgetUsd: 5,
        spentUsd: 0,
      }),
    },
    v9Transport: async (req: V9EngineHttpRequest) => {
      h.sent.push(req)
      const res = await transport(req, ++n)
      recordSeamExchange(h.log, req, res)
      return res
    },
    ...(opts.ws ? { v9WebSocketTransport: opts.ws } : {}),
    ...(opts.browser ? { browser: opts.browser } : {}),
    allowedOrigins: [ORIGIN, SECOND_ORIGIN],
    hostRolePremises: [],
    principals: [
      // Production `live-bootstrap.ts` prepends this synthetic unauthenticated principal to every grid: it must stay
      // the `anonymous` persona, never a credentialed one (no `anon` persona, no `anon` prove actor).
      {
        id: 'anon',
        tenantId: 'public',
        role: 'unauthenticated',
        privilegeTier: 'anon',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'victim',
        tenantId: 'tenant-a',
        role: 'admin',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'peer',
        tenantId: 'tenant-b',
        role: 'admin',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
    ],
    swarmRuntime: {
      factLog,
      personas: new Map([
        ['victim', {}],
        ['peer', {}],
      ]),
      verifyFinding: async (args: VerifyFindingArgs) => {
        h.verifyCalls.push(args)
        return (opts.verify ?? confirmedVerdict)(args)
      },
      hostBreaker: { check: (o: string) => ({ quarantined: opts.quarantined?.has(o) ?? false }) },
      ...(opts.bindSink === false
        ? {}
        : {
            persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
          }),
      ...(opts.pool ? { workerShellPool: opts.pool } : {}),
      closeWorkerShellPool: async () => void h.order.push('closeWorkerShellPool'),
    },
    ...(opts.preSwarm ? { preSwarm: opts.preSwarm } : {}),
    ...(opts.frontierStore ? { frontierStore: opts.frontierStore } : {}),
    transcript: { directory: dir, sessionId: 'session-1' },
    onTurn: (record: { turnsExecuted: number }) => void h.turns.push(record.turnsExecuted),
    getMetrics: () => ({
      probesSent: n,
      costUsd: 0.25,
      tokens: 10,
      confirmedPersisted: 1,
      elapsedMs: 5,
      terminationReason: 'completed',
    }),
    onComplete: (result: unknown) => {
      h.completed = result
      h.order.push('onComplete')
    },
    onError: (err: unknown) => {
      h.failed = err
      h.order.push('onError')
    },
  }
  return Object.assign(h, { seam: cast<V9Option7ExecutionSeam>(seam) })
}

/** Record one seam exchange the way `live-egress.ts` does (the request's host custody stamper on the exchange id). */
function recordSeamExchange(
  log: HostFactLog,
  req: V9EngineHttpRequest,
  res: EngineHttpResponse,
): void {
  const custody = req.hostCustody?.({
    exchangeId: res.exchangeId,
    origin: req.origin,
    method: req.method,
    pathAndQuery: req.path,
    requestBody: req.body ?? null,
  })
  log.recordExchange({
    ...custody,
    exchangeId: res.exchangeId,
    origin: req.origin,
    method: req.method,
    pathAndQuery: req.path,
    status: res.status,
    requestHeaders: { ...(req.headers ?? {}) },
    rawRequestBody: req.body ?? null,
    responseHeaders: { ...res.headers },
    rawResponseBody: res.bodyText,
    actor: req.principalId ?? null,
  })
}

const refusalOf = async (p: Promise<unknown>): Promise<Record<string, unknown>> => {
  try {
    await p
  } catch (err) {
    return err as Record<string, unknown>
  }
  assert.fail('expected a broker refusal')
}

describe('coding swarm seam bridge: broker port', () => {
  it('routes sends through the seam broker transport with persona binding and exchange ids', async () => {
    const h = harness()
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    const res = await bridge.runtime.broker.send('victim', {
      method: 'get',
      url: `${ORIGIN}/api/items?page=2`,
    })
    assert.equal(res.status, 200)
    assert.equal(res.headers['x-kovo-exchange-id'], 'ex-1')
    assert.deepEqual(
      {
        origin: h.sent[0]!.origin,
        method: h.sent[0]!.method,
        path: h.sent[0]!.path,
        principalId: h.sent[0]!.principalId,
      },
      { origin: ORIGIN, method: 'GET', path: '/api/items?page=2', principalId: 'victim' },
    )
    await bridge.runtime.broker.send('anonymous', { method: 'GET', url: `${ORIGIN}/` })
    assert.equal(h.sent[1]!.principalId, undefined)
    assert.equal(
      bridge.runtime.broker.factLogCount(),
      2,
      'every broker hop lands in the run fact log',
    )
    assert.deepEqual(
      bridge.runtime.personas.map(p => p.id),
      ['anonymous', 'peer', 'victim'],
    )
    // No ScopedBrowser bound: rendered navigation fails closed (never an HTTP GET passed off as a page visit).
    await assert.rejects(
      bridge.runtime.browser.navigate('victim', `${ORIGIN}/`),
      /no ScopedBrowser bound/,
    )
    assert.equal(h.sent.length, 2)
    await bridge.close()
  })

  it('navigates through the bound ScopedBrowser under the broker persona gate', async () => {
    const visits: string[] = []
    const visit = async (persona: string, url: string) => {
      visits.push(`${persona} ${url}`)
      return {
        status: 200,
        finalUrl: url,
        title: 'Home',
        domText: '',
        exchanges: [],
        console: [],
        steps: [],
        c8Attested: false,
      }
    }
    const h = harness({ browser: { visitPage: visit, runSession: visit } })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    assert.deepEqual(await bridge.runtime.browser.navigate('victim', `${ORIGIN}/`), {
      status: 200,
      title: 'Home',
    })
    const page = await bridge.runtime.browser.visitPage!('anon', `${ORIGIN}/a`)
    assert.equal(page.title, 'Home')
    await assert.rejects(bridge.runtime.browser.navigate('intruder', `${ORIGIN}/`), {
      error: 'UNKNOWN_PERSONA',
    })
    assert.deepEqual(visits, [`victim ${ORIGIN}/`, `anonymous ${ORIGIN}/a`])
    assert.equal(h.sent.length, 0, 'a rendered visit never rides the raw broker send')
    const snap = await bridge.close()
    assert.equal(snap.counters['browser.visits'], 2)
    assert.equal(snap.counters['browser.refused.UNKNOWN_PERSONA'], 1)
  })

  it('returns a structured BROKER_DENIED refusal when the prod_readonly gate blocks an unapproved mutation', async () => {
    const h = harness({
      transport: async (req, n) => {
        if (req.method !== 'GET')
          throw new BrokerDenied('prod_readonly: mutating request not approved', 'prod_readonly')
        return { status: 200, exchangeId: `ex-${n}`, headers: {}, bodyText: '' }
      },
    })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    const refusal = await refusalOf(
      bridge.runtime.broker.send('victim', {
        method: 'POST',
        url: `${ORIGIN}/api/items`,
        body: '{}',
      }),
    )
    assert.equal(refusal['ok'], false)
    assert.equal(refusal['error'], 'BROKER_DENIED')
    assert.equal(refusal['reasonCode'], 'prod_readonly')
    assert.equal(
      (await bridge.runtime.broker.send('victim', { method: 'GET', url: `${ORIGIN}/api/items` }))
        .status,
      200,
    )
    const unknown = await refusalOf(
      bridge.runtime.broker.send('mallory', { method: 'GET', url: `${ORIGIN}/` }),
    )
    assert.equal(unknown['error'], 'UNKNOWN_PERSONA')
    assert.equal(unknown['reasonCode'], 'mallory')
    assert.match(
      String((unknown as unknown as Error).message),
      /valid personas: anonymous, peer, victim/,
    )
    assert.equal(h.sent.length, 2, 'an unknown persona never reaches the broker')
    for (const alias of ['anon', 'unauthenticated']) {
      await bridge.runtime.broker.send(alias, { method: 'GET', url: `${ORIGIN}/` })
      assert.equal(h.sent.at(-1)!.principalId, undefined, `${alias} canonicalises to anonymous`)
    }
    const snap = await bridge.close()
    assert.deepEqual(snap.brokerRefusals, { BROKER_DENIED: 1, UNKNOWN_PERSONA: 1 })
  })

  it('propagates BROKER_CIRCUIT_OPEN from the shared origin breaker without a bridge-side breaker', async () => {
    const h = harness({
      quarantined: new Set([ORIGIN]),
      transport: async (req, n) => {
        if (req.origin === ORIGIN)
          throw new HostQuarantinedError(ORIGIN, 'consecutive request timeouts')
        if (req.path === '/route-cooling')
          throw new BrokerCircuitOpen(SECOND_ORIGIN, 'route cooldown', 'route', '/route-cooling')
        return { status: 204, exchangeId: `ex-${n}`, headers: {}, bodyText: '' }
      },
    })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    for (let i = 0; i < 2; i += 1) {
      const refusal = await refusalOf(
        bridge.runtime.broker.send('victim', { method: 'GET', url: `${ORIGIN}/slow` }),
      )
      assert.equal(refusal['ok'], false)
      assert.equal(refusal['error'], 'BROKER_CIRCUIT_OPEN')
      assert.equal(refusal['origin'], ORIGIN)
    }
    const route = await refusalOf(
      bridge.runtime.broker.send('victim', {
        method: 'GET',
        url: `${SECOND_ORIGIN}/route-cooling`,
      }),
    )
    assert.equal(route['error'], 'BROKER_CIRCUIT_OPEN')
    assert.equal(
      (await bridge.runtime.broker.send('victim', { method: 'GET', url: `${SECOND_ORIGIN}/ok` }))
        .status,
      204,
    )
    assert.equal(
      h.sent.length,
      4,
      'every attempt is decided by the seam breaker, never short-circuited by the bridge',
    )
    const snap = await bridge.close()
    assert.deepEqual(snap.originsQuarantined, [ORIGIN])
    assert.deepEqual(snap.originsVisited, [SECOND_ORIGIN])
    assert.deepEqual(snap.originsUncovered, [ORIGIN])
  })
})

const ADMIN_PATH = '/api/v1/admin/settings'

/** Anonymous control 401 + forged-token probe on one admin path, recorded as host facts (`vulnerable`: probe reads). */
function recordAuthBypass(log: HostFactLog, vulnerable: boolean, ids = ['sh-ctl', 'sh-prb']): void {
  const base = {
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: ADMIN_PATH,
    cleanSession: true,
    actor: 'anonymous',
  }
  log.recordExchange({
    ...base,
    exchangeId: ids[0]!,
    status: 401,
    rawResponseBody: '{"error":"unauthorized"}',
    timestampMs: 1000,
  })
  log.recordExchange({
    ...base,
    exchangeId: ids[1]!,
    status: vulnerable ? 200 : 401,
    requestHeaders: { authorization: 'Bearer forged.unsigned.token' },
    rawResponseBody: vulnerable
      ? '{"admin":true,"email":"root@tenant.example","apiKeys":["k_01"]}'
      : '{"error":"unauthorized"}',
    timestampMs: 1100,
  })
}

describe('coding swarm seam bridge: kernel port', () => {
  it('settles kernel.prove single-hop through the kernel into the FindingSink and fails closed on rejection', async () => {
    const h = harness()
    recordAuthBypass(h.log, true)
    recordAuthBypass(h.log, false, ['twin-ctl', 'twin-prb'])
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    const ok = await bridge.runtime.kernel.prove({
      oracle: 'auth_state_machine',
      hypothesis: 'forged token reads admin settings',
      evidenceRefs: ['sh-ctl', 'sh-prb'],
    })
    assert.equal(ok.confirmed, true, ok.reasonCode)
    assert.equal(ok.oracle, 'auth_state_machine')
    assert.equal(ok.receiptId, 'finding-1')
    assert.equal(h.verifyCalls.length, 0, 'kernel.prove never re-settles through verifyFinding')
    assert.equal(h.sunk.length, 1)
    assert.equal(h.sunk[0]!.vulnClass, 'auth_bypass')
    assert.deepEqual(h.sunk[0]!.finding.exchangeIds, ['sh-ctl', 'sh-prb'])
    // Clean twin: the kernel rejects the denied probe and nothing reaches the FindingSink (0 FP).
    const no = await bridge.runtime.kernel.prove({
      oracle: 'auth_state_machine',
      hypothesis: 'h',
      evidenceRefs: ['twin-ctl', 'twin-prb'],
    })
    assert.equal(no.confirmed, false)
    assert.equal(no.receiptId, undefined)
    assert.equal(h.sunk.length, 1)
    const counters = bridge.snapshot().counters
    assert.equal(counters['kernel.confirmed'], 1)
    assert.equal(counters[`kernel.rejected.${no.reasonCode}`], 1)
    assert.ok(bridge.runtime.kernel.listOracles().includes('cross_tenant_read'))
    await bridge.close()
  })

  it('reordered evidence settles to one persisted identity; unrecorded evidence never reaches the sink', async () => {
    const h = harness()
    recordAuthBypass(h.log, true)
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    const prove = (evidenceRefs: string[]) =>
      bridge.runtime.kernel.prove({ oracle: 'auth_state_machine', hypothesis: 'h', evidenceRefs })
    assert.equal((await prove(['sh-prb', 'sh-ctl'])).confirmed, true)
    assert.equal((await prove(['sh-ctl', 'sh-prb', 'sh-ctl'])).confirmed, true)
    assert.deepEqual(h.sunk[0]!.finding.exchangeIds, h.sunk[1]!.finding.exchangeIds)
    assert.deepEqual(h.sunk[0]!.artifact.payload, h.sunk[1]!.artifact.payload)
    const forged = await prove(['sh-ctl', 'sh-prb', 'ex-forged'])
    assert.deepEqual(forged, {
      confirmed: false,
      oracle: 'auth_state_machine',
      reasonCode: 'evidence_not_in_fact_log',
    })
    assert.equal(h.sunk.length, 2)
    await bridge.close()

    // No run sink bound: the kernel confirmation is downgraded, never a bridge-minted receipt.
    const unbound = harness({ bindSink: false })
    recordAuthBypass(unbound.log, true)
    const unboundBridge = buildCodingSwarmRuntimeFromSeam(unbound.seam, { id: 'run-2' })
    const refused = await unboundBridge.runtime.kernel.prove({
      oracle: 'auth_state_machine',
      hypothesis: 'h',
      evidenceRefs: ['sh-ctl', 'sh-prb'],
    })
    assert.deepEqual(refused, {
      confirmed: false,
      oracle: 'auth_state_machine',
      reasonCode: 'host_receipt_sink_unbound',
    })
    await unboundBridge.close()
  })

  it('routes prove oracle names through the shared single-hop primitive under canonical ids', async () => {
    const h = harness({ transport: recordStoreTransport() })
    recordAuthBypass(h.log, true)
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    const refs = ['sh-ctl', 'sh-prb']
    const cases: [string, string, string][] = [
      ['auth_state_machine', 'auth_state_machine', 'confirmed'],
      [' AUTH_STATE_MACHINE ', 'auth_state_machine', 'confirmed'],
      ['not_an_oracle', 'not_an_oracle', 'oracle_not_routable'],
      ['', '', 'invalid_args'],
    ]
    for (const [oracle, canonical, verdict] of cases) {
      const out = await bridge.runtime.kernel.prove({ oracle, hypothesis: 'h', evidenceRefs: refs })
      assert.equal(out.oracle, canonical, oracle)
      assert.equal(out.confirmed ? 'confirmed' : out.reasonCode, verdict, oracle)
    }
    assert.equal(h.verifyCalls.length, 0)
    // Every advertised tenancy oracle name persists its 2-round confirmation once, under the canonical route.
    const script = `
      const canary = kovo.mint('victimCanary');
      const created = await kovo.http('victim', { method: 'POST', url: '/api/records', json: { note: canary }, role: 'victimSetup' });
      const rec = created.json();
      await kovo.http('victim', { method: 'GET', url: '/api/records/' + rec.id, role: 'control' });
      await kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id, role: 'probe' });
    `
    for (const oracle of ['cross_tenant_read', 'tenancy_canary']) {
      const before = h.sunk.length
      const out = await bridge.runtime.kernel.runProofScript({
        oracle,
        mode: 'read',
        targetPath: '/api/records/101',
        script,
      })
      assert.equal(out.confirmed, true, `${oracle}: ${JSON.stringify(out)}`)
      assert.equal(h.sunk.length, before + 1)
      assert.match(h.sunk.at(-1)!.artifact.title, /cross_tenant_read/)
    }
    assert.equal(h.verifyCalls.length, 0)
    await bridge.close()
  })

  it('counts every runProofScript as a kernel.prove_calls attempt (script proofs are prove attempts)', async () => {
    const h = harness({ transport: recordStoreTransport() })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    for (let i = 0; i < 2; i++) {
      await bridge.runtime.kernel.runProofScript({
        oracle: 'cross_tenant_read',
        mode: 'read',
        targetPath: '/api/records/101',
        script: `await kovo.http('victim', { method: 'GET', url: '/api/records/101', role: 'control' });`,
      })
    }
    assert.equal(bridge.snapshot().counters['kernel.prove_calls'], 2)
    await bridge.close()
  })

  it('sends proof-script exchanges single-hop while the public broker port keeps the broker default', async () => {
    const h = harness({ transport: recordStoreTransport() })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    await bridge.runtime.broker.send('victim', { method: 'GET', url: `${ORIGIN}/api/records/1` })
    const publicHop = h.sent[0] as EngineHttpRequest & { followRedirects?: boolean }
    assert.equal(publicHop.followRedirects, undefined)
    const out = await bridge.runtime.kernel.runProofScript({
      oracle: 'cross_tenant_read',
      mode: 'read',
      targetPath: '/api/records/101',
      script: `await kovo.http('victim', { method: 'GET', url: '/api/records/101', role: 'control' });`,
    })
    const proveHops = h.sent.slice(1) as (EngineHttpRequest & { followRedirects?: boolean })[]
    assert.ok(proveHops.length > 0, JSON.stringify(out))
    assert.ok(
      proveHops.every(r => r.followRedirects === false),
      'a prove exchange never pairs hop-1 with a followed hop',
    )
    await bridge.close()
  })

  it('refuses unconfigured personas in proof scripts before any wire write', async () => {
    const h = harness({ transport: recordStoreTransport() })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    const out = await bridge.runtime.kernel.runProofScript({
      oracle: 'cross_tenant_read',
      mode: 'read',
      targetPath: '/api/records/101',
      script: `await kovo.http('mallory', { method: 'GET', url: '/api/records/101', role: 'probe' });`,
    })
    assert.equal(out.confirmed, false)
    assert.equal(h.sent.length, 0, 'an invented persona is never sent uncredentialed')
    assert.equal(h.verifyCalls.length, 0)
    await bridge.close()
  })

  it('runs proof scripts over the seam broker and persists confirmations only through the FindingSink', async () => {
    const h = harness({ transport: recordStoreTransport() })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    const script = `
      const canary = kovo.mint('victimCanary');
      const created = await kovo.http('victim', { method: 'POST', url: '/api/records', json: { note: canary }, role: 'victimSetup' });
      const rec = created.json();
      await kovo.http('victim', { method: 'GET', url: '/api/records/' + rec.id, role: 'control' });
      await kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id, role: 'probe' });
    `
    const input = { oracle: 'tenancy_canary', mode: 'read', targetPath: '/api/records/101', script }
    const ok = await bridge.runtime.kernel.runProofScript(input)
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    assert.equal(ok.receiptId, 'finding-1')
    assert.ok(
      h.sent.length > 0 && h.sent.every(r => r.origin === ORIGIN),
      'proof HTTP rides the seam broker',
    )
    assert.equal(h.verifyCalls.length, 0, 'no verifyFinding re-settlement of a host confirmation')
    assert.equal(h.sunk.length, 1)
    const cited = h.sunk[0]!.finding.exchangeIds ?? []
    assert.ok(
      cited.length > 0 && cited.every(id => h.sent.length >= Number(id.slice(3))),
      JSON.stringify(cited),
    )
    assert.equal(bridge.snapshot().counters['kernel.script_host_receipt_persisted'], 1)
    await bridge.close()

    // No run sink bound: the host confirmation is downgraded at the FindingSink stage (fail closed).
    const unbound = harness({ transport: recordStoreTransport(), bindSink: false })
    const unboundBridge = buildCodingSwarmRuntimeFromSeam(unbound.seam, { id: 'run-3' })
    const downgraded = await unboundBridge.runtime.kernel.runProofScript(input)
    assert.equal(downgraded.confirmed, false)
    assert.equal(downgraded.failedStage, 'finding_sink_settlement')
    assert.equal(downgraded.reasonCode, 'host_receipt_sink_unbound')
    assert.equal(downgraded.receiptId, undefined)
    await unboundBridge.close()

    // Clean twin: a tenant-isolated store never confirms and never reaches the FindingSink (0 FP).
    const twin = harness({ transport: recordStoreTransport(true) })
    const twinBridge = buildCodingSwarmRuntimeFromSeam(twin.seam, { id: 'run-2' })
    const clean = await twinBridge.runtime.kernel.runProofScript(input)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.equal(twin.verifyCalls.length, 0)
    assert.equal(twin.sunk.length, 0)
    await twinBridge.close()
  })
})

describe('coding swarm seam bridge: transcript and sandbox ports', () => {
  it('commits each assistant turn (with its tool results) durably and reports it through seam.onTurn', async () => {
    const h = harness()
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    const t = bridge.runtime.transcript
    const meta = { area: 'src/api', cachedInputTokens: 42 }
    await t.recordTurn({ sessionId: 'w1', turnIndex: 0, role: 'system', content: 'sys' })
    await t.recordTurn({
      sessionId: 'w1',
      turnIndex: 1,
      role: 'assistant',
      content: '',
      metadata: meta,
    })
    await t.recordTurn({
      sessionId: 'w1',
      turnIndex: 2,
      role: 'tool',
      toolName: 'bash',
      content: 'exit 0',
    })
    await t.recordTurn({
      sessionId: 'w1',
      turnIndex: 3,
      role: 'assistant',
      content: 'done',
      metadata: { thinking: 'plan' },
    })
    assert.deepEqual(h.turns, [1], 'a turn reaches onTurn when it commits')
    await t.flush()
    assert.deepEqual(h.turns, [1, 2])
    const snap = await bridge.close()
    assert.equal(snap.turnsExecuted, 2)
    assert.equal(snap.durableTranscriptTurns, 2)
    // LLM usage is metered once, by the seam LLM port off the turn driver (never re-read from transcript metadata).
    assert.equal(snap.counters['llm.cached_input_tokens'], undefined)
    assert.ok(existsSync(h.sessionPath), 'agent-sessions/<sessionId>.sqlite exists')
  })

  it('forwards execBash to the leased worker shell session and fails closed when the session cannot open', async () => {
    const calls: { label: string; command: string }[] = []
    const releases: boolean[] = []
    let shell = true
    let slot = 0
    const pool: WorkerShellPool = {
      acquire: async () => {
        // The real pool refuses a backend session without `shell_exec` at open (never a no-shell lease).
        if (!shell) throw new Error('Worker session cannot shell_exec.')
        const label = `assign-1-shell-${slot++}`
        return {
          session: {
            close: async () => undefined,
            shellExec: async req => {
              calls.push({ label, command: req.command })
              return {
                exitCode: 0,
                signal: null,
                timedOut: false,
                durationMs: 1,
                stdout: 'ok',
                stderr: '',
                totalBytes: 2,
                truncated: false,
              }
            },
          },
          release: async (broken = false) => void releases.push(broken),
        }
      },
      stats: () => ({ live: 0, idle: 0, waiting: 0, created: slot, dedicated: 0 }),
      close: async () => undefined,
    }
    const h = harness({ pool })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    const sandbox = bridge.runtime.sandbox!
    const res = await sandbox.execBash({ command: 'ls /repos' })
    assert.equal(res.stdout, 'ok')
    assert.deepEqual(calls, [{ label: 'assign-1-shell-0', command: 'ls /repos' }])
    shell = false
    await assert.rejects(sandbox.execBash({ command: 'true' }), /cannot shell_exec/)
    assert.deepEqual(releases, [false], 'every acquired lease is released')
    assert.equal(calls.length, 1, 'a failed session open never reaches a shell')
    await bridge.close()
    await assert.rejects(sandbox.execBash({ command: 'true' }), /closed/)
  })
})

describe('coding swarm seam bridge: runCodingSwarmOnSeam lifecycle', () => {
  const engine = (body: (rt: KovoScanRuntime) => Promise<void>): KovoEngine => ({
    id: 'test-engine',
    async run(rt, cfg) {
      await body(rt)
      return {
        engineId: 'test-engine',
        target: cfg.target,
        confirmedCount: 1,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: { tenancy_canary: 1 },
        distinct2xxOps: 1,
        twoXxRate: 1,
        turnsUsed: 1,
        spendUsd: rt.telemetry.spendUsd(),
        elapsedSec: rt.telemetry.elapsedSec(),
      }
    },
  })
  const preSwarm = (
    order: string[],
    outcome: Awaited<ReturnType<PreSwarmHandle['settled']>>,
  ): PreSwarmHandle => ({
    kind: 'stream',
    settled: async () => {
      await new Promise(r => setTimeout(r, 5))
      order.push('preSwarm.settled')
      return outcome
    },
    subscribeConfirmed: () => () => undefined,
    settle: async () => ({ handoff: null }),
  })

  it('awaits preSwarm.settled, closes resources, then emits v9.option7.completed and seam.onComplete', async () => {
    const order: string[] = []
    const h = harness({
      preSwarm: preSwarm(order, {
        ok: true,
        handoff: { matrixSweep: null, confirmed: [], autorizeDossiers: [] },
      }),
    })
    const ok = await runCodingSwarmOnSeam(
      h.seam,
      { id: 'run-1' },
      engine(async rt => {
        assert.equal(rt.telemetry.spendUsd(), 0.25)
        await rt.broker.send('victim', { method: 'GET', url: `${ORIGIN}/` })
        await rt.transcript!.recordTurn({
          sessionId: 'w1',
          turnIndex: 0,
          role: 'assistant',
          content: 'probe',
        })
        await rt.kernel.prove({ oracle: 'tenancy_canary', hypothesis: 'h', evidenceRefs: ['ex-1'] })
      }),
    )
    assert.equal(ok, true)
    assert.deepEqual(order, ['preSwarm.settled'])
    const completed = h.events.find(e => e.kind === 'v9.option7.completed')!
    const swarm = completed.detail['swarm'] as Record<string, unknown>
    assert.equal(swarm['turnsUsed'], 1)
    assert.equal(swarm['durableTranscriptTurns'], 1)
    assert.equal(swarm['transcriptInvariantOk'], true)
    assert.equal(completed.detail['engineId'], 'test-engine')
    assert.deepEqual(h.turns, [1])
    assert.equal((h.completed as { turnsExecuted: number }).turnsExecuted, 1)
    assert.deepEqual(
      h.order.filter(s => !s.startsWith('event:') || s === 'event:v9.option7.completed'),
      ['closeWorkerShellPool', 'event:v9.option7.completed', 'onComplete'],
    )
    assert.ok(existsSync(h.sessionPath))
  })

  it('meters per-role LLM cost on the seam and never defaults a missing termination reason to completed', async () => {
    const h = harness()
    const seam = h.seam as { v9Llm?: V9SeamLlm; getMetrics?: unknown }
    seam.v9Llm = cast<V9SeamLlm>({
      model: 'm',
      contextWindow: 8000,
      turnDriver: async () =>
        attachTurnUsage(
          attachAssistantOutput([{ tool: 'bash', command: 'ls', callId: 'c1' }] as never[], {
            text: 'ok',
          }),
          { actualInputTokens: 100, cachedInputTokens: 80, costUsd: 0.5 },
        ),
    })
    delete seam.getMetrics
    const ok = await runCodingSwarmOnSeam(
      h.seam,
      { id: 'run-1' },
      engine(async rt => {
        const { llm } = cast<{ llm: SwarmLlmPort }>(rt)
        const ask = { messages: [{ role: 'user' as const, content: 'go' }] }
        await llm.complete({ ...ask, conversation: { id: 'coordinator', turn: 0 } })
        await llm.complete({ ...ask, conversation: { id: 'w1', turn: 0 } })
        await llm.complete({ ...ask, conversation: { id: 'w1.r1', turn: 0 } })
        await llm.complete(ask)
      }),
    )
    assert.equal(ok, true)
    const detail = h.events.find(e => e.kind === 'v9.option7.completed')!.detail
    assert.equal(detail['terminationReason'], UNKNOWN_TERMINATION_REASON)
    assert.deepEqual(
      detail['roleCost'],
      swarmRoleCostOf({
        ...EMPTY_SWARM_ROLE_BREAKDOWN,
        coordinatorUsd: 0.5,
        workerUsd: 1,
        untaggedUsd: 0.5,
        coordinatorCalls: 1,
        workerCalls: 2,
        untaggedCalls: 1,
        coordinatorInputTokens: 100,
        coordinatorCachedInputTokens: 80,
        workerInputTokens: 200,
        workerCachedInputTokens: 160,
      }),
    )
    // No LLM port: the role cost is the explicit all-zero breakdown, never absent.
    const bare = harness()
    assert.equal(
      await runCodingSwarmOnSeam(
        bare.seam,
        { id: 'run-2' },
        engine(async () => {}),
      ),
      true,
    )
    const zero = bare.events.find(e => e.kind === 'v9.option7.completed')!.detail
    assert.deepEqual(zero['roleCost'], swarmRoleCostOf(EMPTY_SWARM_ROLE_BREAKDOWN))
    assert.equal(zero['terminationReason'], 'completed', 'an attested metric passes through')
  })

  it('surfaces exactly one v9.option7.llm_unbound when the seam has no v9Llm, none when it does', async () => {
    const unbound = (h: Harness) => h.events.filter(e => e.kind === 'v9.option7.llm_unbound')
    const bare = harness()
    let sawLlm: unknown = 'unset'
    const ok = await runCodingSwarmOnSeam(
      bare.seam,
      { id: 'run-1' },
      engine(async rt => void (sawLlm = cast<{ llm: unknown }>(rt).llm)),
    )
    assert.equal(ok, true)
    assert.equal(sawLlm, null, 'the engine runs its deterministic floor with a null LLM port')
    assert.deepEqual(unbound(bare), [
      { kind: 'v9.option7.llm_unbound', detail: { engineId: 'test-engine' } },
    ])

    const bound = harness()
    ;(bound.seam as { v9Llm?: V9SeamLlm }).v9Llm = cast<V9SeamLlm>({
      model: 'm',
      contextWindow: 8000,
      turnDriver: async () => [],
    })
    assert.equal(
      await runCodingSwarmOnSeam(
        bound.seam,
        { id: 'run-2' },
        engine(async () => {}),
      ),
      true,
    )
    assert.deepEqual(unbound(bound), [])
  })

  it('emits v9.option7.failed and seam.onError on engine failure or a crashed pre-swarm stage', async () => {
    const order: string[] = []
    const h = harness({
      preSwarm: preSwarm(order, {
        ok: true,
        handoff: { matrixSweep: null, confirmed: [], autorizeDossiers: [] },
      }),
    })
    const ok = await runCodingSwarmOnSeam(
      h.seam,
      { id: 'run-1' },
      engine(async () => {
        throw new Error('engine exploded')
      }),
    )
    assert.equal(ok, false)
    assert.deepEqual(
      order,
      ['preSwarm.settled'],
      'the concurrent stage settles before resources close',
    )
    assert.match(
      String(h.events.find(e => e.kind === 'v9.option7.failed')?.detail['error']),
      /engine exploded/,
    )
    assert.deepEqual(
      h.order.filter(s => !s.startsWith('event:')),
      ['closeWorkerShellPool', 'onError'],
    )
    assert.equal(h.completed, undefined)

    const crashed = harness({
      preSwarm: preSwarm([], { ok: false, error: new Error('stage crashed') }),
    })
    assert.equal(
      await runCodingSwarmOnSeam(
        crashed.seam,
        { id: 'run-2' },
        engine(async () => undefined),
      ),
      false,
    )
    assert.ok(crashed.events.some(e => e.kind === 'v9.option7.pre_swarm_failed'))
    assert.match(String((crashed.failed as Error).message), /stage crashed/)
  })

  it('fails fast on a seam that cannot back the production ports', async () => {
    const h = harness()
    const broken = cast<V9Option7ExecutionSeam>({ ...h.seam, v9Transport: null })
    assert.throws(() => buildCodingSwarmRuntimeFromSeam(broken, { id: 'run-1' }), /v9Transport/)
    assert.equal(
      await runCodingSwarmOnSeam(
        broken,
        { id: 'run-1' },
        engine(async () => undefined),
      ),
      false,
    )
    assert.ok(h.events.some(e => e.kind === 'v9.option7.failed'))
  })
})

/** Arithmetic renderer (`{{a*b}}` / `${a*b}`) unless `echo`; numeric predicate filter on `/rows` unless `echo`. */
function evaluatingApp(
  echo: boolean,
): (req: EngineHttpRequest) => { status: number; body: string } {
  return req => {
    const url = new URL(`${ORIGIN}${req.path}`)
    if (url.pathname === '/calc') {
      const v = url.searchParams.get('v') ?? ''
      const out = echo
        ? v
        : v.replace(/(?:\{\{|\$\{)(\d+)\*(\d+)\}\}?/g, (_m, a, b) => String(a * b))
      return { status: 200, body: `rendered:${out}` }
    }
    if (url.pathname === '/rows') {
      const m = /(\d+)\s*=\s*(\d+)/.exec(url.searchParams.get('id') ?? '')
      const hit = echo || !m || Number(m[1]) === Number(m[2])
      return {
        status: 200,
        body: JSON.stringify({ rows: hit ? [{ id: 1, label: 'alpha-record' }] : [] }),
      }
    }
    return { status: 404, body: '{}' }
  }
}

/**
 * A seam over a REAL `HostFactLog` + REAL FindingSink persistence (`executeVerifyFinding` is wired but never reached by
 * the kernel port): the transport records each exchange the way `live-egress.ts` does (applying the request's host custody
 * stamper to the broker exchange id).
 */
interface CustodyHarnessOptions {
  readonly app?: (req: EngineHttpRequest) => { status: number; body: string }
  readonly principals?: readonly { id: string; tenantId: string; role: string }[]
  readonly ledger?: LiveRoleDenialLedger
  readonly leads?: LeadRejectionObservation[]
}

function custodyHarness(runId: string, echo = false, opts: CustodyHarnessOptions = {}) {
  const h = harness()
  const log = new HostFactLog()
  const tenantOf = new Map((opts.principals ?? []).map(p => [p.id, p.tenantId]))
  // The run grant's resolved personas (production: `grant.personas`), the broker's credential authority.
  const grantPersonas = new Map(
    (opts.principals ?? []).map(p => [
      p.id,
      cast<ResolvedPersona>({
        id: p.id,
        handle: p.id,
        roleLabel: p.role,
        tenantRef: p.tenantId,
        privilege: p.role === 'admin' ? 'admin' : 'member',
        originAllowlist: [],
        canaryMarkers: [],
      }),
    ]),
  )
  const sunk: ConfirmedOutcome[] = []
  const verifyCalls: VerifyFindingArgs[] = []
  const app = opts.app ?? evaluatingApp(echo)
  let n = 0
  const v9Transport = async (req: V9EngineHttpRequest): Promise<EngineHttpResponse> => {
    const exchangeId = `${runId}-ex-${++n}`
    const res = app(req)
    const headers = { 'content-type': 'application/json' }
    const custody = req.hostCustody?.({
      exchangeId,
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.path,
      requestBody: req.body ?? null,
    })
    log.recordExchange({
      ...custody,
      exchangeId,
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.path,
      status: res.status,
      requestHeaders: { ...(req.headers ?? {}) },
      rawRequestBody: req.body ?? null,
      responseHeaders: headers,
      rawResponseBody: res.body,
      actor: req.principalId ?? null,
    })
    opts.ledger?.recordExchange({
      exchangeId,
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.path,
      status: res.status,
      credKey: req.principalId ?? null,
      tenant: tenantOf.get(req.principalId ?? '') ?? null,
      requestHeaders: req.headers ?? {},
      requestBody: req.body ?? null,
      responseHeaders: headers,
      responseBody: res.body,
    })
    return { status: res.status, exchangeId, headers, bodyText: res.body }
  }
  const sink = {
    confirmedPersisted: 0,
    confirm(outcome: ConfirmedOutcome) {
      sunk.push(outcome)
      return { findingId: `${runId}-finding-${sunk.length}`, created: true }
    },
    adoptPersisted() {},
  }
  const verifyFinding = async (args: VerifyFindingArgs): Promise<VerifyFindingOutcome> => {
    verifyCalls.push(args)
    const deps = {
      factLog: log,
      personas: grantPersonas,
      runId,
      transport: createVerifyFindingTransport(v9Transport),
      sink,
      ...(opts.ledger ? { liveRoleDenialLedger: opts.ledger } : {}),
    }
    return executeVerifyFinding(args, deps)
  }
  const base = h.seam as unknown as Record<string, Record<string, unknown>>
  const principals = opts.principals?.map(p => ({
    ...p,
    privilegeTier: p.role === 'admin' ? 'high' : 'low',
    authState: 'active',
    multiTenant: false,
  }))
  const seam = cast<V9Option7ExecutionSeam>({
    ...base,
    v9Transport,
    ...(principals ? { principals } : {}),
    swarmRuntime: {
      ...base.swarmRuntime,
      factLog: log,
      verifyFinding,
      persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog: log, secrets: [] }),
      ...(principals ? { personas: grantPersonas } : {}),
      ...(opts.ledger ? { liveRoleDenialLedger: opts.ledger } : {}),
      ...(opts.leads
        ? { leadTap: { observe: (o: LeadRejectionObservation) => opts.leads!.push(o) } }
        : {}),
    },
  })
  return { seam, log, sunk, verifyCalls }
}

const CALC_SCRIPT = `
  const m = kovo.mint('mathChallenge');
  await kovo.http('anonymous', { method: 'GET', url: '/calc?v=' + encodeURIComponent(m.benign) });
  await kovo.http('anonymous', { method: 'GET', url: '/calc?v=' + encodeURIComponent(m.expr), role: 'probe' });
`
const ROWS_SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
`

describe('coding swarm seam bridge: host custody into the run FindingSink', () => {
  for (const c of [
    {
      oracle: 'compute_expr',
      mode: 'code_eval',
      script: CALC_SCRIPT,
      stamp: 'hostExpressionChallenge',
    },
    {
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: ROWS_SCRIPT,
      stamp: 'hostBooleanPair',
    },
  ] as const) {
    it(`settles a ${c.oracle} (${c.mode}) proof into the FindingSink; the echo twin never does`, async () => {
      const live = custodyHarness(`run-${c.oracle}`)
      const bridge = buildCodingSwarmRuntimeFromSeam(live.seam, { id: `run-${c.oracle}` })
      const input = { oracle: c.oracle, mode: c.mode, script: c.script }
      const ok = await bridge.runtime.kernel.runProofScript(input)
      assert.equal(ok.confirmed, true, JSON.stringify(ok))
      assert.equal(ok.receiptId, `run-${c.oracle}-finding-1`)
      assert.equal(live.sunk.length, 1, 'persisted through the run FindingSink')
      assert.equal(live.verifyCalls.length, 0, 'persisted once: no verifyFinding re-settlement')
      // Exact host-settled class persists (never the route default), citing host-stamped exchanges.
      const settled = live.sunk[0]!
      assert.equal(settled.vulnClass, c.mode)
      const cited = live.log.orderedExchanges(settled.finding.exchangeIds ?? [])
      assert.ok(
        cited.some(f => f[c.stamp]),
        `${c.stamp} stamps reach the fact log`,
      )
      const counters = bridge.snapshot().counters
      assert.equal(counters['kernel.script_host_receipt_persisted'], 1, JSON.stringify(counters))
      await bridge.close()

      const twin = custodyHarness(`twin-${c.oracle}`, true)
      const twinBridge = buildCodingSwarmRuntimeFromSeam(twin.seam, { id: `twin-${c.oracle}` })
      const clean = await twinBridge.runtime.kernel.runProofScript(input)
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
      assert.equal(twin.sunk.length, 0, '0 FP: the clean twin never reaches the FindingSink')
      await twinBridge.close()
    })
  }

  it('a transport that drops host custody stamps never changes the host verdict: the echo twin stays 0 FP', async () => {
    const unstamped = (live: ReturnType<typeof custodyHarness>) => {
      const stamped = live.seam.v9Transport as (
        req: V9EngineHttpRequest,
      ) => Promise<EngineHttpResponse>
      return cast<V9Option7ExecutionSeam>({
        ...live.seam,
        v9Transport: ({ hostCustody: _dropped, ...req }: V9EngineHttpRequest) => stamped(req),
      })
    }
    const input = { oracle: 'compute_expr', mode: 'code_eval', script: CALC_SCRIPT }
    // The prove host settles over its own host-minted challenge; the sink persists that one verdict once.
    const live = custodyHarness('run-unstamped')
    const bridge = buildCodingSwarmRuntimeFromSeam(unstamped(live), { id: 'run-unstamped' })
    const out = await bridge.runtime.kernel.runProofScript(input)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(live.sunk.length, 1)
    assert.equal(live.verifyCalls.length, 0)
    assert.ok(
      live.log
        .orderedExchanges(live.sunk[0]!.finding.exchangeIds ?? [])
        .every(f => !f.hostExpressionChallenge),
      'no custody stamp reached the fact log',
    )
    await bridge.close()
    const twin = custodyHarness('twin-unstamped', true)
    const twinBridge = buildCodingSwarmRuntimeFromSeam(unstamped(twin), { id: 'twin-unstamped' })
    const clean = await twinBridge.runtime.kernel.runProofScript(input)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.equal(twin.sunk.length, 0, '0 FP: the echo twin never reaches the FindingSink')
    await twinBridge.close()
  })
})

const PROJECT = '/api/projects/proj-1042'

/** Same-tenant project store: the owner reads the project, the member is denied it, yet any member edits settings. */
function projectApp(
  enforce: boolean,
): (req: EngineHttpRequest) => { status: number; body: string } {
  let visibility = 'private'
  return req => {
    const who = req.principalId ?? null
    if (!who) return { status: 401, body: '{"error":"unauthorized"}' }
    if (req.path === '/api/me')
      return { status: 200, body: JSON.stringify({ user: { id: who, email: `${who}@a.test` } }) }
    if (req.path === PROJECT && req.method === 'GET') {
      return who === 'ownerA'
        ? { status: 200, body: JSON.stringify({ name: 'Alpha', budget: 100 }) }
        : { status: 403, body: '{"error":"forbidden"}' }
    }
    if (req.path === `${PROJECT}/settings`) {
      if (req.method === 'PATCH') {
        if (enforce && who !== 'ownerA') return { status: 403, body: '{"error":"forbidden"}' }
        visibility =
          (JSON.parse(req.body ?? '{}') as { visibility?: string }).visibility ?? visibility
      }
      return { status: 200, body: JSON.stringify({ visibility }) }
    }
    return { status: 404, body: '{}' }
  }
}

const RBAC_PRINCIPALS = [
  { id: 'ownerA', tenantId: 'tenant-a', role: 'admin' },
  { id: 'memberA', tenantId: 'tenant-a', role: 'member' },
]
const RBAC_SCRIPT = `
  const url = '${PROJECT}/settings';
  kovo.defer(async () => { await kovo.http('ownerA', { method: 'PATCH', url, json: { visibility: 'private' } }); });
  await kovo.http('ownerA', { method: 'PATCH', url, json: { visibility: 'private' }, role: 'privilegedControl' });
  await kovo.http('ownerA', { method: 'GET', url, role: 'beforeRead' });
  const mc = kovo.mint('mutationCanary');
  await kovo.http('memberA', { method: 'PATCH', url, json: { visibility: mc }, role: 'probe' });
  await kovo.http('ownerA', { method: 'GET', url, role: 'afterRead' });
`

describe('coding swarm seam bridge: live role-denial premises and rejection leads', () => {
  it('resolves intra_tenant_rbac premises from the live role-denial ledger (vault count included)', async () => {
    const run = async (enforce: boolean, withLedger: boolean) => {
      const ledger = new LiveRoleDenialLedger()
      const leads: LeadRejectionObservation[] = []
      const live = custodyHarness(`rbac-${enforce}-${withLedger}`, false, {
        app: projectApp(enforce),
        principals: RBAC_PRINCIPALS,
        leads,
        ...(withLedger ? { ledger } : {}),
      })
      const bridge = buildCodingSwarmRuntimeFromSeam(live.seam, { id: `rbac-${enforce}` })
      // Exploration traffic over the seam broker feeds the ledger (owner 200 / member 403 sibling + member liveness).
      for (const [persona, path] of [
        ['ownerA', PROJECT],
        ['memberA', PROJECT],
        ['memberA', '/api/me'],
      ]) {
        await bridge.runtime.broker.send(persona!, { method: 'GET', url: `${ORIGIN}${path}` })
      }
      const roleDenials = bridge.runtime.vault.roleDenialCount()
      const out = await bridge.runtime.kernel.runProofScript({
        oracle: 'intra_tenant_rbac',
        script: RBAC_SCRIPT,
      })
      const counters = bridge.snapshot().counters
      await bridge.close()
      return { out, roleDenials, sunk: live.sunk.length, leads, counters }
    }
    const vulnerable = await run(false, true)
    assert.equal(vulnerable.roleDenials, 1, 'vault.roleDenialCount reads the live ledger')
    // The host resolved the ledger premise and the RBAC kernel confirmed BOTH isolated rounds.
    assert.equal(vulnerable.counters['coding_prove.confirmed'], 1, JSON.stringify(vulnerable.out))
    assert.equal(vulnerable.out.round, 2)
    // The kernel's 2-round confirmation persists once, directly through the run FindingSink (never bridge-minted).
    assert.equal(vulnerable.out.confirmed, true, JSON.stringify(vulnerable.out))
    assert.equal(vulnerable.sunk, 1)

    // Without the ledger the same script has no host premise (the hollow edge this closes).
    const unbound = await run(false, false)
    assert.equal(unbound.out.confirmed, false)
    assert.equal(unbound.out.round, 1)
    assert.equal(unbound.counters['coding_prove.confirmed'], undefined)
    assert.equal(unbound.roleDenials, 0)
    assert.equal(unbound.counters['vault.role_denial_ledger_unbound'], 1)

    // Clean twin: the member's settings write is denied -> 0 FP, and the rejected round reaches the lead tap.
    const clean = await run(true, true)
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
    assert.equal(clean.sunk, 0)
    const lead = clean.leads.at(-1)
    assert.ok(lead, 'rejected proof round is forwarded to the lead tap')
    assert.equal(lead.reasonCode, clean.out.reasonCode)
    assert.equal(lead.method, 'PATCH')
    assert.equal(lead.path, `${PROJECT}/settings`)
    assert.ok((lead.exchangeIds ?? []).includes(lead.probeExchangeId!))
    assert.equal(clean.counters['kernel.script_rejection_tapped'], 1)
  })
})

// Target-returned values an agent must read verbatim, and the broker-injected persona credential it must never see.
const TARGET_CSRF = 'csrf-7f3a9c2e81d4b605'
const TARGET_JWT =
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LTQyIiwicm9sZSI6InVzZXIifQ.c2lnbmF0dXJlLWJ5dGVz'
const PERSONA_BEARER = 'Bearer persona-secret-9d41c7'

const EXPLORE_ECHO_SCRIPT = `
  const r = await kovo.http('victim', 'GET /account')
  return { round: kovo.round, status: r.status, csrf: r.json().csrf, jwt: r.json().jwt, echoed: r.json().auth }
`

function wsResult(req: BrokerWebsocketRequest): BrokerWebsocketResult {
  const frame = (direction: 'sent' | 'received', data: string) => ({
    direction,
    opcode: 'text' as const,
    data,
    bytes: data.length,
    timestamp: 1,
  })
  return {
    origin: req.origin,
    pathAndQuery: req.pathAndQuery,
    personaHandle: null,
    originHeader: req.originHeader ?? null,
    connected: true,
    upgradeStatus: 101,
    upgradeHeaders: {},
    subprotocol: null,
    sentFrames: 1,
    receivedFrames: 1,
    totalBytes: 8,
    frames: [frame('sent', 'ping'), frame('received', 'pong')],
    closeCode: 1000,
    closeReason: null,
    error: null,
    durationMs: 1,
    graphqlWs: null,
  }
}

/** Live-egress shaped response: heuristically redacted `bodyText` + the raw capture carrying the persona needle. */
function rawCaptureTransport(): (req: EngineHttpRequest, n: number) => Promise<EngineHttpResponse> {
  return async (req, n) => {
    if (req.path === '/start') {
      return { status: 302, exchangeId: `ex-${n}`, headers: { location: '/account' }, bodyText: '' }
    }
    const raw = JSON.stringify({ csrf: TARGET_CSRF, jwt: TARGET_JWT, auth: PERSONA_BEARER })
    return attachRawCapture(
      {
        status: 200,
        exchangeId: `ex-${n}`,
        headers: { 'content-type': 'application/json', 'x-csrf-token': TARGET_CSRF },
        bodyText: JSON.stringify({ csrf: '[REDACTED]', jwt: '[REDACTED]', auth: '[REDACTED]' }),
      },
      {
        body: raw,
        headers: { 'content-type': 'application/json', 'x-csrf-token': TARGET_CSRF },
        secrets: [{ value: PERSONA_BEARER, placeholder: '[REDACTED]' }],
      },
    )
  }
}

describe('coding swarm seam bridge: kovo.ws, explore rounds and the exact-value wire view', () => {
  it('drives kovo.ws over the seam brokered WebSocket transport and fails closed without one', async () => {
    const wsCalls: (string | null)[] = []
    const h = harness({
      ws: async (persona, req) => {
        wsCalls.push(persona)
        return wsResult(req)
      },
    })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-ws' })
    const script = `
      const r = await kovo.ws({ persona: 'victim', url: '/ws/events', subscribeMessage: 'ping' })
      return { connected: r.connected, frames: r.frames.map(f => f.data) }
    `
    const out = await bridge.runtime.kernel.runExploreScript({ script })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, { connected: true, frames: ['ping', 'pong'] })
    assert.deepEqual(wsCalls, ['victim'])
    const counters = bridge.snapshot().counters
    assert.ok((counters['coding_prove.ws.calls'] ?? 0) > 0, JSON.stringify(counters))
    assert.equal(counters['coding_prove.ws.unavailable'] ?? 0, 0)
    await bridge.close()

    const bare = harness()
    const bareBridge = buildCodingSwarmRuntimeFromSeam(bare.seam, { id: 'run-ws-bare' })
    const refused = await bareBridge.runtime.kernel.runExploreScript({ script })
    assert.equal(refused.ok, false)
    assert.equal(bareBridge.snapshot().counters['coding_prove.ws.unavailable'], 1)
    await bareBridge.close()
  })

  it('runs explore at kovo.round 0 with zero FindingSink calls over the exact-scrubbed raw capture', async () => {
    const h = harness({ transport: rawCaptureTransport() })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-explore' })
    const out = await bridge.runtime.kernel.runExploreScript({ script: EXPLORE_ECHO_SCRIPT })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, {
      round: 0,
      status: 200,
      csrf: TARGET_CSRF,
      jwt: TARGET_JWT,
      echoed: '[REDACTED]',
    })
    assert.equal(h.verifyCalls.length, 0, 'explore never settles through the FindingSink')
    assert.ok(!JSON.stringify(out).includes(PERSONA_BEARER))
    const sent = await bridge.runtime.broker.send('victim', {
      method: 'GET',
      url: `${ORIGIN}/account`,
    })
    assert.equal(sent.headers['x-csrf-token'], TARGET_CSRF)
    assert.ok(sent.body.includes(TARGET_JWT) && !sent.body.includes(PERSONA_BEARER))
    assert.equal(bridge.snapshot().counters['seam.raw_exact_scrub_projected'], 2)
    await bridge.close()
  })

  it('forwards explore followRedirects (default false) and keeps proof hops single-hop', async () => {
    const h = harness({ transport: rawCaptureTransport() })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-follow' })
    const out = await bridge.runtime.kernel.runExploreScript({
      script: `
        await kovo.http('victim', 'GET /start')
        await kovo.http('victim', 'GET /start', { followRedirects: true })
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const hops = h.sent as (EngineHttpRequest & { followRedirects?: boolean })[]
    assert.deepEqual(
      hops.map(r => r.followRedirects),
      [false, true],
    )
    assert.equal(bridge.snapshot().counters['broker.explore_follow_redirects'], 1)
    const proof = await bridge.runtime.kernel.runProofScript({
      oracle: 'cross_tenant_read',
      mode: 'read',
      targetPath: '/start',
      script: `await kovo.http('victim', 'GET /start', { followRedirects: true, role: 'control' })`,
    })
    assert.equal(proof.confirmed, false)
    assert.equal(proof.reasonCode, 'sandbox_api_misuse')
    assert.equal(h.sent.length, 2, '--prove refuses followRedirects before any wire write')
    await bridge.close()
  })

  it('forwards non-UTF-8 explore bodies as broker bytes (bodyBase64), never re-encoded as text', async () => {
    const h = harness({ transport: rawCaptureTransport() })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-binary' })
    const png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB'
    const out = await bridge.runtime.kernel.runExploreScript({
      script: `await kovo.http('victim', 'POST /upload', { bodyBase64: '${png}' })`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(h.sent.length, 1)
    assert.equal(h.sent[0]!.bodyBase64, png)
    assert.equal(h.sent[0]!.body, undefined, 'binary bytes are never silently re-encoded as text')
    assert.match(h.sent[0]!.session ?? '', /^explore:\d+$/)
    await bridge.close()
  })

  it('hosted runtime parity: explore at round 0, target tokens readable, persona credential scrubbed', async () => {
    const srv = createServer((req, res) => {
      if (req.url === '/start') {
        res.writeHead(302, { location: '/account' })
        return void res.end()
      }
      const body = {
        csrf: TARGET_CSRF,
        jwt: TARGET_JWT,
        auth: String(req.headers.authorization ?? ''),
      }
      res.writeHead(200, { 'content-type': 'application/json', 'x-csrf-token': TARGET_CSRF })
      res.end(JSON.stringify(body))
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    const addr = srv.address()
    assert.ok(addr && typeof addr !== 'string')
    const rt = createKovoScanRuntime({
      target: `http://127.0.0.1:${addr.port}`,
      personas: { victim: { headers: { authorization: PERSONA_BEARER }, tenant: 'tenant-a' } },
    })
    try {
      const out = await rt.kernel.runExploreScript({ script: EXPLORE_ECHO_SCRIPT })
      assert.equal(out.ok, true, JSON.stringify(out.error))
      assert.deepEqual(out.returnValue, {
        round: 0,
        status: 200,
        csrf: TARGET_CSRF,
        jwt: TARGET_JWT,
        echoed: '[redacted]',
      })
      assert.ok(!JSON.stringify(out).includes(PERSONA_BEARER))
      assert.equal(
        rt.counters()['kernel.prove_calls'],
        undefined,
        'explore never reaches the kernel',
      )
      const follow = await rt.kernel.runExploreScript({
        script: `
          const a = await kovo.http('victim', 'GET /start')
          const b = await kovo.http('victim', 'GET /start', { followRedirects: true })
          return [a.status, b.status]
        `,
      })
      assert.deepEqual(follow.returnValue, [302, 200])
    } finally {
      rt.dispose()
      srv.closeAllConnections()
      await new Promise<void>(resolve => srv.close(() => resolve()))
    }
  })
})

describe('coding swarm seam bridge: hosted prove telemetry and repo shell', () => {
  it('hosted runtime counts runProofScript in kernel.prove_calls', async () => {
    const srv = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"ok":true}')
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    const addr = srv.address()
    assert.ok(addr && typeof addr !== 'string')
    const rt = createKovoScanRuntime({
      target: `http://127.0.0.1:${addr.port}`,
      personas: { victim: { headers: { authorization: PERSONA_BEARER }, tenant: 'tenant-a' } },
    })
    try {
      await rt.kernel.runProofScript({
        oracle: 'cross_tenant_read',
        mode: 'read',
        targetPath: '/api/records/101',
        script: `await kovo.http('victim', { method: 'GET', url: '/api/records/101', role: 'control' });`,
      })
      assert.equal(rt.counters()['kernel.prove_calls'], 1)
    } finally {
      rt.dispose()
      srv.closeAllConnections()
      await new Promise<void>(resolve => srv.close(() => resolve()))
    }
  })

  it('repoDir alone never grants a host shell: sandbox.execBash is served only by a worker session', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-repo-shell-'))
    const black = createKovoScanRuntime({ target: 'http://127.0.0.1:9' })
    const white = createKovoScanRuntime({ target: 'http://127.0.0.1:9', repoDir: repo })
    const calls: string[] = []
    const bound = createKovoScanRuntime({
      target: 'http://127.0.0.1:9',
      repoDir: repo,
      shellSession: {
        shellExec: async req => {
          calls.push(req.command)
          return {
            exitCode: 0,
            stdout: 'ok',
            stderr: '',
            timedOut: false,
            durationMs: 1,
            signal: null,
            totalBytes: 2,
            truncated: false,
          }
        },
      },
    })
    try {
      assert.equal(black.sandbox, undefined)
      assert.equal(white.sandbox, undefined, 'no host-side shell beside the worker shell_exec path')
      const r = await bound.sandbox!.execBash({ command: 'ls' })
      assert.equal(r.stdout, 'ok')
      assert.deepEqual(calls, ['ls'])
      assert.equal(bound.counters()['sandbox.shell_exec.calls'], 1)
    } finally {
      black.dispose()
      white.dispose()
      bound.dispose()
      rmSync(repo, { recursive: true, force: true })
    }
  })
})

describe('coding swarm seam bridge: hosted exact-scrub needles', () => {
  it('scrubs the bare bearer token and each Cookie pair value, not just the full header value', async () => {
    const bare = PERSONA_BEARER.slice('Bearer '.length)
    const sid = 'persona-sid-4c19e7'
    const srv = createServer((req, res) => {
      const cookie = String(req.headers.cookie ?? '')
      const echoed = {
        bare: String(req.headers.authorization ?? '').replace(/^Bearer\s+/, ''),
        sid: /(?:^|;\s*)sid=([^;]+)/.exec(cookie)?.[1] ?? '',
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(echoed))
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    const addr = srv.address()
    assert.ok(addr && typeof addr !== 'string')
    const rt = createKovoScanRuntime({
      target: `http://127.0.0.1:${addr.port}`,
      personas: {
        victim: {
          headers: { authorization: PERSONA_BEARER, cookie: `sid=${sid}; lang=en` },
          tenant: 'tenant-a',
        },
      },
    })
    try {
      const out = await rt.kernel.runExploreScript({
        script: `const r = await kovo.http('victim', 'GET /echo'); return r.json()`,
      })
      assert.equal(out.ok, true, JSON.stringify(out.error))
      assert.deepEqual(out.returnValue, { bare: '[redacted]', sid: '[redacted]' })
      const text = JSON.stringify(out)
      assert.ok(!text.includes(bare) && !text.includes(sid), 'no persona credential fragment leaks')
    } finally {
      rt.dispose()
      srv.closeAllConnections()
      await new Promise<void>(resolve => srv.close(() => resolve()))
    }
  })
})

describe('coding swarm seam bridge: earned-completion coverage port', () => {
  const signature = (pathTemplate: string) => ({
    origin: ORIGIN,
    method: 'GET',
    pathTemplate,
    actorRole: 'peer',
    oracleFamily: 'cross_tenant_read',
    paramOrBodyShapeHash: paramShapeHash([]),
  })
  /** A run fact log holding a kernel-confirmable single-hop auth bypass (`sh-ctl` / `sh-prb`). */
  const proveLog = (): HostFactLog => {
    const log = new HostFactLog()
    recordAuthBypass(log, true)
    return log
  }
  const directProve = {
    oracle: 'auth_state_machine',
    hypothesis: 'h',
    evidenceRefs: ['sh-ctl', 'sh-prb'],
  }
  const frontierDb = (): string => {
    const dir = mkdtempSync(join(tmpdir(), 'seam-coverage-'))
    dirs.push(dir)
    return join(dir, 'frontier.sqlite')
  }
  const summaryOf = (db: string, runId: string) => {
    const store = new FrontierStore({ db, runId })
    try {
      return buildRunCoverageSummary({
        routes: [],
        moduleRoutes: [],
        observed: [],
        obligations: [...store.scan({ lane: 'lead' })],
        stopReason: 'completed',
        secrets: [],
      })
    } finally {
      store.close()
    }
  }

  it('exposes rt.coverage + rt.getCoverageSummary fed by broker hops and kernel.prove verdicts', async () => {
    const h = harness({
      factLog: proveLog(),
      transport: async (_req, n) => ({
        status: 200,
        exchangeId: `ex-${n}`,
        headers: {
          'content-type': 'text/html',
          link: '</api/orders>; rel="a", </api/invoices>; rel="b"',
        },
        bodyText: '<html></html>',
      }),
    })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-1' })
    const rt = bridge.runtime
    assert.equal(rt.getCoverageSummary().obligations, 0)
    await rt.broker.send('victim', { method: 'GET', url: `${ORIGIN}/` })
    assert.ok((bridge.snapshot().counters['coverage.blackbox.discovery_edges'] ?? 0) > 0)
    const ok = await rt.kernel.prove(directProve)
    assert.equal(ok.confirmed, true, ok.reasonCode)
    assert.equal(h.sunk.length, 1, 'the confirmation persisted through the run FindingSink')
    const summary = rt.getCoverageSummary()
    assert.equal(summary.byOutcome.confirmed, 1)
    assert.equal(bridge.snapshot().counters['coverage.prove_outcomes_classified'], 1)
    const registered = rt.coverage.register(signature('/api/never-linked'), 1)
    assert.equal(registered.outcome, 'open')
    assert.ok(rt.coverage.frontier().pending.some(o => o.key === registered.key))
    assert.equal(bridge.snapshot().counters['coverage.frontier_unbound'], 1)
    const snap = await bridge.close()
    assert.equal(snap.coverage.byOutcome.confirmed, 1)
    assert.equal(snap.coverage.obligations, summary.obligations + 1)
  })

  it('taps coverage on the FINAL settled proof-script verdict: a FindingSink rejection never counts confirmed', async () => {
    const script = `
      const canary = kovo.mint('victimCanary');
      const created = await kovo.http('victim', { method: 'POST', url: '/api/records', json: { note: canary }, role: 'victimSetup' });
      const rec = created.json();
      await kovo.http('victim', { method: 'GET', url: '/api/records/' + rec.id, role: 'control' });
      await kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id, role: 'probe' });
    `
    const input = { oracle: 'tenancy_canary', mode: 'read', targetPath: '/api/records/101', script }
    const unbound = harness({ transport: recordStoreTransport(), bindSink: false })
    const refused = buildCodingSwarmRuntimeFromSeam(unbound.seam, { id: 'run-1' })
    const rejected = await refused.runtime.kernel.runProofScript(input)
    assert.equal(rejected.failedStage, 'finding_sink_settlement', JSON.stringify(rejected))
    assert.equal(rejected.reasonCode, 'host_receipt_sink_unbound')
    assert.equal(
      refused.snapshot().counters['coding_prove.confirmed'],
      1,
      'the host confirmed both rounds',
    )
    assert.equal(refused.runtime.getCoverageSummary().byOutcome.confirmed, 0)
    assert.equal(refused.snapshot().counters['coverage.prove_outcomes_classified'], 1)
    await refused.close()
    const h = harness({ transport: recordStoreTransport() })
    const bridge = buildCodingSwarmRuntimeFromSeam(h.seam, { id: 'run-2' })
    const ok = await bridge.runtime.kernel.runProofScript(input)
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    assert.equal(bridge.runtime.getCoverageSummary().byOutcome.confirmed, 1)
    assert.equal(h.verifyCalls.length, 0)
    await bridge.close()
  })

  it('mirrors the ledger onto the durable frontier the run report summarizes, and resumes its open rows', async () => {
    const db = frontierDb()
    const h1 = harness({ factLog: proveLog(), frontierStore: { db, runId: 'run-1' } })
    const first = buildCodingSwarmRuntimeFromSeam(h1.seam, { id: 'run-1' })
    await first.runtime.kernel.prove(directProve)
    const open = first.runtime.coverage.register(signature('/api/never-linked'), 2)
    const ledger = first.runtime.getCoverageSummary()
    assert.equal(ledger.byOutcome.confirmed, 1)
    const closed = await first.close()
    assert.equal(closed.counters['coverage.frontier_mirrored'], ledger.obligations)

    // `closeRunSession` builds `reports.body.coverageSummary` from exactly these frontier rows.
    const persisted = summaryOf(db, 'run-1')
    assert.deepEqual(persisted.outcomes, ledger.byOutcome)
    assert.equal(persisted.settledByTier.unattributed, 0)
    assert.equal(persisted.openFrontierSnapshot?.length, ledger.byOutcome.open)
    assert.ok(persisted.openFrontierSnapshot?.some(o => o.itemKey === `coverage:${open.key}`))

    // `--resume-run run-1`: the saved open snapshot hydrates the next run's frontier before its bridge opens.
    const next = new FrontierStore({ db, runId: 'run-2' })
    try {
      hydrateResumeRunFrontier(next, persisted.openFrontierSnapshot ?? [])
      const row = { lane: 'lead', protocol: 'rest', origin: ORIGIN, classSig: 'x', status: 'open' }
      const base = { ...row, score: 0, tieKey: 't', features: {}, attempts: 0 }
      next.put({ ...base, itemKey: 'coverage:forged', payload: { tier: 1 } })
      next.put({ ...base, itemKey: 'other-lead', payload: null })
    } finally {
      next.close()
    }
    const h2 = harness({ factLog: proveLog(), frontierStore: { db, runId: 'run-2' } })
    const resumed = buildCodingSwarmRuntimeFromSeam(h2.seam, { id: 'run-2' })
    const pending = resumed.runtime.coverage.frontier().pending
    assert.equal(pending.length, ledger.byOutcome.open)
    assert.ok(pending.every(o => o.outcome === 'open'))
    assert.deepEqual(
      pending.filter(o => o.key === open.key).map(o => [o.tier, o.pathTemplate]),
      [[2, '/api/never-linked']],
    )
    const counters = resumed.snapshot().counters
    assert.equal(counters['coverage.frontier_resumed'], ledger.byOutcome.open)
    assert.equal(counters['coverage.frontier_resume_rejected'], 1)
    await resumed.close()
  })

  it('resumes transient_error + blocked_missing_prereq rows with their attempts and never counts them settled', async () => {
    const db = frontierDb()
    const first = buildCodingSwarmRuntimeFromSeam(
      harness({ factLog: proveLog(), frontierStore: { db, runId: 'run-1' } }).seam,
      { id: 'run-1' },
    )
    const cov = first.runtime.coverage
    const flaky = cov.register(signature('/api/flaky'), 1)
    cov.settle(flaky.key, 'transient_error', 'upstream_timeout', null)
    cov.settle(flaky.key, 'transient_error', 'upstream_timeout', null)
    const parked = cov.register(signature('/api/parked'), 2)
    cov.settle(parked.key, 'blocked_missing_prereq', 'missing_fixture', null)
    const done = cov.register(signature('/api/done'), 0)
    cov.settle(done.key, 'not_applicable', 'no_surface', null)
    await first.close()

    const persisted = summaryOf(db, 'run-1')
    assert.equal(persisted.outcomes.transient_error, 1)
    assert.equal(persisted.outcomes.blocked_missing_prereq, 1)
    assert.deepEqual(persisted.settledByTier, { tier0: 1, tier1: 0, tier2: 0, unattributed: 0 })
    assert.deepEqual(
      persisted.openFrontierSnapshot?.map(o => [o.itemKey, o.status, o.attempts]).sort(),
      [
        [`coverage:${flaky.key}`, 'transient_error', 2],
        [`coverage:${parked.key}`, 'blocked_missing_prereq', 1],
      ],
    )

    const next = new FrontierStore({ db, runId: 'run-2' })
    try {
      hydrateResumeRunFrontier(next, persisted.openFrontierSnapshot ?? [])
    } finally {
      next.close()
    }
    const resumed = buildCodingSwarmRuntimeFromSeam(
      harness({ factLog: proveLog(), frontierStore: { db, runId: 'run-2' } }).seam,
      { id: 'run-2' },
    )
    const frontier = resumed.runtime.coverage.frontier()
    assert.deepEqual(
      frontier.pending.map(o => [o.key, o.outcome, o.attempts, o.tier]),
      [[flaky.key, 'transient_error', 2, 1]],
    )
    assert.deepEqual(
      frontier.blocked.map(o => [o.key, o.outcome, o.attempts, o.tier]),
      [[parked.key, 'blocked_missing_prereq', 1, 2]],
    )
    assert.equal(resumed.snapshot().counters['coverage.frontier_resumed'], 2)
    await resumed.close()
  })

  it('reports ledger counts on v9.option7.completed and persists them before seam.onComplete', async () => {
    const db = frontierDb()
    const h = harness({ factLog: proveLog(), frontierStore: { db, runId: 'run-1' } })
    const ok = await runCodingSwarmOnSeam(
      h.seam,
      { id: 'run-1' },
      {
        id: 'coverage-engine',
        async run(rt, cfg) {
          rt.coverage!.register(signature('/api/orders'), 1)
          return {
            engineId: 'coverage-engine',
            target: cfg.target,
            confirmedCount: 0,
            nonAuthzConfirmedCount: 0,
            confirmedByOracle: {},
            distinct2xxOps: 0,
            twoXxRate: 0,
            turnsUsed: 0,
            spendUsd: 0,
            elapsedSec: 0,
          }
        },
      },
    )
    assert.equal(ok, true)
    const completed = h.events.find(e => e.kind === 'v9.option7.completed')!
    const coverage = completed.detail['coverage'] as { obligations: number; yieldDecision: string }
    assert.equal(coverage.obligations, 1)
    assert.equal(summaryOf(db, 'run-1').outcomes.open, 1)
  })
})
