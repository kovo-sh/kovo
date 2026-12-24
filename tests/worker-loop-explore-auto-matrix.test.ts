/**
 * Rung-1 (`<5s`, `$0`, unmocked loopback): a swarm worker's own `kovo-run` explore settles its planted owner readbacks.
 * Scripted LLM port -> real worker loop -> real seam kernel port (`createSeamKernelPort`) -> real `CodingProveHost` ->
 * real `RequestBroker` -> 127.0.0.1 app -> sealed host fact log -> untouched kernel -> FindingSink -> swarm board.
 *   a. vulnerable app: the worker only reads the owner's record, yet the cross-tenant leak confirms and boards once, and
 *      a later round over the same route template is never re-proved;
 *   b. clean twins (tenant ownership enforced, a public route): the sweep runs, strict 0 confirmations;
 *   c. an abort, a passed deadline, a spent budget or an operator `turn_budget` drain trip after the first proof: the
 *      next row is refused, not proved (the session reads the real run stop gate's `admits()`, as the floor's `open()`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { RunStopGate } from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { FindingSink } from '../src/server/verify/finding-sink.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'
import { attestedPersonas } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-4b8d02f6c1' },
  { handle: 'bob', tenant: 'tenant-b', role: 'member', token: 'sess-bob-91e7a3d05c' },
  { handle: 'carol', tenant: 'tenant-c', role: 'member', token: 'sess-carol-c60f8b27e4' },
]
/** alice's host-planted, owner-exclusive seed markers: record `5100 + n` of `/api/r<n>` carries marker n. */
const MARKERS = ['kovo_tc_WkExAm00Rw7q2wE9rT5yU1', 'kovo_tc_WkExAm01Rw7q2wE9rT5yU1'] as const

type Twin = 'vulnerable' | 'clean' | 'public'
type StopFact = 'none' | 'aborted' | 'deadline' | 'budget' | 'turn_budget'

const recordRoute =
  (twin: Twin) =>
  ({ actor, url }: FixtureRequest): FixtureReply => {
    const n = ['/api/r0/5100', '/api/r1/5101'].indexOf(url.pathname)
    if (actor === null && twin !== 'public') return [401, { error: 'unauthorized' }]
    if (n < 0) return [404, { error: 'not_found' }]
    if (twin === 'clean' && actor !== 'alice') return [403, { error: 'forbidden' }]
    return [200, { id: 5100 + n, note: MARKERS[n] }]
  }

/** An LLM (the one faked edge) that issues each script as one `kovo-run` explore, then replies. */
function exploringLlm(scripts: readonly string[]): SwarmLlmPort {
  let calls = 0
  const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
  return {
    model: 'scripted',
    contextWindow: 200_000,
    calls: () => calls,
    spendUsd: () => 0,
    async complete() {
      const stdin = scripts[calls]
      calls += 1
      if (stdin === undefined)
        return { text: 'done', toolCalls: [], finishReason: 'stop', usage, model: 'scripted' }
      const fn = { name: 'bash', arguments: JSON.stringify({ command: 'kovo-run', stdin }) }
      const toolCalls = [{ id: `c${calls}`, type: 'function' as const, function: fn }]
      return { text: '', toolCalls, finishReason: 'tool_calls', usage, model: 'scripted' }
    },
  }
}

/** One real worker session over the loopback `twin`; `stopAfterFirstReceipt` flips that stop fact mid-sweep. */
async function runWorker(
  t: TestContext,
  o: {
    readonly twin: Twin
    readonly scripts: readonly string[]
    readonly stopAfterFirstReceipt?: StopFact
  },
) {
  const origin = await startJsonFixture(t, PERSONAS, recordRoute(o.twin))
  const factLog = createHostFactLog()
  const ac = new AbortController()
  const cfg = { target: origin, budgetUsd: 50, deadlineMs: Date.now() + 60_000 } // mutable: the live deadline
  let spendUsd = 0
  const counters = new Map<string, number>()
  const count = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  const gateRt = {
    hostRuntime: liveHostRuntime,
    telemetry: { recordCounter: count, spendUsd: () => spendUsd },
  }
  const gate = new RunStopGate(gateRt as unknown as KovoScanRuntime, cfg) // reads `cfg.deadlineMs` live
  t.after(() => gate.dispose())
  let persisted = 0
  const sink: FindingSink = {
    confirm: () => {
      persisted += 1
      if (o.stopAfterFirstReceipt === 'aborted') ac.abort()
      if (o.stopAfterFirstReceipt === 'deadline') cfg.deadlineMs = Date.now() - 1
      if (o.stopAfterFirstReceipt === 'budget') spendUsd = 50
      if (o.stopAfterFirstReceipt === 'turn_budget') gate.stop('turn_budget') // a drain: no signal aborts
      return { findingId: `finding-${persisted}`, created: true }
    },
    confirmedPersisted: 0,
  }
  const kernel = createSeamKernelPort(
    {
      runId: 'run-worker-explore',
      seam: {
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture_web_root' },
        v9AdjudicatorTransportOf: () => () =>
          Promise.reject(new Error('fixture: no adjudicator egress')),
        storage: { event: () => {}, run: id => ({ id, approvedPersonaIds: [] }) },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
        },
      },
      bump: count,
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    attestedPersonas(
      PERSONAS.map(p => ({
        id: p.handle,
        tenant: p.tenant,
        role: p.role,
        authenticated: true,
        ...custodySeedsOf(p.handle === 'alice' ? MARKERS : []),
        routingHeaders: {},
      })),
    ),
  )
  const llm = exploringLlm(o.scripts)
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [origin],
    llm,
    personas: PERSONAS.map(p => ({
      id: p.handle,
      authenticated: true,
      tenant: p.tenant,
      role: p.role,
    })),
    broker: {
      send: () => assert.fail('explore rounds send via the kernel'),
      factLogCount: () => 0,
    },
    kernel,
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: null,
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: count,
      spendUsd: () => spendUsd,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  const board = new SwarmBoard(() => {})
  t.after(() => board.dispose())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-worker-explore-am-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const result = await runMinimalCodingWorker({
    role: { kind: 'child', brief: '' },
    rt,
    llm,
    board,
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'repo:svc',
    target: origin,
    sessionId: 's-w1',
    scratchDir: join(dir, 'w1'),
    signal: AbortSignal.any([gate.signal, ac.signal]),
    admitTurn: () => true,
    admitsWork: () => gate.admits(),
    contextWindow: 32_000,
    toolOutputMaxBytes: 16_384,
    budgetUsd: 50,
    deadlineMs: () => cfg.deadlineMs,
  })
  const counter = (name: string) => counters.get(name) ?? 0
  return {
    result,
    boarded: board.confirmedCount,
    persisted,
    typedRequests: counter('coding_prove.explore_auto_matrix.typed_request'),
    unadmitted: counter('kernel.explore_auto_matrix_unadmitted'),
    counter,
  }
}

const READ_R0 = "await kovo.http('alice', '/api/r0/5100')"
const READ_R1 = "await kovo.http('alice', '/api/r1/5101')"

describe('worker explore auto-matrix: a plain owner read settles through the kernel', () => {
  it('vulnerable app: confirms, boards once, and never re-proves the settled route', async t => {
    const r = await runWorker(t, { twin: 'vulnerable', scripts: [READ_R0, READ_R0] })
    assert.equal(r.counter('coding_swarm_minimal.kovo_run.route.explore'), 2)
    assert.equal(r.typedRequests, 1, 'the second round replays nothing')
    assert.equal(r.counter('coding_prove.explore_auto_matrix.deduplicated'), 1)
    assert.equal(r.counter('kernel.confirmed'), 1)
    assert.equal(r.persisted, 1)
    assert.equal(r.boarded, 1)
    assert.deepEqual(r.result.confirmed, [
      { oracle: 'tenancy_canary', subject: 'GET /api/r0/:id', receiptId: 'finding-1' },
    ])
  })

  for (const twin of ['clean', 'public'] as const)
    it(`${twin} twin: the sweep runs and confirms nothing`, async t => {
      const r = await runWorker(t, { twin, scripts: [READ_R0] })
      assert.equal(r.typedRequests, 1, 'non-vacuous: the row was proved')
      assert.equal(r.counter('kernel.confirmed'), 0)
      assert.equal(r.persisted, 0)
      assert.equal(r.boarded, 0)
      assert.deepEqual(r.result.confirmed, [])
    })
})

describe('worker explore auto-matrix: the gate stops firing on a stop fact', () => {
  const scripts = [`${READ_R0}\n${READ_R1}`]

  it('control: with no stop fact both rows are proved', async t => {
    const r = await runWorker(t, { twin: 'vulnerable', scripts })
    assert.deepEqual([r.typedRequests, r.unadmitted, r.persisted, r.boarded], [2, 0, 2, 2])
  })

  for (const stop of ['aborted', 'deadline', 'budget', 'turn_budget'] as const)
    it(`${stop} after the first receipt: the second row is refused, the first stays boarded`, async t => {
      const r = await runWorker(t, { twin: 'vulnerable', scripts, stopAfterFirstReceipt: stop })
      assert.deepEqual([r.typedRequests, r.unadmitted, r.persisted, r.boarded], [1, 1, 1, 1])
    })
})
