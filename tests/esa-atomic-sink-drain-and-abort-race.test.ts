/**
 * Crash-persistence & root-lifecycle fault injection (all < 5s, loopback-free):
 *   1. `FindingSink.confirm` writes artifact + replay spec + finding + lead supersede in ONE transaction: a failing
 *      write rolls every sibling back (no orphan artifact / spec, no coverage report, no count).
 *   2. A stale background exchange-flush error never fails an unrelated transaction (explicit `flushNow` keeps it).
 *   3. A throwing FindingSink downgrades a host-confirmed proof to `finding_sink_persist_failed` + a durable event.
 *   4. `drainProofs` (bridge close) awaits every in-flight proof settlement and refuses new rounds afterwards.
 *   5. The run's horizon signal (seam upstream cancellation) aborts a running proof round as `run_aborted`, fast.
 *   6. A child launch racing the run abort never opens a workspace / fails the run; a failing release still settles.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { SwarmWorkspace } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { Store } from '../src/server/store.ts'
import { CodingProveHost, createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ORIGIN = 'http://127.0.0.1:4419'

async function storeHarness(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-esa-atomic-sink-'))
  const store = new Store(dataDir)
  t.after(() => {
    store.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(store, { seeds: [ORIGIN] })
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0]!, 'esa', 'test')
  const rows = (table: 'evidence' | 'replay_specs' | 'findings'): number =>
    Number(
      (
        store.session.client
          .prepare(`SELECT count(*) AS c FROM ${table} WHERE run_id = ?`)
          .get(run.id) as {
          c: number
        }
      ).c,
    )
  return { store, run, assignment, rows }
}

function kernelOutcome(path: string): ConfirmedOutcome {
  return {
    kind: 'kernel',
    origin: ORIGIN,
    method: 'GET',
    path,
    vulnClass: 'bola',
    sourceOrigins: [ORIGIN],
    receipt: {
      receipt: {
        vulnClass: 'bola',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: path },
        exchangeIds: ['ex_1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: '200',
      },
      verification: {
        confirmed: true,
        vulnClass: 'bola',
        rule: 'tenancy_canary',
        reason: 'confirmed',
        observed: '200',
        expected: '404',
      },
    } as unknown as ConfirmedOutcome['receipt'],
    artifact: { title: `kernel · GET ${path}`, payload: { path } },
    replaySpec: {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'replay',
      steps: [
        { id: 'p', role: 'probe', request: { origin: ORIGIN, method: 'GET', pathAndQuery: path } },
      ],
    } as unknown as ConfirmedOutcome['replaySpec'],
    finding: {
      title: `Cross-tenant read on GET ${path}`,
      status: 'confirmed',
      severity: 'medium',
      reason: 'r',
      remediation: 'r',
      impact: 'r',
      recheck: 'r',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verification: 'v',
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
    },
  }
}

test('FindingSink.confirm rolls back artifact + replay spec when the finding upsert fails', async t => {
  const { store, run, assignment, rows } = await storeHarness(t)
  let failUpsert = true
  const recorder = createRecordingFindingSink({
    storage: {
      addArtifact: store.addArtifact.bind(store),
      createReplaySpec: store.createReplaySpec.bind(store),
      upsertChainFinding: (...args: Parameters<Store['upsertChainFinding']>) => {
        if (failUpsert) throw new Error('injected upsert failure')
        return store.upsertChainFinding(...args)
      },
      queryFindings: store.queryFindings.bind(store),
      listEndpoints: store.listEndpoints.bind(store),
      upsertEndpoint: store.upsertEndpoint.bind(store),
      supersedeVerificationLeadByOperation: store.supersedeVerificationLeadByOperation.bind(store),
      transaction: store.transaction.bind(store),
    },
    run,
    assignment,
  })
  const before = { evidence: rows('evidence'), specs: rows('replay_specs') }
  assert.throws(() => recorder.sink.confirm(kernelOutcome('/items/1')), /injected upsert failure/)
  assert.equal(rows('evidence'), before.evidence, 'no orphan receipt artifact')
  assert.equal(rows('replay_specs'), before.specs, 'no orphan replay spec')
  assert.equal(recorder.coverage.length, 0, 'a rolled-back confirm never reports coverage')
  assert.equal(recorder.confirmedOperations.length, 0)
  assert.equal(recorder.sink.confirmedPersisted, 0)

  failUpsert = false
  const ref = recorder.sink.confirm(kernelOutcome('/items/1'))
  assert.equal(ref.created, true)
  assert.equal(rows('evidence'), before.evidence + 1)
  assert.equal(rows('replay_specs'), before.specs + 1)
  assert.equal(rows('findings'), 1)
  assert.equal(recorder.coverage.length, 1)
})

test('a stale background flush error never fails an unrelated transaction; explicit flushNow still surfaces it', async t => {
  const { store } = await storeHarness(t)
  const session = store.session as unknown as { flushError: unknown }
  session.flushError = new Error('stale background flush')
  assert.equal(
    store.transaction(() => 7),
    7,
  )
  assert.throws(() => store.flushNow(), /stale background flush/)
  assert.doesNotThrow(() => store.flushNow(), 'the surfaced error is consumed once')
})

const TARGET = 'http://127.0.0.1:1'
const ORACLE = 'cross_tenant_read'

function seamKernel(
  confirm: (outcome: ConfirmedOutcome) => { findingId: string; created: boolean },
) {
  const counters = new Map<string, number>()
  const events: string[] = []
  const factLog = createHostFactLog()
  factLog.recordExchange({
    origin: TARGET,
    method: 'GET',
    cleanSession: true,
    actor: 'anonymous',
    exchangeId: 'script-ref',
    pathAndQuery: '/items/1',
    status: 200,
  })
  const kernel = createSeamKernelPort(
    {
      runId: 'run',
      seam: {
        browser: null,
        storage: {
          event: (_runId: string | null, kind: string) => void events.push(kind),
          run: (id: string) => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {}, // no durable run board in this harness
          factLog,
          persistHostConfirmedReceipt: bindHostReceiptPersistence({
            sink: { confirm, confirmedPersisted: 0 },
            factLog,
            secrets: [],
          }),
        },
      },
      bump: (name: string, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    } as unknown as Parameters<typeof createSeamKernelPort>[0],
    async () => {
      throw new Error('Unexpected network request')
    },
    [TARGET],
    [],
  )
  return { kernel, counters, events }
}

const confirmedRound = {
  probeExchangeId: null,
  outcome: {
    confirmed: true,
    oracle: ORACLE,
    round: 2 as const,
    receipt: { round2: { exchangeIds: ['script-ref'] } },
    receiptId: 'run:script-ref',
  },
}

test('a throwing FindingSink downgrades a host confirmation to finding_sink_persist_failed + durable event', async t => {
  t.mock.method(CodingProveHost.prototype, 'runProofScriptDecisive', async () => confirmedRound)
  const { kernel, counters, events } = seamKernel(() => {
    throw new Error('SQLITE_IOERR: disk I/O error')
  })
  const out = await kernel.runProofScript({ oracle: ORACLE, script: '' })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'finding_sink_persist_failed')
  assert.equal(out.failedStage, 'finding_sink_settlement')
  assert.match(out.hint ?? '', /disk I\/O error/)
  assert.ok(events.includes('finding.persist_failed'))
  assert.equal(counters.get('finding.persist_failed'), 1)
  assert.equal(counters.get('kernel.script_sink_rejected.finding_sink_persist_failed'), 1)
})

test('drainProofs awaits an in-flight proof settlement and refuses rounds started after close', async t => {
  const gate = Promise.withResolvers<typeof confirmedRound>()
  t.mock.method(CodingProveHost.prototype, 'runProofScriptDecisive', () => gate.promise)
  const persisted: ConfirmedOutcome[] = []
  const { kernel, counters } = seamKernel(outcome => {
    persisted.push(outcome)
    return { findingId: 'finding-1', created: true }
  })
  const proof = kernel.runProofScript({ oracle: ORACLE, script: '' })
  let drained = false
  const drain = kernel.drainProofs().then(() => {
    drained = true
  })
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(drained, false, 'close waits for the in-flight proof')
  gate.resolve(confirmedRound)
  await drain
  assert.equal(persisted.length, 1, 'the late confirm landed BEFORE the drain resolved')
  assert.equal((await proof).receiptId, 'finding-1')
  const late = await kernel.runProofScript({ oracle: ORACLE, script: '' })
  assert.equal(late.reasonCode, 'seam_closed')
  assert.equal(persisted.length, 1)
  assert.equal(counters.get('kernel.proof_refused_after_close'), 1)
})

test('the run horizon signal aborts a running seam proof round as run_aborted (no round-timeout wait)', async () => {
  const aborted: string[] = []
  const run = new AbortController()
  const kernel = createSeamKernelPort(
    {
      runId: 'esa-signal',
      seam: {
        browser: null,
        deadlineMs: Date.now() + 60_000,
        signal: run.signal,
        storage: { event: () => {}, run: (id: string) => ({ id, approvedPersonaIds: [] }) },
      },
      bump: () => {},
    } as unknown as Parameters<typeof createSeamKernelPort>[0],
    async (_persona, req, signal) => {
      await new Promise<void>((_resolve, reject) => {
        signal.addEventListener(
          'abort',
          () => {
            aborted.push(new URL(req.url).pathname)
            reject(new Error('aborted'))
          },
          { once: true },
        )
      })
      return { status: 200, headers: {}, body: '{}' }
    },
    ['http://127.0.0.1:9'],
    [{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} }],
  )
  setTimeout(() => run.abort(new Error('run cancelled')), 30)
  const started = Date.now()
  const input: ProofScriptInput = {
    oracle: 'tenancy_canary',
    timeoutMs: 20_000,
    script: `await kovo.http('alice', { url: '/api/slow' }); await new Promise(() => {})`,
  }
  const out = await kernel.runProofScript(input)
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'run_aborted')
  checkPerfBudget({
    file: import.meta.filename,
    name: 'run-abort-round',
    ms: Date.now() - started,
    budgetMs: 5_000,
  })
  assert.deepEqual(aborted, ['/api/slow'], 'the in-flight send saw the run abort')

  const late = await kernel.runProofScript(input)
  assert.equal(late.reasonCode, 'run_aborted', 'an already-aborted run never starts a round')
  assert.equal(aborted.length, 1, 'no request reached the wire')
})

test('a host-level null cancellation keeps the round timeout as the only bound', async () => {
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'esa-null-cancel',
    targetOrigin: 'http://127.0.0.1:9',
    personas: [
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
  const { outcome } = await host.runProofScriptDecisive(
    { oracle: 'tenancy_canary', timeoutMs: 40, script: `await new Promise(() => {})` },
    null,
  )
  assert.equal(outcome.reasonCode, 'sandbox_timeout')
})

function poolHarness(t: TestContext, openWorkspace: MinimalSwarmRuntime['openWorkspace']) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-esa-pool-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const controller = new AbortController()
  const counters = new Map<string, number>()
  const failed: unknown[] = []
  const rt = {
    allowedOrigins: ['http://127.0.0.1:9'],
    personas: [],
    repo: null,
    kernel: {},
    telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    ...(openWorkspace ? { openWorkspace } : {}),
  } as unknown as MinimalSwarmRuntime
  const board = new SwarmBoard(() => {})
  const pool = new SwarmWorkerPool({
    rt,
    llm: {
      model: 'fixture',
      calls: () => 0,
      spendUsd: () => 0,
      complete: () => Promise.reject(new Error('no child turn may run after the abort')),
    },
    board,
    refusedWrites: new RefusedWriteFrontier(),
    ledger: createSwarmRunLedger(),
    target: 'http://127.0.0.1:9/',
    sessionPrefix: 'esa',
    signal: controller.signal,
    admitTurn: () => !controller.signal.aborted,
    budgetUsd: 1,
    deadlineMs: () => null,
    contextWindow: 200_000,
    toolOutputMaxBytes: 64_000,
    scratchRoot: dir,
    counter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    failRun: err => void failed.push(err),
    now: Date.now,
  })
  const launch = async () => {
    assert.equal(board.claimArea('w1', 'area'), true)
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'area' })
    pool.launch({ workerId: 'w1', mode: 'verify', area: 'area', brief: 'verify' })
    await pool.drain()
    const { reports } = await pool.wait(new AbortController().signal)
    return reports
  }
  return { controller, counters, failed, launch }
}

test('a launch after the run abort never opens a workspace or fails the run', async t => {
  let opened = 0
  const h = poolHarness(t, async () => {
    opened += 1
    throw new Error('unreachable')
  })
  h.controller.abort()
  const reports = await h.launch()
  assert.equal(opened, 0)
  assert.equal(reports[0]?.status, 'aborted')
  assert.equal(h.counters.get('worker.aborted_at_launch'), 1)
  assert.deepEqual(h.failed, [])
})

test('a workspace open that throws after the abort is the stop itself, never SwarmRunFailed', async t => {
  const h = poolHarness(t, async () => {
    h.controller.abort()
    throw new Error('workspace open aborted')
  })
  const reports = await h.launch()
  assert.equal(reports[0]?.status, 'aborted')
  assert.equal(h.counters.get('worker.throw_after_abort'), 1)
  assert.equal(h.counters.get('worker.failed'), undefined)
  assert.deepEqual(h.failed, [])
})

test('an abort during workspace open skips the child; a failing release is counted and the child still settles', async t => {
  let released = 0
  const h = poolHarness(t, async () => {
    h.controller.abort()
    return {
      scratchDir: '/nonexistent',
      release: async () => {
        released += 1
        throw new Error('container already gone')
      },
    } as unknown as SwarmWorkspace
  })
  const reports = await h.launch()
  assert.equal(released, 1)
  assert.equal(reports.length, 1, 'the settle (lease release + report) still ran')
  assert.equal(reports[0]?.status, 'aborted')
  assert.equal(h.counters.get('worker.aborted_at_launch'), 1)
  assert.equal(h.counters.get('worker.workspace_release_failed'), 1)
  assert.match(reports[0]?.summary ?? '', /container already gone/)
  assert.deepEqual(h.failed, [])
})
