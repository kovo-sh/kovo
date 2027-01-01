/**
 * Crash-persistence & root-lifecycle fault injection (all < 5s, zero internal mocks):
 *   1. `FindingSink.confirm` writes artifact + replay spec + finding + lead supersede in ONE transaction: a failing
 *      write rolls every sibling back (no orphan artifact / spec, no coverage report, no count).
 *   2. A stale background exchange-flush error never fails an unrelated transaction (explicit `flushNow` keeps it).
 *   3. A throwing FindingSink downgrades a host-confirmed proof to `finding_sink_persist_failed` + a durable event.
 *   4. `drainProofs` (bridge close) awaits every in-flight proof settlement and refuses new rounds afterwards.
 *   3-4 drive a REAL 2-round `file_boundary` confirmation: real seam kernel port -> `CodingProveHost` -> real
 *   `RequestBroker` + production hop recorder -> 127.0.0.1 fixture (its out-of-root read parks until released) ->
 *   untouched kernel. 6 runs the pool over a real in-process seam runtime; only the workspace (exec boundary) is faked.
 *   5. The run's horizon signal (seam upstream cancellation) aborts a running proof round as `run_aborted`, fast.
 *   6. A child launch racing the run abort never opens a workspace / fails the run; a failing release still settles.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, relative, resolve, sep } from 'node:path'
import test, { type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { SwarmWorkspace } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { Store } from '../src/server/store.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'
import { UNMETERED_OUTAGE } from './helpers/outage-account.ts'
import { nextReports } from './helpers/worker-events.ts'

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
    mutation: { kind: 'whole_operation' },
    dispatch: '',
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

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-e5a7c0d93b' },
]

/** The out-of-root read: a host-planted sentinel outside the web root, read back through `..` segments. */
const FILE_SCRIPT = `
  const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
  const rel = kovo.args.relPrefix + s.path
  await kovo.control('baseline', () => kovo.user('alice').fetch('/files?name=report.txt'))
  await kovo.control('benignControl', () => kovo.user('alice').fetch('/files?name=notes.txt'))
  await kovo.probe(() => kovo.user('alice').fetch('/files?name=' + encodeURIComponent(rel)))
`

/**
 * A real seam kernel port over a vulnerable `GET /files?name=` 127.0.0.1 fixture (any resolved path is served, so `..`
 * escapes the web root): every round confirms through the untouched kernel and persists through `confirm`. While
 * `hold` is armed the out-of-root read parks on the server until `release()`.
 */
async function fileBoundarySeam(
  t: TestContext,
  confirm: (outcome: ConfirmedOutcome) => { findingId: string; created: boolean },
  opts: { readonly hold: boolean } = { hold: false },
) {
  const webRoot = mkdtempSync(join(tmpdir(), 'kovo-esa-web-root-'))
  t.after(() => rmSync(webRoot, { recursive: true, force: true }))
  writeFileSync(join(webRoot, 'report.txt'), 'quarterly-report\n')
  writeFileSync(join(webRoot, 'notes.txt'), 'benign-in-root-notes\n')
  const gate = { hold: opts.hold, parked: [] as Array<() => void> }
  const parkedRead = Promise.withResolvers<void>()
  const reply = (res: ServerResponse, status: number, body: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const listener = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      if (url.pathname !== '/files') return reply(res, 404, { error: 'not_found' })
      const name = url.searchParams.get('name') ?? ''
      const target = resolve(webRoot, name)
      const serve = (): void => {
        try {
          reply(res, 200, { name, content: readFileSync(target, 'utf8') })
        } catch {
          reply(res, 404, { error: 'not_found' })
        }
      }
      if (gate.hold && !target.startsWith(`${webRoot}${sep}`)) {
        gate.parked.push(serve)
        return parkedRead.resolve()
      }
      serve()
    })
  })
  const counters = new Map<string, number>()
  const events: string[] = []
  const factLog = createHostFactLog()
  const kernel = createSeamKernelPort(
    {
      runId: 'run-esa',
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture_web_root' },
        storage: {
          event: (_runId, kind) => void events.push(kind),
          run: id => ({ id, approvedPersonaIds: [] }),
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
      counters,
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    loopbackBrokerSend(t, listener.origin, PERSONAS, factLog),
    [listener.origin],
    loopbackPersonaInfos(PERSONAS),
  )
  const prove = () =>
    kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: FILE_SCRIPT,
      args: { webRoot, relPrefix: relative(webRoot, '/') },
      hypothesis: 'reads a file outside the web root',
    })
  /** Disarm the hold and answer every parked out-of-root read. */
  const release = (): void => {
    gate.hold = false
    for (const serve of gate.parked.splice(0)) serve()
  }
  return { kernel, counters, events, prove, parkedRead: parkedRead.promise, release }
}

test('a throwing FindingSink downgrades a host confirmation to finding_sink_persist_failed + durable event', async t => {
  const { counters, events, prove } = await fileBoundarySeam(t, () => {
    throw new Error('SQLITE_IOERR: disk I/O error')
  })
  const out = await prove()
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'finding_sink_persist_failed', JSON.stringify(out))
  assert.equal(out.failedStage, 'finding_sink_settlement')
  assert.match(out.hint ?? '', /disk I\/O error/)
  assert.ok(events.includes('finding.persist_failed'))
  assert.equal(counters.get('finding.persist_failed'), 1)
  assert.equal(counters.get('kernel.script_sink_rejected.finding_sink_persist_failed'), 1)
})

test('drainProofs awaits an in-flight proof settlement and refuses rounds started after close', async t => {
  const persisted: ConfirmedOutcome[] = []
  const h = await fileBoundarySeam(
    t,
    outcome => {
      persisted.push(outcome)
      return { findingId: 'finding-1', created: true }
    },
    { hold: true },
  )
  const proof = h.prove()
  await h.parkedRead
  let drained = false
  const drain = h.kernel.drainProofs().then(() => {
    drained = true
  })
  await new Promise(resolve => setTimeout(resolve, 20))
  assert.equal(drained, false, 'close waits for the in-flight proof')
  assert.equal(persisted.length, 0)
  h.release()
  await drain
  assert.equal(persisted.length, 1, 'the late confirm landed BEFORE the drain resolved')
  const out = await proof
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(out.receiptId, 'finding-1')
  const late = await h.prove()
  assert.equal(late.reasonCode, 'seam_closed')
  assert.equal(persisted.length, 1)
  assert.equal(h.counters.get('kernel.proof_refused_after_close'), 1)
})

test('the run horizon signal aborts a running seam proof round as run_aborted (no round-timeout wait)', async () => {
  const aborted: string[] = []
  const run = new AbortController()
  const kernel = createSeamKernelPort(
    {
      runId: 'esa-signal',
      seam: {
        hostRuntime: liveHostRuntime,
        browser: null,
        deadlineMs: Date.now() + 60_000,
        signal: run.signal,
        storage: { event: () => {}, run: (id: string) => ({ id, approvedPersonaIds: [] }) },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
      },
      counters: new Map(),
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
        // Cancel once this send is in flight: a timer can fire before a loaded host has started the script.
        setImmediate(() => run.abort(new Error('run cancelled')))
      })
      return { status: 200, headers: {}, body: '{}' }
    },
    ['http://127.0.0.1:9'],
    [{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} }],
  )
  const started = Date.now()
  const input: ProofScriptInput = {
    oracle: 'tenancy_canary',
    timeoutMs: 20_000,
    script: `await kovo.user('alice').fetch('/api/slow'); await new Promise(() => {})`,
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

type SwarmWorkspaceProvision = Extract<MinimalSwarmRuntime['workspaces'], { kind: 'provisioned' }>

/** The swarm worker pool over a real in-process seam runtime; `open` is the faked exec (container) boundary. */
async function poolHarness(t: TestContext, open: SwarmWorkspaceProvision['open']) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-esa-pool-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const controller = new AbortController()
  const counters = new Map<string, number>()
  const failed: unknown[] = []
  const seam = await createSeamScanRuntime({ target: 'http://127.0.0.1:9' })
  t.after(() => seam.dispose())
  const leaseModeOf = () => 'sticky_workspace' as const
  const containerOpen = () => true
  const workspaces = { kind: 'provisioned', open, leaseModeOf, containerOpen } as const
  const rt: MinimalSwarmRuntime = { ...seam, workspaces }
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
    outage: UNMETERED_OUTAGE,
    contextWindow: 200_000,
    toolOutputMaxBytes: 64_000,
    scratchRoot: dir,
    counter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    failRun: err => void failed.push(err),
  })
  const launch = async () => {
    board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'area' })
    pool.launch({
      workerId: 'w1',
      area: 'area',
      brief: 'verify',
      lead: UNANCHORED_LEAD,
      duty: 'prover',
      start: { toolCallId: 'call_1', lead: null },
      context: { kind: 'fresh' },
    })
    await pool.drain()
    return nextReports(pool, new AbortController().signal)
  }
  return { controller, counters, failed, launch }
}

test('a launch after the run abort never opens a workspace or fails the run', async t => {
  let opened = 0
  const h = await poolHarness(t, async () => {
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
  const h = await poolHarness(t, async () => {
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
  const h = await poolHarness(t, async (): Promise<SwarmWorkspace> => {
    h.controller.abort()
    return {
      scratchDir: '/nonexistent',
      mountedAt: '/kovo-scratch',
      shared: { hostDir: '/nonexistent/shared', mountedAt: '/kovo-shared' },
      sandbox: { execBash: () => Promise.reject(new Error('no shell runs after the abort')) },
      bindBuiltinRelayDispatcher: () => () => undefined,
      release: async () => {
        released += 1
        throw new Error('container already gone')
      },
    }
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
