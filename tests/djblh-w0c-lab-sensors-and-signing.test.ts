/**
 * DJBLH W0-C (Rung 1, `$0`, no Docker / LLM / network): the per-run 256-bit fact-log signing key and the lab-scoped
 * P6A physical sensor binding, end to end over the production spine:
 *
 *   `composeRun` -> `runRunSession` -> `openRunSession` (`bindRunLabSensors`) -> `buildV9LiveSeam` (`createHostFactLog`
 *   signed with the session key) -> `watchRunSecret` (prove-host mint custody -> lab journal `watchSecret`) -> a lab
 *   sensor observation carrying the secret -> `onComplete` -> `finalizeRun` (`HostFactLog.admitSensorEnvelope`).
 *
 *   (1) lab run: a signed exchange reads back with a host signature that verifies under the run key; the watched
 *       secret's digest rides the sensor record; the envelope is admitted (never `unsigned_live_log`);
 *   (2) remote non-lab run: `unavailable_non_lab`, nothing watched or admitted, no error;
 *   (3) the keyless counterfactual: a live log without the run key rejects the envelope as `unsigned_live_log`;
 *   (4) signing ON vs OFF across the TP scenario twin cells (vuln + clean twin of every runnable family): zero verdict
 *       or KIS outcome flips.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { buildV9LiveSeam } from '../src/server/engine/live-adapters.ts'
import type { Option7RunResult } from '../src/server/engine/engine-contracts.ts'
import { runProviderCircuitSnapshot } from '../src/server/engine/run-provider-circuit.ts'
import { initialToolCounts } from '../src/server/engine/tools/registry.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyHostRecordSignature } from '../src/server/kernel/invariants/crypto-forgery.ts'
import { getSharedLabRunner } from '../src/server/lab-runner.ts'
import { bindRunLabSensors } from '../src/server/orchestration/run-lab-sensors.ts'
import { runRunSession, type RunSession } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  EMPTY_ISSUANCE_LEDGER,
  idpIssuanceLedgerPlane,
} from '../src/server/runtime/lab/ext-oidc-issuance-ledger.ts'
import type { LabExtPlaneCapturePort } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { Store } from '../src/server/store.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { watchRunSecret } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { testExecObserver } from './helpers/lab-exec-observer.ts'
import { loadScenarioCatalog } from './helpers/tp-scenarios/record-cell.ts'
import {
  executeTwinCell,
  smokeSelection,
  UNMUTATED_VARIANT,
  type TwinCellFactLogSigning,
} from './helpers/tp-scenarios/twin-cell.ts'
import { brokerOver, NO_NETWORK } from './helpers/real-never-casts.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { NO_CLONE_HOST, testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import { placeRun } from './helpers/place-run.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

const HOST = { kind: 'host_observer' } as const
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** What an engine reports of a run that took no turn and found nothing. */
const nothingFound = (runId: string): Option7RunResult => ({
  ...{ runId, forksCreated: 0, prefixCachePreservedCount: 0, negativeCacheHits: 0 },
  ...{ raceBurstsExecuted: 0, autoCompiledDrafts: 0, policyDenials: 0 },
  ...{ toolCounts: initialToolCounts(), authXRaySummary: null },
  ...{ circuitBreakerSnapshot: runProviderCircuitSnapshot(runId), turnsExecuted: 0 },
  ...{ stopReason: 'finished', notes: [] },
  swarm: {
    ...{ runId, turnsUsed: 0, durableTranscriptTurns: 0, transcriptInvariantOk: true },
    ...{ originsVisited: [], originsQuarantined: [], originsUncovered: [], peakConcurrency: 0 },
  },
})

/** A run over the production composition root whose drive builds the live seam and settles it through `onComplete`. */
async function driveLiveRun(
  seed: string,
  environment: 'public' | 'local-lab',
  bindLab: ((runId: string) => Promise<void>) | null,
  drive: (session: RunSession, seam: ReturnType<typeof buildV9LiveSeam>) => void,
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w0c-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment,
    seeds: [seed],
    tier: 2,
    budgetRequests: 10,
  })
  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  if (bindLab) await bindLab(runId)
  const graph = composeRun(
    {
      storage,
      ...brokerOver(storage, NO_NETWORK),
      personaAuth: new PersonaAuthManager(),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  let bindingKind = ''
  await runRunSession(
    graph,
    storage.run(runId),
    {
      kind: 'null',
      worker: { title: 'w0c probe', objective: 'settle the run through the live seam' },
      prepare: (_g, run) => run,
      drive: async session => {
        bindingKind = session.labSensors.binding.kind
        const seam = buildV9LiveSeam(session, { kind: 'disabled_no_llm' })
        drive(session, seam)
        seam.onComplete?.(nothingFound(runId))
      },
    },
    sourceDirOf(storage, runId),
  )
  const events = storage
    .eventsAfter(runId, 0, 10_000)
    .map(e => ({ kind: e.kind, detail: e.detail }))
  const counters = {
    watched: graph.trace.get('lab.physical_sensor.secrets_watched'),
    admitted: graph.trace.get('coding_prove.p6a.envelope_admitted'),
    rejected: graph.trace.get('coding_prove.p6a.envelope_rejected'),
    nonLab: graph.trace.get('lab.physical_sensor.unavailable_non_lab'),
    bound: graph.trace.get('lab.physical_sensor.bound'),
  }
  disposeRunScope(runId)
  storage.close()
  rmSync(dir, { recursive: true, force: true })
  env[Symbol.dispose]()
  return { bindingKind, events, counters }
}

/** A real host-side lab journal on the ONE process host-order clock, exposed as the run's ext capture planes. */
function labPlanes(journal: LabPhysicalSensorJournal): LabExtPlaneCapturePort {
  return {
    smtp: {
      list: () => [],
      get: () => assert.fail('no mail'),
      extractLinks: () => [],
      telemetry: () => assert.fail(),
    },
    http: {
      exchanges: () => [],
      exchange: () => assert.fail('no exchange'),
      telemetry: () => assert.fail(),
    },
    sensors: journal,
    oidc: idpIssuanceLedgerPlane({ snapshotIssuanceLedger: () => EMPTY_ISSUANCE_LEDGER }),
    execObserver: testExecObserver('bpf_daemon_absent'),
  }
}

describe('W0-C lab-scoped P6A sensors over the live run spine', () => {
  test('a lab run signs its fact log, watches minted secrets and admits its sealed sensor envelope', async t => {
    const journal = new LabPhysicalSensorJournal(1 << 20, () => Date.now(), processHostOrderClock())
    const secret = `fs-sentinel-${randomBytes(16).toString('hex')}`
    const labRunner = getSharedLabRunner()
    let signedExchangeVerified = false
    const run = await driveLiveRun(
      'http://127.0.0.1:9',
      'local-lab',
      async runId => {
        const endpoint = { socketPath: '/nonexistent.sock', loopback: null }
        await labRunner.bindExternalServices(
          runId,
          {
            host: NO_CLONE_HOST,
            endpoints: { oidc: endpoint, smtp: endpoint, http: endpoint },
            canonical: [],
            planeCaptures: labPlanes(journal),
            sensorJournal: testRunSensorJournal(journal),
            close: async () => undefined,
          },
          { kind: 'lab' },
          new AbortController().signal,
        )
        t.after(() => labRunner.stopLabTarget(runId))
      },
      (session, seam) => {
        assert.equal(session.labSensors.signingKey.length, 64, '256-bit hex run key')
        // Write -> read: the run's ONE fact log signs the exchange under the run key.
        const factLog = seam.swarmRuntime?.factLog
        assert.ok(factLog instanceof HostFactLog)
        const fact = factLog.recordExchange({
          exchangeId: 'w0c:x1',
          origin: 'http://127.0.0.1:9',
          method: 'GET',
          pathAndQuery: '/health',
          status: 200,
          requestHeaders: {},
          responseHeaders: {},
          rawRequestBody: null,
          rawResponseBody: 'ok',
          durationMs: 1,
        })
        assert.ok(fact.hostSignature, 'a live exchange carries its host signature')
        const [entry] = factLog.toHostSignedTranscript().entries ?? []
        assert.ok(entry)
        signedExchangeVerified = verifyHostRecordSignature(entry, session.labSensors.signingKey)
        assert.equal(verifyHostRecordSignature(entry, randomBytes(32).toString('hex')), false)
        // Prove-host mint custody: the host-held secret joins the bound lab journal's watch list.
        const deferred: Array<() => void> = []
        watchRunSecret(
          { runId: session.run.id, planeCaptures: seam.v9PlaneCaptures },
          { deferred, fork: newSharedRoundForkLedger() },
          { secretKind: 'fs_sentinel', value: secret },
        )
        for (const release of deferred) release()
        journal.record(
          {
            kind: 'webhook_delivery',
            peer: HOST,
            method: 'POST',
            path: '/sink/w0c',
            exchangeSeq: 1,
          },
          { kind: 'bytes', bytes: Buffer.from(`leaked=${secret}`) },
        )
      },
    )
    assert.equal(run.bindingKind, 'bound')
    assert.equal(signedExchangeVerified, true, 'signed exchange verifies under the run key')
    const [record] = journal.envelopeFor('webhook_delivery').records
    assert.deepEqual(record?.watchedSecretDigests, [sha256(secret)])
    assert.ok(run.counters.watched > 0, 'lab.physical_sensor.secrets_watched > 0')
    assert.ok(run.counters.admitted > 0, 'coding_prove.p6a.envelope_admitted > 0')
    assert.equal(run.counters.rejected, 0)
    assert.equal(run.counters.bound, 1)
    const admitted = run.events.find(e => e.kind === 'coding_prove.p6a.envelope_admitted')
    assert.equal(admitted?.detail?.trust, 'host_signed')
    assert.equal(admitted?.detail?.records, 1)
    const blob = JSON.stringify(run.events)
    assert.equal(blob.includes('unsigned_live_log'), false)
    assert.equal(blob.includes(secret), false, 'the watched secret never reaches the event log')
  })

  test('a remote non-lab run reports unavailable_non_lab and watches / admits nothing', async () => {
    const run = await driveLiveRun(
      'https://app-a.example.test',
      'public',
      null,
      (session, seam) => {
        assert.deepEqual(session.labSensors.binding, { kind: 'unavailable_non_lab' })
        assert.equal(seam.v9PlaneCaptures.kind, 'unavailable')
        // The callback watch still registers; no lab journal is fabricated.
        const deferred: Array<() => void> = []
        watchRunSecret(
          { runId: session.run.id, planeCaptures: seam.v9PlaneCaptures },
          { deferred, fork: newSharedRoundForkLedger() },
          { secretKind: 'fs_sentinel', value: 'remote-secret-value' },
        )
        assert.equal(deferred.length, 1)
        for (const release of deferred) release()
      },
    )
    assert.equal(run.bindingKind, 'unavailable_non_lab')
    assert.deepEqual(
      { ...run.counters },
      { watched: 0, admitted: 0, rejected: 0, nonLab: 1, bound: 0 },
    )
    assert.equal(
      run.events.some(e => e.kind.startsWith('coding_prove.p6a.')),
      false,
    )
  })

  test('the keyless counterfactual: a live log without the run key rejects the envelope as unsigned_live_log', () => {
    const journal = new LabPhysicalSensorJournal(1 << 20, () => Date.now(), processHostOrderClock())
    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const trace = createSeamTrace()
    const graph = {
      trace,
      storage: {
        event: (_r: string, kind: string, _m: string, detail: Record<string, unknown>) =>
          events.push({ kind, detail }),
      },
      scope: { defer: () => undefined },
    } as unknown as Parameters<typeof bindRunLabSensors>[0]
    const sensors = bindRunLabSensors(
      graph,
      { extPlaneCapturesFor: () => ({ kind: 'bound', port: labPlanes(journal) }) },
      { runId: 'w0c-keyless', labBooted: true, primaryOrigin: 'http://127.0.0.1:9' },
    )
    sensors.admit(new HostFactLog({ orderClock: processHostOrderClock() }))
    assert.equal(trace.get('coding_prove.p6a.envelope_rejected'), 1)
    assert.deepEqual(events.at(-1), {
      kind: 'coding_prove.p6a.envelope_rejected',
      detail: { code: 'unsigned_live_log' },
    })
    sensors.admit(
      new HostFactLog({ orderClock: processHostOrderClock(), signingKey: sensors.signingKey }),
    )
    assert.equal(trace.get('coding_prove.p6a.envelope_admitted'), 1)
  })
})

describe('W0-C signing key ON vs OFF: zero verdict flips across the TP scenario twin cells', () => {
  const selection = smokeSelection(loadScenarioCatalog())
  let pool: SeamPool
  before(async () => {
    pool = await createSeamPool()
  })
  after(() => pool?.dispose())

  test('every runnable family x {vuln, clean} settles identically with and without the run key', async () => {
    assert.ok(selection.runnable.length > 0, 'no runnable active scenario')
    const run = async (signing: TwinCellFactLogSigning) =>
      Promise.all(
        selection.runnable.flatMap(entry =>
          (['vuln', 'clean'] as const).map(async mode => {
            const { result } = await executeTwinCell(pool, entry, mode, UNMUTATED_VARIANT, signing)
            return {
              cell: `${entry.stem}:${mode}`,
              confirmed: result.outcome.confirmed,
              reasonCode: result.outcome.reasonCode ?? null,
              kis: result.kis,
            }
          }),
        ),
      )
    const off = await run('unsigned')
    const on = await run('signed')
    assert.deepEqual(on, off)
    assert.ok(
      on.some(c => c.cell.endsWith(':vuln') && c.confirmed),
      'non-vacuous: at least one vuln twin confirms',
    )
    assert.equal(
      on.filter(c => c.cell.endsWith(':clean') && c.confirmed).length,
      0,
      '0 clean-twin FP with signing ON',
    )
  })
})
