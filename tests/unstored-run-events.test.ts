/**
 * A run event the database refused is never forgotten: the report says how many were lost, and an event that is written
 * once per run is written again as soon as the store takes it. Each case drives the real entry point over a real store
 * whose database refuses the write.
 */
import { ok, type Ok } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { buildCoverageGapReport } from '../src/server/app/export/coverage-gaps/coverage-gaps.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type BaselineAnswer,
  IDENTITY_BASELINE_EVENT,
  IDENTITY_BASELINE_FAILED_EVENT,
  IdentityBaselines,
} from '../src/server/boundary/transport/broker-identity-baseline.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker-types.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { Execution } from '../src/server/execution.ts'
import { KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'
import { servedBy } from './helpers/served-turn.ts'
import { approvedOriginsSet } from '../src/server/orchestration/execution-grants.ts'

const ORIGIN = 'https://app-a.example.test'
const LOST = /(\d+) write\(s\) of a run event failed, so gaps may be missing/

/** The database refuses every such `write` until the returned function is called. */
function refuse(store: Store, write: string): () => void {
  const name = `test_refuse_${/ ON (\w+)/.exec(write)![1]}`
  store.client.exec(`CREATE TRIGGER ${name} BEFORE ${write}
    BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END;`)
  return () => store.client.exec(`DROP TRIGGER ${name}`)
}
const refuseEvents = (store: Store, like: string) =>
  refuse(store, `INSERT ON events WHEN NEW.kind LIKE '${like}'`)

/** What the host logged as not stored, by what was lost. */
function warnings(t: TestContext): { type: string; subject: string; error: string }[] {
  const lines: { type: string; subject: string; error: string }[] = []
  t.mock.method(console, 'warn', (line: unknown) => {
    if (typeof line === 'string' && line.includes('_not_stored')) lines.push(JSON.parse(line))
  })
  return lines
}

const persona = (handle: string): ResolvedPersona => ({
  ...{ id: `id-${handle}`, handle, roleLabel: handle, originAllowlist: [ORIGIN] },
  ...{ authKind: 'cookie', headerName: null, canaryMarkers: [] },
  secret: 'sid=one-shared-login-session-0001',
})

function brokerOver(t: TestContext, status: number) {
  const { store, events } = realRunStore(fn => t.after(fn), { runs: ['run-a'] })
  const broker = new SealedRunBroker({
    storage: store,
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({
      ...{ status, headers: { 'content-type': 'application/json' }, body: '{}', bodyBytes: 2 },
    }),
  })
  const grant: Grant = {
    ...{ origin: ORIGIN, tier: 2, maxRpsPerOrigin: 50, audit: () => {} },
    personas: new Map(['first', 'second'].map(handle => [handle, persona(handle)])),
    canRead: origin => origin === ORIGIN,
  }
  const send = (handle: string) =>
    broker.executeHttp(
      {
        ...{ origin: ORIGIN, method: 'GET', pathAndQuery: '/api/me', persona: handle },
        ...{ runId: 'run-a', hopCustody: 'host_choreography' },
        egress: { plane: 'script_http', roundId: null },
      },
      grant,
      AbortSignal.timeout(30_000),
    )
  const summary = () => buildCoverageGapReport(store, 'run-a').honestSummary
  return { store, events, send, summary }
}

test('a persona mismatch the store refused is stored at the next one, and only once', async t => {
  const lost = warnings(t)
  const kind = 'broker.persona_scope_mismatch'
  const { store, events, send, summary } = brokerOver(t, 200)
  await send('first')
  const accept = refuseEvents(store, kind)
  await assert.rejects(send('second'), /Persona scope mismatch/)
  assert.equal(events(kind).length, 0)
  assert.deepEqual(
    lost.map(l => [l.type, l.subject]),
    [['event_not_stored', kind]],
  )
  assert.match(lost[0]!.error, /database or disk is full$/)
  assert.equal(LOST.exec(summary())?.[1], '1')
  accept()
  for (const _ of [1, 2]) await assert.rejects(send('second'), /Persona scope mismatch/)
  assert.equal(events(kind).length, 1)
})

test('a throttle event the store refused is named in the report; a stored one is a gap', async t => {
  const kind = 'broker.target_throttled'
  const throttle = async (isRefused: boolean) => {
    const { store, events, send, summary } = brokerOver(t, 429)
    if (isRefused) refuseEvents(store, kind)
    assert.equal((await send('first')).status, 429)
    return { stored: events(kind).length, summary: summary() }
  }
  const lost = warnings(t)
  const good = await throttle(false)
  assert.ok(good.stored > 0)
  assert.match(good.summary, /waf_blocked=1/)
  assert.doesNotMatch(good.summary, LOST)
  assert.equal(lost.length, 0)
  const bad = await throttle(true)
  assert.equal(bad.stored, 0)
  assert.match(bad.summary, LOST)
  assert.ok(lost.length > 0 && lost.every(l => l.subject === kind))
})

test('the saved report and its Markdown name the events that were lost', async t => {
  const { storage } = makeStore(t)
  const markdownOf = async (isRefused: boolean) => {
    const { runId } = await setupApprovedRun(storage)
    const accept = refuseEvents(storage, 'broker.target_throttled')
    if (isRefused)
      assert.throws(() => storage.event(runId, 'broker.target_throttled', 'Throttled', {}))
    accept()
    storage.command({ requestId: crypto.randomUUID(), runId, action: 'stop' })
    const report = storage.runDetail(runId).reports.at(-1)
    assert.ok(report)
    return exportReportMarkdown(storage, runId, report.id).content
  }
  assert.match(await markdownOf(true), LOST)
  assert.doesNotMatch(await markdownOf(false), LOST)
})

/** The baseline of two personas over `settle` and `event`, asked twice in one run. */
async function baselineTwice(
  settle: () => Promise<void>,
  event: (kind: string, message: string, detail: Record<string, unknown>) => void,
) {
  const origin = toCanonicalOrigin(ORIGIN)
  assert.ok(origin)
  const personas = new Map(
    ['first', 'second'].map(h => [h, { ...persona(h), verifyPath: '/api/me' } as ResolvedPersona]),
  )
  let asked = 0
  const x = {
    ...{ origin, personas, event },
    from: {
      ...{
        origin,
        method: 'GET' as const,
        pathAndQuery: '/',
        hopCustody: 'host_choreography' as const,
      },
      egress: { plane: 'script_http', roundId: null } as const,
    },
  }
  const baselines = new IdentityBaselines(liveHostRuntime)
  for (const _ of [1, 2])
    await baselines.ensure(
      'run-a',
      x,
      () => ({
        ...x,
        ask: async (): Promise<Ok<BaselineAnswer>> => {
          asked += 1
          const exchange = { setCookies: [] } as unknown as BrokerExchangeResult
          return ok({ status: 200, body: '{"id":"a"}', exchange })
        },
        releaseVisitorJar: () => {},
        note: () => {},
        settlePersona: settle,
      }),
      new AbortController().signal,
    )
  return asked
}

test('an identity baseline that fails says why and is not asked again; a host stop stays open', async t => {
  const { store, events } = realRunStore(fn => t.after(fn), { runs: ['run-a'] })
  const event = (kind: string, message: string, detail: Record<string, unknown>) =>
    void store.event('run-a', kind, message, detail)
  const once = await baselineTwice(async () => {}, event)
  assert.equal(events(IDENTITY_BASELINE_EVENT).length, 1)
  assert.equal(events(IDENTITY_BASELINE_FAILED_EVENT).length, 0)

  const broken = await baselineTwice(() => Promise.reject(new RangeError('broken')), event)
  assert.equal(broken, once)
  assert.deepEqual(
    events(IDENTITY_BASELINE_FAILED_EVENT).map(e => e.detail),
    [{ origin: ORIGIN, errorClass: 'RangeError' }],
  )

  const stop = () =>
    Promise.reject(
      new KillSwitchTrippedError({
        ...{ active: true, reason: 'stop', trippedBy: 'test' },
        ...{ trippedAt: 1, tenantId: null, generation: 1 },
      }),
    )
  assert.equal(await baselineTwice(stop, event), 2 * once)
  assert.equal(events(IDENTITY_BASELINE_FAILED_EVENT).length, 1)

  const lost = warnings(t)
  refuseEvents(store, 'broker.identity_baseline.%')
  assert.equal(await baselineTwice(async () => {}, event), once)
  assert.deepEqual(
    lost.map(l => l.subject),
    [IDENTITY_BASELINE_EVENT],
  )
})

test('an unmet precondition the store refused is stored when the surface is mapped again', async t => {
  const { storage } = makeStore(t)
  const target = 'http://127.0.0.1:9'
  const { runId } = await setupApprovedRun(storage, {
    ...{ seeds: [target], environment: 'local-lab', tier: 1 },
  })
  const kind = 'coverage.precondition_unmet'
  const broker = new RequestBroker()
  broker.executeHttp = () => Promise.reject(new Error('nobody answers'))
  const execution = new Execution(storage, { broker, backend: stubWorkerBackend() })
  const { reconPlanner } = execution as unknown as { reconPlanner: ExecReconPlanner }
  const { goalRevision, scopeRevision } = storage.run(runId)
  const task = { controller: new AbortController(), goalRevision, scopeRevision }
  const map = async () => {
    storage.client.prepare('UPDATE runs SET phase0_completed_at = NULL WHERE id = ?').run(runId)
    await reconPlanner.runPhase0IfNeeded(
      storage.run(runId),
      task,
      approvedOriginsSet(storage.run(runId)),
    )
    return storage.eventsAfter(runId, 0, 1_000).filter(e => e.kind === kind).length
  }
  const lost = warnings(t)
  const accept = refuseEvents(storage, kind)
  assert.equal(await map(), 0)
  assert.ok(lost.some(l => l.subject === kind))
  accept()
  assert.equal(await map(), 1)
  assert.equal(await map(), 1, 'one event for one gap')
})

test('a live scan names each event, and each endpoint, the store refused', async t => {
  const listener = await listenDisposable(t, (_req, res) => void res.end('{}'))
  const scan = async (isRefused: boolean) => {
    const rt = await createSeamScanRuntime({
      target: listener.origin,
      personas: { member: { tenant: 't1', role: 'member', cookies: { sid: 'member-sid-0001' } } },
    })
    t.after(() => rt.dispose())
    const store = rt.cell.seam.storage as Store
    if (isRefused) {
      refuseEvents(store, '%')
      refuse(store, 'INSERT ON endpoints')
    }
    const out = await rt.kernel.runProofScript({
      ...{ oracle: 'universal' },
      script: `const r = await kovo.user('member').fetch('/api/items')
console.log('status ' + r.status)
await kovo.user('member').fetch('/api/items', { headers: { host: 'other.example' } })`,
    })
    return { out: JSON.stringify(out), store, runId: rt.cell.run.id }
  }
  const lost = warnings(t)
  const good = await scan(false)
  assert.equal(lost.length, 0)
  assert.ok(good.store.listEndpoints(good.runId).some(e => e.pathTemplate === '/api/items'))
  const bad = await scan(true)
  for (const { out } of [good, bad]) {
    assert.match(out, /status 200/, 'the app answered, whatever the store did')
    assert.match(out, /BROKER_DENIED/)
  }
  const subjects = new Set(lost.map(l => `${l.type} ${l.subject}`))
  for (const subject of [
    'event_not_stored broker.observed', // the grant's audit, which also records `broker.denied`
    'event_not_stored v9.option7.verify_result', // the seam's events, `page_not_judged` among them
    `endpoint_not_stored GET ${listener.origin}`,
  ])
    assert.ok(subjects.has(subject), `${subject} is not in ${[...subjects].join(', ')}`)
  const summaryOf = ({ store, runId }: typeof good) =>
    buildCoverageGapReport(store, runId).honestSummary
  assert.doesNotMatch(summaryOf(good), LOST)
  assert.match(summaryOf(bad), LOST)
})

test('a profile health the store refused is counted, and the turn is still served', async t => {
  const turnOver = async (isRefused: boolean) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage)
    t.after(() => disposeRunScope(runId))
    const id = await seedEnabledModelProfile(storage, { name: 'Only' })
    if (isRefused) refuse(storage, 'UPDATE ON model_profiles')
    const runtime = createSimRuntime(1)
    const provider = createSimProvider({
      ...{ seed: 1, latency: createSimTapes(1).latency, runtime },
      profiles: [
        { id, fault: n => (n === 1 ? { http: { kind: 'http_5xx', status: 503 } } : undefined) },
      ],
      brain: () => ({ kind: 'text', label: 'served', text: 'the turn was served' }),
    })
    const { signal } = new AbortController()
    const metrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' as const }
    const driver = createV9TurnDriver({
      ...{ runtime, storage, providerSeams: provider.seams, signal, metrics },
      ...{ run: storage.run(runId), pool: provider.profiles, secrets: [] },
      horizon: createStallCreditedRunTimeHorizon({
        ...{ baseDeadlineMs: runtime.wallNow() + 3_600_000, maxDurationMs: 3_600_000 },
        ...{ signal, runtime },
      }),
      ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
    })
    const turn = runtime.run(() =>
      driver({
        asset: { assetId: 'asset' } as never,
        ...{ branchId: 'lead', turn: 1, toolNames: ['bash'] },
        messages: [
          { role: 'system', content: 'Verify the operation.' },
          { role: 'user', content: 'Case.' },
        ],
      }),
    )
    await servedBy(turn)
    assert.equal(provider.requests.length, 2)
    const { traceCounters } = metrics as { traceCounters?: Record<string, number> }
    return traceCounters?.['llm.profile_health.not_stored'] ?? 0
  }
  const lost = warnings(t)
  assert.equal(await turnOver(false), 0)
  assert.equal(lost.length, 0)
  assert.equal(await turnOver(true), 2, 'the failed attempt and the served one')
  assert.deepEqual([...new Set(lost.map(l => l.type))], ['profile_health_not_stored'])
})
