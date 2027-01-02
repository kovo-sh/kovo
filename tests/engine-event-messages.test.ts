/**
 * The exact message that the engine, the app and the scan's start write into the event list of a scan. Real `Store`; the
 * event comes from the code that writes it in a scan. The last cases are errors that quote the password of a test account,
 * which has no shape by which anything could recognize it: only the secrets of the run can hide it. The fifth such error, of
 * the patch trial, is in `patch-workflow-gate6-fail-closed.test.ts`, beside the lab it needs.
 */
import assert from 'node:assert/strict'
import { rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { autoCertifyAdvisoriesForRun } from '../src/server/app/cli/advisory-cli.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import type { KovoEngine, KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  inspectExternalReport,
  stampExternalReportIntake,
} from '../src/server/discovery/external-report-intake.ts'
import { runCodingSwarmOnSeam } from '../src/server/engine/coding-swarm/index.ts'
import { madeUpTwinRecorder } from '../src/server/engine/coding-swarm/seam-run-events.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { runSpendMeter } from '../src/server/engine/llm-spend-ledger.ts'
import { joinScanStartRepoSync } from '../src/server/orchestration/startup-parallel.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'
import type { Store } from '../src/server/store.ts'
import type { UnansweredPages } from '../src/server/verify/coding-prove/choreography/csrf-surface-custody.ts'
import type { UnusableTwinAnswer } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { advisoryRun, READ_NOTE } from './helpers/advisory-run.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { failFs } from './helpers/fs-fault.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { realScanSeam } from './helpers/real-scan-seam.ts'
import { createTestSeamBridgeState } from './helpers/seam-test-factory.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://app.localhost:8080'
// Made up, and of a shape no pattern names a secret.
const PASSWORD = 'plum-orchard-17-west'
const MEMBER = { handle: 'member-a', authKind: 'bearer' as const, secret: PASSWORD }

// --- A turn of the model ---

const refusal = (status: number, error: Record<string, unknown>) => (): Response =>
  Response.json({ error }, { status })

/** One turn over two scripted profiles on simulated time; the first answers from `script`, then serves. */
async function turnEvents(t: TestContext, script: (() => Response)[], thinkingLevel?: 'medium') {
  const env = withEnv({ KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
  t.after(() => env[Symbol.dispose]())
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage)
  t.after(() => disposeRunScope(runId))
  const runtime = createSimRuntime(1)
  const provider = createSimProvider({
    ...{ seed: 1, latency: createSimTapes(1).latency, runtime },
    profiles: ['primary', 'fallback'].map(id => ({ id, fault: () => undefined })),
    brain: () => ({ kind: 'text', label: 'served', text: 'the turn was served' }),
  })
  const fetchSeam: typeof fetch = async (input, init) => {
    const url = input instanceof Request ? input.url : String(input)
    const reply = new URL(url).pathname.includes('primary') ? script.shift() : undefined
    return reply ? reply() : provider.seams.fetch!(input, init)
  }
  const { signal } = new AbortController()
  const pool = provider.profiles.map(p => (thinkingLevel ? { ...p, thinkingLevel } : p))
  const driver = createV9TurnDriver({
    ...{ runtime, storage, signal, providerSeams: { fetch: fetchSeam }, pool, secrets: [] },
    run: storage.run(runId),
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: createStallCreditedRunTimeHorizon({
      ...{ baseDeadlineMs: runtime.wallNow() + 3_600_000, maxDurationMs: 3_600_000 },
      ...{ signal, runtime },
    }),
    ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
  })
  await runtime.run(() =>
    driver({
      asset: { assetId: 'asset' } as never,
      ...{ branchId: 'lead', turn: 1, toolNames: ['bash'] },
      messages: [
        { role: 'system', content: 'Verify the operation.' },
        { role: 'user', content: 'Case.' },
      ],
    }),
  )
  return (kind: string) => storage.eventsAfter(runId, 0).filter(e => e.kind === kind)
}
const messagesOf = (events: readonly { readonly message: string }[]) => events.map(e => e.message)

test('a call that got its permit', async t => {
  const events = await turnEvents(t, [])
  assert.deepEqual(messagesOf(events('llm.permit_acquired')), [
    'primary granted a permit after 0ms.',
  ])
})

test('a reasoning effort that the provider refuses', async t => {
  const message =
    "Unsupported value: 'medium' is not supported with this model. Supported values are: 'none', 'low', and 'high'."
  const events = await turnEvents(t, [refusal(400, { message })], 'medium')
  assert.deepEqual(messagesOf(events('llm.reasoning_effort_negotiated')), [
    'primary refused reasoning effort medium; the turn was re-sent with high.',
  ])
})

test('a move to the backup model', async t => {
  const down = refusal(503, { message: 'scripted', code: 'server_error' })
  const events = await turnEvents(t, [down])
  assert.deepEqual(messagesOf(events('v9.option7.provider_failover')), [
    'Option 7 v9 failover on asset turn 1: primary (server) -> fallback.',
  ])
})

test('a retry at peak load', async t => {
  const busy = refusal(429, { message: 'scripted', code: 'rate_limit_exceeded' })
  const events = (await turnEvents(t, [busy]))('v9.option7.provider_peak_load_retry')
  const waitMs = events[0]?.detail['waitMs']
  assert.equal(typeof waitMs, 'number')
  assert.deepEqual(messagesOf(events), [
    `Option 7 v9 retrying primary once in ${String(waitMs)}ms on asset turn 1.`,
  ])
})

test('a warning about what the calls cost', t => {
  const { store, events } = realRunStore(close => t.after(close), { runs: ['run-a'] })
  const meter = runSpendMeter(store, 'run-a', { part: 'main', turnsPerCall: 1 })
  for (const _ of [1, 2]) meter.prices.lookupFailed('model-a', 'HTTP 500')
  assert.deepEqual(messagesOf(events('llm.price_lookup_failed')), [
    "OpenRouter's prices for model-a could not be read (HTTP 500). " +
      'Until they can, calls go at the price of the model profile and no dearer.',
  ])
})

// --- A request of the engine ---

test('an origin put in quarantine', async t => {
  const env = withEnv({
    ...{ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_V9_HTTP_TIMEOUT_MS: '1000' },
    KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS: '1',
  })
  t.after(() => env[Symbol.dispose]())
  const { origin } = await listenDisposable(t, req => void req.resume())
  const of = realGrant(t, { origins: [origin] })
  const send = createV9BrokerTransport(realEgressContext(of))({
    ...{ origin, method: 'GET', path: '/', headers: {}, hopCustody: 'isolated_prove' },
    round: { kind: 'no_round', reason: 'test' },
  })
  await assert.rejects(send, { name: 'TimeoutError' })
  assert.deepEqual(messagesOf(of.stored.events('host.quarantined')), [
    `Quarantined ${origin} after 1 consecutive request timeouts; further probes fail fast.`,
  ])
})

test('a refused change of state, with its preview', t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const origin = requireCanonicalOrigin('http://127.0.0.1:4013')
  const of = realGrant(t, { origins: [origin], personas: [MEMBER] })
  const { graph, run, stored, personas, secrets, disposableObjects } = of
  // The store throws for an assignment it does not know; the grant also allows for one that says so.
  const storage: Store = Object.create(graph.storage, { worker: { value: () => undefined } })
  const grant = buildV9Grant(
    ...([{ ...graph, storage }, run, 'no-assignment', personas, secrets] as const),
    ...(['prove_or_fork', disposableObjects] as const),
  )
  assert.ok(grant.isStateChangeApproved)
  const path = `/api/entries/7?for=${PASSWORD}&note=${'n'.repeat(500)}`
  const { kind } = grant.isStateChangeApproved(origin, 'DELETE', path, {
    ...{ hopCustody: 'shared_explore', body: null, headers: {} },
  })
  assert.equal(kind, 'denied')
  const sent = `DELETE ${origin}/api/entries/7?for=[persona:member-a:secret]&note=${'n'.repeat(500)}`
  const preview = sent.slice(0, 400)
  assert.deepEqual(messagesOf(stored.events('v9.state_change_denied')), [
    `v9 local-lab recon state change refused (shared_recon_destructive_refused): ${preview}`,
  ])
})

test('a page that could not be judged, and was after all', t => {
  const { seam, run, stored } = realScanSeam(t, { origins: [ORIGIN] })
  const report = madeUpTwinRecorder(createTestSeamBridgeState(run.id, seam))
  const page = { origin: ORIGIN, method: 'GET', path: '/board' }
  const missing = [
    { url: `${ORIGIN}/start`, why: { reasonCode: 'broker_timeout' } },
  ] as unknown as UnansweredPages
  const answers: UnusableTwinAnswer[] = [
    { kind: 'http_status', status: 503 },
    { kind: 'no_response', reason: 'socket hang up' },
    { kind: 'token_in_doubt', status: 403, missing },
  ]
  const claim = 'cross_tenant_read'
  for (const answer of answers) report({ claim, page, outcome: { kind: 'not_judged', answer } })
  report({ claim, page, outcome: { kind: 'judged' } })
  const unjudged = (got: string) =>
    "Not judged: GET /board (cross_tenant_read). The host's read of the page as a visitor " +
    `without an account ${got}.`
  assert.deepEqual(messagesOf(stored.events('coding_prove.page_not_judged')), [
    unjudged('was answered HTTP 503'),
    unjudged('got no answer (socket hang up)'),
    unjudged(
      'was refused with HTTP 403, maybe for its form token alone (no answer from /start: broker_timeout)',
    ),
  ])
  assert.deepEqual(messagesOf(stored.events('coding_prove.page_judged')), [
    'Judged after all: GET /board (cross_tenant_read).',
  ])
})

// --- What the operator asks for ---

test('an exported advisory bundle', async t => {
  const f = await advisoryRun(t, [READ_NOTE])
  const { outcomes } = await autoCertifyAdvisoriesForRun({
    ...{ storage: f.store, runId: f.runId, outDir: f.outDir, fix: false },
    engine: { autoCertifyHighSeverityPatch: () => assert.fail('no patch was asked for') },
  })
  const result = outcomes[0]?.result
  assert.ok(result?.status === 'exported')
  const events = f.store.eventsAfter(f.runId, 0).filter(e => e.kind === 'advisory.bundle.exported')
  assert.deepEqual(messagesOf(events), [
    `Advisory bundle ${result.bundleId} exported locally for human review (not submitted).`,
  ])
})

test('an imported report', t => {
  const { store, events } = realRunStore(close => t.after(close), { runs: ['run-a'] })
  const path = join(store.directory, 'audit.json')
  writeFileSync(path, '{"a":1}')
  stampExternalReportIntake(store, 'run-a', inspectExternalReport(path))
  stampExternalReportIntake(store, 'run-a', inspectExternalReport(path, 'focus'))
  const text = (focus: string) =>
    `External report intake (7 bytes) at /kovo-shared/external-report.json: unverified hypotheses${focus}; ` +
    'this run is not benchmark-eligible.'
  assert.deepEqual(messagesOf(events('run.external_report_intake')), [
    text(''),
    text(' (focus-report micro-run)'),
  ])
})

// --- Errors that quote the password of a test account ---

/** The password must be gone from the event, and the error must still be there. */
function assertHidden(events: readonly { readonly message: string }[], expected: RegExp): void {
  assert.equal(events.length, 1)
  const { message } = events[0]!
  assert.equal(message.includes(PASSWORD), false, 'the password is readable')
  assert.match(message, expected)
}

test('a coverage cell that the store refuses', t => {
  const { session, stored } = realScanSeam(t, { origins: [ORIGIN], personas: [MEMBER] })
  session.coverage.report({
    ...{ origin: ORIGIN, category: 'broken-access-control', status: 'no_issue_found' },
    ...{ summary: 'Nothing found.', exchangeIds: [PASSWORD] },
  })
  assertHidden(
    stored.events('v9.option7.coverage_error'),
    /^v9 coverage cell rejected for http:\/\/app\.localhost:8080: Coverage status .* none of the supplied exchangeIds \(\[persona:member-a:secret\]\)/,
  )
})

/** An engine that records two turns; the transcript's database refuses the second when `refuse` says so. */
function twoTurns(refuse: () => void): KovoEngine {
  const say = (rt: KovoScanRuntime, turnIndex: number) =>
    rt.transcript.recordTurn({
      ...{ sessionId: 'w1', turnIndex, role: 'assistant', content: `turn ${turnIndex}` },
    })
  return {
    id: 'two-turns',
    async run(rt, { target }) {
      await say(rt, 0)
      await rt.transcript.flush()
      refuse()
      await say(rt, 1)
      await rt.transcript.flush()
      return {
        ...{ engineId: 'two-turns', target, confirmedCount: 0, nonAuthzConfirmedCount: 0 },
        ...{ confirmedByOracle: {}, distinct2xxOps: 0, twoXxRate: 0, turnsUsed: 2 },
        ...{ spendUsd: 0, elapsedSec: 0 },
      }
    },
  }
}

test('a transcript that cannot be written', async t => {
  const { seam, run, stored } = realScanSeam(t, { origins: [ORIGIN], personas: [MEMBER] })
  assert.ok(seam.transcript)
  const { directory, sessionId } = seam.transcript
  const refuse = (): void => {
    using db = new DatabaseSync(join(directory, 'agent-sessions', `${sessionId}.sqlite`))
    db.exec(`CREATE TRIGGER refuse_entries BEFORE INSERT ON entries
      BEGIN SELECT RAISE(ABORT, 'no room for ${PASSWORD} here'); END`)
  }
  await runCodingSwarmOnSeam(seam, run, twoTurns(refuse))
  assertHidden(
    stored.events('v9.option7.transcript_error'),
    /^Durable transcript degraded: could not persist turns 2\.\.2: no room for \[persona:member-a:secret\] here$/,
  )
})

test('a list of operations that cannot be saved as the scan ends', async t => {
  const { seam, run, stored } = realScanSeam(t, { origins: [ORIGIN], personas: [MEMBER] })
  new FrontierStore({ runId: run.id, db: stored.store.client }) // makes its table
  stored.store.client.exec(`CREATE TRIGGER refuse_saved_list BEFORE INSERT ON frontier_items
    WHEN NEW.status = 'saved' BEGIN SELECT RAISE(FAIL, 'no room for ${PASSWORD} here'); END`)
  await runCodingSwarmOnSeam(
    seam,
    run,
    twoTurns(() => {}),
  )
  assertHidden(
    stored.events('v9.option7.surface_checkpoint_failed'),
    /^Surface ledger could not be persisted: no room for \[persona:member-a:secret\] here$/,
  )
})

test('linked repositories that cannot be listed as the scan starts', async t => {
  const dir = storeScratchDir('kovo-event-messages-')
  const store = openPrimedStore(join(dir, PASSWORD))
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId, projectId } = await setupApprovedRun(store, {
    personas: [{ ...MEMBER, roleLabel: 'member' }],
  })
  t.after(() => disposeRunScope(runId))
  const repos = join(store.directory, 'repos', projectId)
  using _ = failFs('lstatSync', 'EIO', path => path === repos)
  const outcome = await joinScanStartRepoSync(store, store.run(runId), new AbortController().signal)
  assert.equal(outcome.status, 'failed_open')
  const events = store.eventsAfter(runId, 0).filter(e => e.kind === 'repo.scan_sync_warning')
  assertHidden(
    events,
    /^Scan-start repo sync failed open: EIO: injected, lstat '.*\/\[persona:member-a:secret\]\/repos\//,
  )
})
