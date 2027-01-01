/**
 * A run of Kovo on an app that keeps its data in the lab's Firestore: the run's real grant, broker, list of sent requests and browser.
 * A proof asks at the data address of the project, the pages call Google's name, and both change the same documents.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { TestContext } from 'node:test'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { runSignInTurns } from '../../src/server/boundary/browser/lab-data-turns.ts'
import { launchChromium } from '../../src/server/boundary/browser/scoped-browser-launch-guards.ts'
import {
  type PlaywrightBrowserLike,
  ScopedBrowser,
} from '../../src/server/boundary/browser/scoped-browser.ts'
import type { BrowserRequestGuard } from '../../src/server/boundary/browser/wire-tap-request-guard.ts'
import type { BrowserQuiesceOf } from '../../src/server/boundary/browser/wire-tap.ts'
import { personaSecrets, resolveRunPersonas } from '../../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { createBrowserVisitRecorder } from '../../src/server/engine/live-browser-visit-recorder.ts'
import { createV9BrokerTransport } from '../../src/server/engine/live-egress.ts'
import { LiveRoleDenialLedger } from '../../src/server/engine/live-role-denial-ledger.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import {
  buildV9Grant,
  reconIsolatedAlternativeOf,
} from '../../src/server/engine/live-seam-helpers.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { evaluateAnonymousPrivateRead } from '../../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { permitted } from '../../src/server/orchestration/execution-grants.ts'
import { openRunDisposableObjects } from '../../src/server/orchestration/run-disposable-objects-seed.ts'
import { sealRunEgress } from '../../src/server/orchestration/run-egress-seal.ts'
import { disposeRunScope } from '../../src/server/run-disposers.ts'
import type { Store } from '../../src/server/store.ts'
import { originDispatchLedgerOf } from '../../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  NO_SIGN_IN_CREDIT,
} from '../../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { App, kovoProject } from './firebase-sign-in-lab.ts'
import { remoteForkUniverse } from './forkable-at-s0.ts'
import { PLAIN_LIVE_PAGE } from './live-page-test-fakes.ts'
import { tenancyInput } from './tenancy-kis-fixture.ts'
import { UNGUARDED_REQUESTS } from './unguarded-requests.ts'
import { mountSourceRepo } from './source-repo.ts'
import { placeRun } from './place-run.ts'

/** A page of a round of its own, which holds nothing. */
const OF_A_ROUND: BrowserQuiesceOf = async () => ({
  ...{ kind: 'hop_lease', hopCustody: 'isolated_prove' },
  round: { kind: 'no_round', reason: 'visit_outside_round' },
})
const PATH = '/v1/projects/app-a-lab/databases/(default)/documents'

export async function startScanRun(
  t: TestContext,
  kovo: ReturnType<typeof kovoProject>,
  app: App,
  data: string,
) {
  const { store, projectId, manager } = kovo
  const personaIds = [...kovo.ids.values()]
  mountSourceRepo(store.directory, projectId)
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check the app', sourceMode: 'public' },
    ...{ capabilityTier: 3, approvalPolicy: 'auto_review', approvedPersonaIds: personaIds },
    ...{ budgetUsd: 25, budgetRequests: 1000, maxRpsPerOrigin: 1000 },
    ...{ workerConcurrency: 1, workerMaxTurns: 40, multiTrialEnabled: false },
  } as unknown as Parameters<Store['createRun']>[0])
  store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  store.command({
    ...{ requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0, consent: true },
    assetIds: store.runDetail(runId).run.candidates.map(c => c.id),
    approvedPersonaIds: personaIds,
  })
  placeRun(store, runId, { phase: 'investigation', status: 'running' })
  const run = store.run(runId)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, 'Scan', 'Check')
  const ended = new AbortController()
  t.after(() => ended.abort())
  const canaryBroker = new CanaryBroker({ storage: store })
  t.after(() => canaryBroker.closeOob())
  const broker = new RequestBroker({ storage: store, canaryBroker })
  t.after(async () => {
    await broker.closeTransport()
    await disposeRunScope(runId)
  })
  const graph = composeRun(
    {
      ...{ storage: store, broker, canaryBroker, personaAuth: manager, profiles: [] },
      ...{ signal: ended.signal, maxDurationMs: 60_000, permitted },
    },
    run,
  )
  const personas = resolveRunPersonas(store, projectId, personaIds)
  const secrets = personaSecrets(personas)
  const approvedOrigins = [app.origin, data] as const
  sealRunEgress(broker, runId, {
    ...{ authority: 'run_session', approvedOrigins, personas, forkUniverse: remoteForkUniverse },
  })
  const disposableObjects = openRunDisposableObjects({
    ...{ environment: 'local-lab', approvedOrigins, personas },
    phase0Frames: graph.capturedWireVault.listReplayable(),
  })
  const grant = buildV9Grant(
    ...([graph, run, worker.id, personas, secrets] as const),
    ...([reconIsolatedAlternativeOf(remoteForkUniverse()), disposableObjects] as const),
  )
  const factLog = new HostFactLog()
  const ledger = originDispatchLedgerOf(factLog)
  let recorded = 0
  const visits = createBrowserVisitRecorder({
    ...{ grant, factLog, count: () => undefined, persist: () => `page-${++recorded}` },
    chargeUnrecorded: () => store.chargeRequest(runId, worker.id),
    liveRoleDenial: { ledger: new LiveRoleDenialLedger({}) },
  })
  const browser = await launchChromium({ env: process.env })
  t.after(() => browser.close())
  const scoped = new ScopedBrowser(broker, {
    launchBrowser: async () => browser as unknown as PlaywrightBrowserLike,
  })
  const runtime = bindLiveSeamBrowser(scoped, grant, [app.origin, data], visits.record)
  assert.ok(runtime !== null)
  t.after(manager.bindRunChangeTurns(runId, runSignInTurns({ broker, grant, runId })))

  const startedAt = graph.runtime.wallNow()
  const transport = createV9BrokerTransport({
    ...{ host: graph, run, assignmentId: worker.id, grant, secrets, disposableObjects, factLog },
    metrics: {
      ...{ probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt },
      terminationReason: 'completed',
    },
    ...{ recordedExchanges: [], exchangeMeta: new Map(), principalTiers: new Map() },
    ...{ deadlineMs: startedAt + graph.config.maxDurationMs, breaker: graph.originBudgetBreaker },
  })
  /** One request of the proof at the data address, by nobody. */
  const asks = async (method: 'GET' | 'PATCH', path: string): Promise<RecordedProveExchange> => {
    const body = method === 'GET' ? {} : { body: '{"fields":{"t":{"stringValue":"proof"}}}' }
    const at = `${PATH}/${path}`
    const { exchangeId, status } = await transport({
      ...{ round: { kind: 'no_round', reason: 'test' }, hopCustody: 'isolated_prove' },
      ...{ origin: data, method, path: at, ...body },
      headers: { 'content-type': 'application/json' },
    })
    assert.equal(status, 200)
    return {
      ...{ exchangeId, origin: data, method, path: at, pathAndQuery: at, status },
    } as RecordedProveExchange
  }
  /** Holds the data address as a proof does. */
  const holds = async () => {
    const scope = { runId, assignmentId: 'proof', origin: data }
    const token = await broker.acquireQuiesceLease(scope, AbortSignal.timeout(20_000))
    return () => void broker.releaseQuiesceLease(runId, token)
  }
  /**
   * A proof in whose time `during` happens. The time is that of a write and a later read at the data address, read from the run's own
   * list; what the kernel says of it is what it says of a recorded finding that stands in a quiet time.
   */
  const proves = async (during: () => Promise<unknown>) => {
    const first = await asks('PATCH', 'kc_open/proof')
    await during()
    const round = [first, await asks('GET', 'kc_open/proof')]
    const window = proveOriginQuiesceWindow(
      { kind: 'recorded', factLog, recordedIds: new Set() },
      ...([round, judgedQuiesceSpan(round)] as const),
      {
        inScopeOrigins: new Set(),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: () => ({ kind: 'hop_lease' }),
      },
    )
    assert.ok(window.kind === 'run_window')
    const { proof: originQuiesceProof } = window
    const verdict = evaluateAnonymousPrivateRead({ ...tenancyInput(), originQuiesceProof })
    return verdict.confirmed ? 'confirmed' : verdict.rejectedBy
  }
  /** What the run's list says of changes at the data address that have no record. */
  const marks = () => ledger.unrecorded().filter(({ origin }) => origin === data)
  const open = async (
    persona: string,
    requestGuard: BrowserRequestGuard = UNGUARDED_REQUESTS,
    quiesceOf = OF_A_ROUND,
  ) => {
    const heldBack: string[] = []
    const page = await runtime.openLivePage(persona, {
      ...PLAIN_LIVE_PAGE,
      ...{ signal: AbortSignal.timeout(60_000), universe: CANONICAL_LOGIN, dialogNonces: () => [] },
      ...{ quiesceOf, requestGuard, entry: { kind: 'navigate' }, jar: { jar: 'lease' } },
      onHeldBack: reason => void heldBack.push(reason),
    })
    return { page, heldBack }
  }
  /** How many requests count toward the run's budget. Here only the changes at Firestore do: no record is written of the others. */
  const spent = () => store.run(runId).spentRequests
  return { spent, runId, grant, broker, runtime, factLog, holds, proves, marks, open, secrets }
}
