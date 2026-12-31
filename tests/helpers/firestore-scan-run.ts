/**
 * A run of Kovo on an app that keeps its data in the lab's Firestore: the run's real grant, broker, list of sent requests and browser.
 * A proof asks at the data address of the project, the pages call Google's name, and both change the same documents.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { TestContext } from 'node:test'
import { runSignInTurns } from '../../src/server/boundary/browser/lab-data-turns.ts'
import { launchChromium } from '../../src/server/boundary/browser/scoped-browser-launch-guards.ts'
import {
  type PlaywrightBrowserLike,
  ScopedBrowser,
} from '../../src/server/boundary/browser/scoped-browser.ts'
import type { BrowserRequestGuard } from '../../src/server/boundary/browser/wire-tap-request-guard.ts'
import type { BrowserQuiesceOf } from '../../src/server/boundary/browser/wire-tap.ts'
import { personaSecrets, resolveRunPersonas } from '../../src/server/boundary/custody/vault.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../../src/server/boundary/transport/run-disposable-objects.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { LiveRunGraph } from '../../src/server/engine/live-bootstrap.ts'
import { createBrowserVisitRecorder } from '../../src/server/engine/live-browser-visit-recorder.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../../src/server/engine/live-egress.ts'
import { LiveRoleDenialLedger } from '../../src/server/engine/live-role-denial-ledger.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import { buildV9Grant } from '../../src/server/engine/live-seam-helpers.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { evaluateAnonymousPrivateRead } from '../../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { permitted } from '../../src/server/orchestration/execution-grants.ts'
import type { Store } from '../../src/server/store.ts'
import { originDispatchLedgerOf } from '../../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  NO_SIGN_IN_CREDIT,
} from '../../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { App, kovoProject } from './firebase-sign-in-lab.ts'
import { PLAIN_LIVE_PAGE } from './live-page-test-fakes.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'
import { tenancyInput } from './tenancy-kis-fixture.ts'
import { UNGUARDED_REQUESTS } from './unguarded-requests.ts'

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
  store.updateRun(runId, { phase: 'investigation', status: 'running' })
  const run = store.run(runId)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, 'Scan', 'Check')
  const ended = new AbortController()
  t.after(() => ended.abort())
  const graph = { storage: store, signal: ended.signal, permitted } as unknown as LiveRunGraph
  const personas = resolveRunPersonas(store, projectId, personaIds)
  const secrets = personaSecrets(personas)
  const grant = buildV9Grant(
    ...([graph, run, worker.id, personas, secrets] as const),
    ...(['prove_only', UNTRACKED_DISPOSABLE_OBJECTS] as const),
  )
  const broker = new SealedRunBroker()
  t.after(() => broker.closeTransport())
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

  let sent = 0
  const transport = createV9BrokerTransport({
    host: {
      ...{ runtime: liveHostRuntime, signal: ended.signal, broker, trace: { count: () => {} } },
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `proof-${++sent}` }) },
    },
    ...{ run, assignmentId: 'proof', grant, secrets: [], factLog, recordedExchanges: [] },
    ...{ metrics: { terminationReason: 'completed', probesSent: 0 }, exchangeMeta: new Map() },
    ...{ disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS, principalTiers: new Map() },
    ...{ deadlineMs: Date.now() + 60_000 },
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
  } as unknown as V9EgressCtx)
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
