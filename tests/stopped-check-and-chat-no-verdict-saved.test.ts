/**
 * A "Verify Fix" that is stopped, or loses its approval, halfway. Real: `Execution`, its stop, the broker, the proof host, the kernel, the
 * store and what the findings page reads. Stand-in: the target app on 127.0.0.1.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { indexFindingFixStates } from '../src/findings-view.ts'
import { Execution } from '../src/server/execution.ts'
import { OnWorker } from '../src/server/storage/assignment-machine.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'
import { simWorkerBackend } from './sim/sim-engine-exec.ts'
import { startHttpFixture } from './v4-tier-helpers.ts'

const runId = 'run-stopped-verify-fix'
const PROOF = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const rows = id => kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(id));
  await kovo.control('baseline', () => rows(bp.base));
  await rows(bp.trueArm);
  await rows(bp.falseArm);
`

/** A finished run with one confirmed finding, whose app is not fixed. `onAsk` runs before each answer of the app. */
async function confirmedRun(t: TestContext, onAsk: () => Promise<void>) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const closeStore: (() => void)[] = []
  const app = await startHttpFixture(t, async (req, _body, res) => {
    await onAsk()
    const id = new URL(req.url ?? '/', 'http://app').searchParams.get('id') ?? ''
    const equality = /(\d+)\s*=\s*(\d+)/.exec(id)
    const rows = !equality || equality[1] === equality[2] ? [{ id: 1, label: 'alpha-record' }] : []
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ rows }))
  })
  const { origin } = app
  const { store, projectId } = realRunStore(close => void closeStore.push(close), {
    runs: [
      {
        ...{ id: runId, status: 'complete', phase: 'complete' },
        ...{ capabilityTier: 2 as const, maxRpsPerOrigin: 1000 },
      },
    ],
    project: { seeds: [origin] },
  })
  mountSourceRepo(store.directory, projectId)
  const execution = new Execution(store, {
    ...{ broker: new SealedRunBroker(), backend: simWorkerBackend() },
  })
  t.after(async () => {
    await execution.stop()
    for (const close of closeStore) close()
  })
  const asset = {
    ...{ id: 'asset-app', origin, source: 'seed', thirdParty: false, includeSubdomains: false },
    sourceEvidenceId: '',
  }
  store.updateRun(runId, { candidates: [asset], approved: [asset.id] })
  const run = store.run(runId)
  const author = store.makeWorker(run, 'investigation', asset, 'Author', 'Author the spec')
  store.sendWorker(author.id, OnWorker.Cancel())
  const findingId = randomUUID()
  const finding = {
    ...{ origin, title: 'Row filter takes SQL', severity: 'high' as const, cwe: 'CWE-89' },
    ...{ category: 'injection' as const, remediation: 'Bind the id' },
  }
  const step = (id: string, role: 'control' | 'probe', pathAndQuery: string) => ({
    ...{ id, role, description: `Read ${pathAndQuery}` },
    request: { origin, method: 'GET' as const, pathAndQuery, followRedirects: false },
  })
  const spec = store.createReplaySpec(
    ...([run, author, findingId] as const),
    {
      ...finding,
      ...{ version: 1, kind: 'http_chain', severityRationale: 'Injection', impact: 'Reads rows' },
      ...{ recheckInstructions: 'Replay', assertionsJq: '.status == 200' },
      spaCatchallControl: false,
      steps: [step('control-1', 'control', '/rows?id=1'), step('probe-1', 'probe', '/rows?id=2')],
    },
    [origin],
    {
      verifiedInline: true,
      lastVerificationDiff: {
        ...{ verdict: 'confirmed', controlPassed: true, retriesRemaining: 0 },
        assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
        stepStatuses: [{ id: 'probe-1', role: 'probe', status: 200, bodyLen: 24 }],
      },
    },
  )
  store.upsertChainFinding(
    ...([run, asset.id] as const),
    {
      ...finding,
      ...{ id: findingId, status: 'confirmed', reason: 'Replayed', evidenceIds: [] },
      ...{ scopeRevision: run.scopeRevision, verificationTier: 'runtime_confirmed' },
    },
    spec.id,
    [origin],
  )
  const artifact = buildPersistedProveArtifact({
    proof: { oracle: 'query_differential', mode: 'sqli_boolean', script: PROOF },
    ...{ targetOrigin: origin, personas: [], createdAt: 0 },
    receipt: {
      round1: { queryEvidence: 'wire_windows' },
      round2: { queryEvidence: 'wire_windows' },
    },
  })
  store.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
  return {
    ...{ store, execution },
    /** The operator presses Verify Fix. */
    press: () => {
      store.command({ requestId: randomUUID(), runId, action: 'retest_finding', findingId })
      execution.wake()
    },
    /** What the operator has of it afterwards. */
    left: () => {
      const { retestRuns, messages } = store.runDetail(runId)
      const assignments = store.workerList(runId)
      const fix = indexFindingFixStates([{ id: findingId }], { assignments, retestRuns })
      return {
        verdicts: retestRuns.map(r => r.verdict),
        messages: messages.map(m => m.content).filter(text => text.startsWith('Verify Fix')),
        fix: fix.get(findingId)?.state,
        worker: assignments.find(w => w.phase === 'retest')?.status,
      }
    },
  }
}

test('a Verify Fix stopped halfway saves no verdict and tells the operator none', async t => {
  const asked = Promise.withResolvers<void>()
  const { execution, press, left } = await confirmedRun(t, () => {
    asked.resolve()
    return new Promise(() => {}) // only the stop ends this request
  })
  press()
  await asked.promise
  await execution.stop() // Kovo is shut down
  const { verdicts, messages, worker } = left()
  assert.deepEqual(
    { verdicts, messages, worker },
    { verdicts: [], messages: [], worker: 'canceled' },
  )
})

test('works: a Verify Fix that is left alone saves its verdict', async t => {
  const { store, press, left } = await confirmedRun(t, async () => {})
  const ended = Promise.withResolvers<void>()
  t.after(
    store.onRunEvent(runId, ({ kind }) => {
      if (/^(retest\.failed|worker\.(complete|canceled))$/.test(kind)) ended.resolve()
    }),
  )
  press()
  await ended.promise
  const { verdicts, fix, worker } = left()
  assert.deepEqual(
    { verdicts, fix, worker },
    {
      ...{ verdicts: ['reproduced'], fix: 'still_reproducible', worker: 'complete' },
    },
  )
})

test('a Verify Fix whose host loses its approval halfway fails and saves no verdict', async t => {
  const { store, press, left } = await confirmedRun(t, async () => {
    store.updateRun(runId, { approved: [] })
  })
  const ended = Promise.withResolvers<string>()
  t.after(
    store.onRunEvent(runId, ({ kind, message }) => {
      if (/^(retest\.failed|worker\.(complete|canceled))$/.test(kind)) ended.resolve(message)
    }),
  )
  press()
  assert.match(await ended.promise, /The assignment is no longer authorized/)
  const { verdicts, messages, worker } = left()
  assert.deepEqual({ verdicts, messages, worker }, { verdicts: [], messages: [], worker: 'failed' })
})
