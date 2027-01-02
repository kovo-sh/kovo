/**
 * What a worker or Kovo writes into the chat of a scan holds no password of the scan's accounts, nor does the result of
 * the worker. Real store, `Execution`, checks and "Verify Fix"; the app is a server on loopback. No assertion prints a
 * text that may hold a secret.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import { createPersona } from '../src/domain.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Execution } from '../src/server/execution.ts'
import { buildSecretEncodingVariants } from '../src/server/redact.ts'
import type { Store } from '../src/server/store.ts'
import { placeWorker } from './helpers/place-worker.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'
import { simWorkerBackend } from './sim/sim-engine-exec.ts'
import { startHttpFixture } from './v4-tier-helpers.ts'

const runId = 'run-messages'
// Made up, and of a shape no pattern names a secret: only the run's own accounts can.
const PASSWORD = 'plum orchard/17&west'
const SHOWN = '[persona:member-a:secret]'

/** A run of one loopback app with one account. */
async function runWithAccount(
  t: TestContext,
  place: { status: 'running' | 'complete'; phase: 'verification' | 'complete' },
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const closeStore: (() => void)[] = []
  const { origin } = await startHttpFixture(t, (_req, _body, res) => {
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"rows":[]}')
  })
  const { store, projectId } = realRunStore(close => void closeStore.push(close), {
    runs: [{ id: runId, ...place, capabilityTier: 2, maxRpsPerOrigin: 1000 }],
    project: { seeds: [origin] },
  })
  mountSourceRepo(store.directory, projectId)
  const execution = new Execution(store, {
    ...{ broker: new SealedRunBroker(), backend: simWorkerBackend(), deterministicOnly: true },
  })
  t.after(async () => {
    await execution.stop()
    for (const close of closeStore) close()
  })
  const { id: personaId } = createProjectPersona(
    store,
    createPersona.parse({
      ...{ requestId: randomUUID(), projectId, handle: 'member-a', roleLabel: 'Member' },
      ...{ originAllowlist: [origin], authKind: 'bearer', secret: PASSWORD },
    }),
  )
  const asset = {
    ...{ id: 'asset-app', origin, source: 'seed', thirdParty: false, includeSubdomains: false },
    sourceEvidenceId: '',
  }
  store.updateRun(runId, {
    ...{ candidates: [asset], approved: [asset.id], approvedPersonaIds: [personaId] },
  })
  const secretPath = resolveRunPersonas(store, projectId, [personaId]).get('member-a')?.secretPath
  assert.ok(secretPath)
  return { store, execution, asset, origin, secretPath }
}

/** Wakes the execution and waits until a worker of `phase` has ended. */
async function endOf(
  store: Store,
  execution: Execution,
  phase: 'verification' | 'retest',
): Promise<string> {
  const ended = Promise.withResolvers<void>()
  const stop = store.onRunEvent(runId, ({ kind }) => {
    if (/^(worker|retest)\.(complete|failed|canceled)$/.test(kind)) ended.resolve()
  })
  execution.wake()
  await ended.promise
  stop()
  const worker = store.workerList(runId).find(w => w.phase === phase)
  assert.equal(worker?.status, 'complete')
  return worker.id
}

/** The three places that keep the result of a worker. */
function resultOf(store: Store, workerId: string): Record<string, string> {
  const { evidence, messages } = store.runDetail(runId)
  const file = evidence.find(e => e.title === 'result.md' && e.assignmentId === workerId)
  const message = messages.find(m => m.threadId === workerId && m.role === 'worker')
  assert.ok(file && message, 'the worker left no result')
  return {
    'the result of the worker': store.worker(workerId).outcome ?? '',
    'result.md': store.artifact(runId, file.id).content,
    'the chat': message.content,
  }
}

/** `text` holds the password in no spelling the redaction knows. */
function assertHidden(text: string, holder: string): void {
  buildSecretEncodingVariants(PASSWORD).forEach((spelling, index) =>
    assert.equal(text.includes(spelling), false, `${holder} holds the secret (spelling ${index})`),
  )
}

/** A running scan whose saved observation, as an older Kovo stored it, says why there is no response. */
async function scanWithNote(t: TestContext, note: string) {
  const scan = await runWithAccount(t, { status: 'running', phase: 'verification' })
  const { store, asset } = scan
  const run = store.run(runId)
  const analysis = store.makeWorker(run, 'investigation', asset, 'Read the app', 'Read the app')
  const saved = JSON.stringify({ observation: null, note })
  store.addArtifact(run, analysis, 'observation', 'Response', saved)
  placeWorker(store, analysis.id, { status: 'complete' })
  return scan
}

test('the reason of an inconclusive check is kept without the password it quotes', async t => {
  const { store, execution } = await scanWithNote(t, `The app answered: no entry for ${PASSWORD}`)
  const places = resultOf(store, await endOf(store, execution, 'verification'))
  const open = Object.entries(places).filter(([, text]) => text.includes(PASSWORD))
  assert.deepEqual(
    open.map(([holder]) => holder),
    [],
    'these hold the password',
  )
  for (const [holder, text] of Object.entries(places)) {
    assertHidden(text, holder)
    const expected = `Inconclusive: The app answered: no entry for ${SHOWN}`
    assert.equal(text.includes(expected), true, `${holder} does not hold the reason`)
  }
})

test('a reason without a secret is kept word for word', async t => {
  const { store, execution } = await scanWithNote(t, 'The app did not answer in 10 s.')
  const places = resultOf(store, await endOf(store, execution, 'verification'))
  assert.equal(places['the chat'], 'Inconclusive: The app did not answer in 10 s.')
})

test('the reason is withheld when the secrets to hide in it cannot be read', async t => {
  const { store, execution, secretPath } = await scanWithNote(t, `No entry for ${PASSWORD}`)
  chmodSync(secretPath, 0o644)
  const places = resultOf(store, await endOf(store, execution, 'verification'))
  for (const [holder, text] of Object.entries(places)) {
    assertHidden(text, holder)
    assert.equal(text.includes('Inconclusive: the reason is withheld'), true, holder)
  }
})

test('a Verify Fix tells its verdict without the password in the title of the finding', async t => {
  const scan = await runWithAccount(t, { status: 'complete', phase: 'complete' })
  const { store, execution, asset, origin } = scan
  const run = store.run(runId)
  const author = store.makeWorker(run, 'investigation', asset, 'Author', 'Author the spec')
  placeWorker(store, author.id, { status: 'canceled' })
  const findingId = randomUUID()
  const finding = {
    ...{ origin, title: `Rows open with ${PASSWORD}`, severity: 'high' as const, cwe: 'CWE-89' },
    ...{ category: 'injection' as const, remediation: 'Bind the id' },
  }
  const step = (id: string, role: 'control' | 'probe') => ({
    ...{ id, role, description: 'Read the rows' },
    request: { origin, method: 'GET' as const, pathAndQuery: '/rows', followRedirects: false },
  })
  const spec = store.createReplaySpec(
    ...([run, author, findingId] as const),
    {
      ...finding,
      ...{ version: 1, kind: 'http_chain', severityRationale: 'Rows', impact: 'Reads rows' },
      ...{ recheckInstructions: 'Replay', assertionsJq: '.status == 200' },
      ...{ spaCatchallControl: false, steps: [step('c-1', 'control'), step('p-1', 'probe')] },
    },
    [origin],
    {
      verifiedInline: true,
      lastVerificationDiff: {
        ...{ verdict: 'confirmed', controlPassed: true, retriesRemaining: 0 },
        assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
        stepStatuses: [{ id: 'p-1', role: 'probe', status: 200, bodyLen: 11 }],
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
  store.command({ requestId: randomUUID(), runId, action: 'retest_finding', findingId })
  const workerId = await endOf(store, execution, 'retest')
  for (const [holder, text] of Object.entries(resultOf(store, workerId))) {
    assertHidden(text, holder)
    assert.equal(text.includes('Verify Fix verdict: '), true, holder)
  }
  const told = store.runDetail(runId).messages.filter(m => m.role === 'kovo')
  assert.equal(told.length, 1)
  assertHidden(told[0]!.content, 'the chat')
  const expected = `Verify Fix retest for "Rows open with ${SHOWN}": `
  assert.equal(told[0]!.content.startsWith(expected), true, 'the message is not as usual')
})
