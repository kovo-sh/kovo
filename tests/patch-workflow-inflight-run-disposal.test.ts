/**
 * An on-demand verified patch workflow on a completed run owns that run's lab until its Gate-6 retest settles: the
 * scheduler's safety wake must not dispose the run (stop its lab, drop the retest grant's custody) while the patch
 * author is still waiting on the model.
 *
 * Real seams: `Execution.runPatchWorkflow` and `Execution.wake` over a real `Store`, a real `LabRunner` (scripted Docker
 * exec edge + loopback target), and a loopback model provider that parks the author's request.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { startScriptedPatchLab } from './helpers/scripted-patch-lab.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

const GUARD = 'src/guard.ts'
const UNPATCHED = 'export const allow = (a: string, b: string) => true\n'
const AUTHOR_REPLY = JSON.stringify({
  coverageInventory: [],
  fixBefore: '=> true',
  fixAfter: '=> a === b',
  codeLocations: [{ file: GUARD, startLine: 1, endLine: 1 }],
  rationale: 'Compare the caller tenant with the row tenant.',
})

/** A loopback chat-completions model that parks every request until `release()`. */
async function parkedModel(t: TestContext) {
  const asked = Promise.withResolvers<void>()
  const gate = Promise.withResolvers<void>()
  const { origin } = await listenDisposable(t, (request, response) => {
    request.resume()
    asked.resolve()
    void gate.promise.then(() => {
      const chunk = (delta: object, finish: string | null) =>
        `data: ${JSON.stringify({
          id: 'c1',
          object: 'chat.completion.chunk',
          choices: [{ index: 0, delta, finish_reason: finish }],
        })}\n\n`
      response.writeHead(200, { 'content-type': 'text/event-stream' })
      response.end(
        `${chunk({ role: 'assistant', content: AUTHOR_REPLY }, null)}${chunk({}, 'stop')}data: [DONE]\n\n`,
      )
    })
  })
  return { endpoint: `${origin}/v1`, asked: asked.promise, release: () => gate.resolve() }
}

/** A completed local-lab run with its lab up again and one confirmed finding backed by a replay spec. */
async function completedRunWithLab(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const lab = await startScriptedPatchLab(t, { files: { [GUARD]: UNPATCHED } })
  const { origin } = lab
  const model = await parkedModel(t)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-patch-inflight-'))
  const store = openPrimedStore(dir)
  const broker = lab.broker(url => {
    const patched = readFileSync(join(lab.liveDir, GUARD), 'utf8') !== UNPATCHED
    const denied = patched && url.endsWith('/api/items/9')
    return {
      status: denied ? 403 : 200,
      headers: { 'content-type': 'application/json' },
      body: denied ? '{"error":"forbidden"}' : '{"id":9,"tenant":"org-a"}',
    }
  })
  const execution = new Execution(store, { labRunner: lab.runner, broker })
  t.after(async () => {
    model.release()
    await execution.stop()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  await saveModelProfile(
    {
      name: 'loopback',
      endpoint: model.endpoint,
      model: 'patch-author-fixture',
      protocol: 'chat-completions',
      key: 'fixture-provider-key-0001',
      priority: 100,
      enabled: true,
      contextWindow: 128_000,
      maxTokens: 4096,
      thinkingLevel: 'off',
      roleAffinity: 'any',
      inputCostPerMtok: 0,
      cachedInputCostPerMtok: 0,
      outputCostPerMtok: 0,
    },
    store,
    { skipConnectionCheck: true },
  )
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Patch in flight',
    seeds: [origin],
    environment: 'local-lab',
  })
  const mounted = join(projectReposDir(dir, project.id), 'acme', 'api')
  mkdirSync(join(mounted, 'src'), { recursive: true })
  writeFileSync(join(mounted, GUARD), UNPATCHED)
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Patch in flight',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 50,
    maxRpsPerOrigin: 10,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  const asset = store.run(runId).candidates[0]!
  store.command({
    requestId: randomUUID(),
    runId,
    action: 'scope',
    expectedScopeRevision: 0,
    assetIds: [asset.id],
    consent: true,
    capabilityTier: 2,
  })
  placeRun(store, runId, { status: 'complete', phase: 'complete' })
  const run = store.run(runId)
  const author = store.makeWorker(run, 'investigation', asset, 'Author', 'Author the spec')
  placeWorker(store, author.id, { status: 'canceled' })
  const findingId = randomUUID()
  const finding = {
    origin,
    title: 'Cross-tenant read',
    severity: 'high' as const,
    category: 'broken-access-control' as const,
    cwe: 'CWE-639',
    remediation: 'Enforce ownership',
  }
  const step = (id: string, role: 'control' | 'probe', pathAndQuery: string) => ({
    id,
    role,
    description: `Read ${pathAndQuery}`,
    request: { origin, method: 'GET' as const, pathAndQuery, followRedirects: false },
  })
  const spec = store.createReplaySpec(
    run,
    author,
    findingId,
    {
      ...finding,
      version: 1,
      kind: 'http_chain',
      severityRationale: 'Authorization boundary',
      impact: 'Cross-account data read',
      recheckInstructions: 'Replay request chain',
      assertionsJq: '.status == 200',
      spaCatchallControl: false,
      steps: [
        step('control-1', 'control', '/api/items/1'),
        step('probe-1', 'probe', '/api/items/9'),
      ],
    },
    [origin],
    {
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        controlPassed: true,
        assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
        stepStatuses: [{ id: 'probe-1', role: 'probe', status: 200, bodyLen: 24 }],
        retriesRemaining: 0,
      },
    },
  )
  store.upsertChainFinding(
    run,
    asset.id,
    {
      ...finding,
      id: findingId,
      status: 'confirmed',
      reason: 'Cross-tenant read replayed',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      verificationTier: 'runtime_confirmed',
    },
    spec.id,
    [origin],
  )
  lab.attach(runId)
  return { lab, model, store, execution, runId, findingId }
}

/** Run the patch workflow, optionally letting one safety wake pass while the author waits on the model. */
async function patchWhile(t: TestContext, opts: { safetyWake: boolean }) {
  const ctx = await completedRunWithLab(t)
  const { lab, model, store, execution, runId, findingId } = ctx
  // An idle completed run is untracked (no actor, no vault): a wake leaves the operator's lab alone.
  execution.wake()
  await Promise.all(execution.maintenanceTasks)
  assert.equal(execution.getRunActor(runId), undefined, 'a completed run has no actor')
  assert.ok(lab.runner.getTarget(runId), 'the lab is up before the patch workflow starts')
  const outcome = execution.runPatchWorkflow(runId, findingId).then(
    patch => ({ patch, error: null }),
    (error: unknown) => ({ patch: null, error }),
  )
  await Promise.race([model.asked, outcome])
  const retest = store.workerList(runId).find(w => w.phase === 'patch_trial')
  assert.equal(retest?.status, 'running', 'the Gate-6 retest assignment is claimed and in flight')
  if (opts.safetyWake) {
    execution.wake()
    await Promise.all(execution.maintenanceTasks)
  }
  const labUpWhileAuthoring = lab.runner.getTarget(runId) !== undefined && lab.isServing()
  model.release()
  const settled = await outcome
  assert.equal(settled.error, null)
  return { lab, labUpWhileAuthoring, patch: settled.patch! }
}

/** The patched lab really came up, answered the benign baseline caller, and was rolled back. */
function assertRetestedOnLab({ lab, patch }: Awaited<ReturnType<typeof patchWhile>>) {
  const notes = patch.reviewNotes ?? ''
  assert.equal(lab.launched.length, 2, `forward swap, then the rollback swap: ${notes}`)
  assert.match(notes, /Gate 4 \(caller_compatibility\): PASS/)
}

test('clean twin: with no wake in between, the patch is rebuilt and replayed on the lab', async t => {
  const outcome = await patchWhile(t, { safetyWake: false })
  assert.equal(outcome.labUpWhileAuthoring, true)
  assertRetestedOnLab(outcome)
})

test('a safety wake never stops the lab of a completed run whose patch workflow is in flight', async t => {
  const outcome = await patchWhile(t, { safetyWake: true })
  assert.equal(
    outcome.labUpWhileAuthoring,
    true,
    `the wake stopped the lab under the in-flight patch workflow: ${outcome.patch.reviewNotes ?? ''}`,
  )
  assertRetestedOnLab(outcome)
})
