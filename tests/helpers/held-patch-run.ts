/**
 * A run whose verified patch workflow can be held open: a real `Execution`, `Store` and `LabRunner` (scripted Docker exec
 * edge + loopback target), and a loopback model that parks the patch author's request until `release()`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { Execution } from '../../src/server/execution.ts'
import { projectReposDir } from '../../src/server/remediation/github-repo-sync-api.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import type { Run } from '../../src/server/store.ts'
import { listenDisposable } from './disposable.ts'
import { startScriptedPatchLab } from './scripted-patch-lab.ts'
import { openPrimedStore } from './store-template.ts'
import { withEnv } from './with-env.ts'
import { placeRun } from './place-run.ts'
import { placeWorker } from './place-worker.ts'

const GUARD = 'src/guard.ts'
const UNPATCHED = 'export const allow = (a: string, b: string) => true\n'
const authorReply = (fixAfter: string) =>
  JSON.stringify({
    coverageInventory: [],
    fixBefore: '=> true',
    fixAfter,
    codeLocations: [{ file: GUARD, startLine: 1, endLine: 1 }],
    rationale: 'Compare the caller tenant with the row tenant.',
  })

/** A loopback chat-completions model that parks every request until `release()`. */
async function parkedModel(t: TestContext, fixAfter: string) {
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
        `${chunk({ role: 'assistant', content: authorReply(fixAfter) }, null)}${chunk({}, 'stop')}data: [DONE]\n\n`,
      )
    })
  })
  return { endpoint: `${origin}/v1`, asked: asked.promise, release: () => gate.resolve() }
}

/** A local-lab run in `state` with its lab up and one confirmed finding backed by a replay spec. */
export async function patchRunWithLab(
  t: TestContext,
  state: Pick<Run, 'status' | 'phase'>,
  fixAfter = '=> a === b',
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const lab = await startScriptedPatchLab(t, { files: { [GUARD]: UNPATCHED } })
  const { origin } = lab
  const model = await parkedModel(t, fixAfter)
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
  })
  const mounted = join(projectReposDir(dir, project.id), 'acme', 'api')
  mkdirSync(join(mounted, 'src'), { recursive: true })
  writeFileSync(join(mounted, GUARD), UNPATCHED)
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Patch in flight',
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
  placeRun(store, runId, state)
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
  return { lab, model, store, execution, runId, findingId, asset, origin }
}

/** Start the patch workflow and return once its author waits on the model, with the Gate-6 retest in flight. */
export async function startHeldPatch(
  { execution, model, runId, findingId, store }: Awaited<ReturnType<typeof patchRunWithLab>>,
  signal?: AbortSignal,
) {
  const outcome = execution.runPatchWorkflow(runId, findingId, undefined, signal).then(
    patch => ({ patch, error: null }),
    (error: unknown) => ({ patch: null, error }),
  )
  await Promise.race([model.asked, outcome])
  const retest = store.workerList(runId).find(w => w.phase === 'patch_trial')
  assert.equal(retest?.status, 'running', 'the Gate-6 retest assignment is claimed and in flight')
  return { outcome, retestId: retest.id }
}
