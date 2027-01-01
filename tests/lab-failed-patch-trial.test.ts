/**
 * What the lab serves after a patch trial that failed: the old app, answering again, or nothing.
 *
 * Real `Execution.runPatchWorkflow`, Verify Fix command and retest, `LabRunner`, broker, prove host, kernel and run store.
 * Scripted: the model's answer, the container program, and the target app in its containers. Nobody merges the patch, so
 * every Verify Fix here must read `reproduced`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type RequestListener } from 'node:http'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { OnWorker } from '../src/server/storage/assignment-machine.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

const runId = 'run-failed-patch-trial'
const SOURCE = 'src/rows.ts'
const UNPATCHED = 'export const where = (id: string) => `id = ${id}`\n'
const AUTHOR_REPLY = JSON.stringify({
  coverageInventory: [],
  fixBefore: '`id = ${id}`',
  fixAfter: "['id = ?', id]",
  codeLocations: [{ file: SOURCE, startLine: 1, endLine: 1 }],
  rationale: 'Bind the id.',
})
const PROOF = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  await kovo.control('baseline', () => kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.base)));
  await kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.trueArm));
  await kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.falseArm));
`

/** `up`: answers. `starting`: refuses, until its health page has been asked for once. `down`: stopped. */
type AppState = 'up' | 'starting' | 'down'

/** The container program: images remember the source they were built from, and the lab proxy dials the container it names. */
function scriptedContainers(t: TestContext) {
  const engine = bootedLabEngine(t)
  const images = new Map<string, { patched: boolean }>()
  const apps = new Map<string, { patched: boolean; state: AppState }>()
  let proxyDir = ''
  const refused: string[] = []
  const hooks = {
    /** Runs before the n-th image build (1: the boot). */
    onBuild: async (_n: number): Promise<void> => {},
    onStart: (): void => {},
  }
  let builds = 0
  /** The app behind the lab's origin: the one container the lab proxy dials. */
  const serving = () => apps.get(readFileSync(join(proxyDir, 'target'), 'utf8').split(':')[0] ?? '')
  const answer: RequestListener = (req, res) => {
    const app = serving()
    const url = new URL(req.url ?? '/', 'http://lab')
    if (app?.state !== 'up') {
      if (url.pathname !== '/health') refused.push(url.pathname)
      else if (app?.state === 'starting') app.state = 'up'
      return void req.socket.destroy()
    }
    if (url.pathname === '/health') return void res.writeHead(200).end('ok')
    const id = url.searchParams.get('id') ?? ''
    const equality = /(\d+)\s*=\s*(\d+)/.exec(id)
    const matches = app.patched ? id === '1' : !equality || equality[1] === equality[2]
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
  }
  const docker: DockerRunner = async (args, signal, role) => {
    const after = (flag: string) => args[args.indexOf(flag) + 1] ?? ''
    if (args.includes('build')) {
      await hooks.onBuild(++builds)
      const source = readFileSync(join(args.at(-1) ?? '', SOURCE), 'utf8')
      images.set(after('-t'), { patched: source !== UNPATCHED })
      return ''
    }
    if (args[0] === 'run' && args.includes('dev.kovo.role=proxy')) {
      const mount = args.find(arg => arg.startsWith('type=bind,source=')) ?? ''
      proxyDir = mount.slice('type=bind,source='.length, mount.indexOf(',target='))
      for (const file of ['proxy.sock', 'fork.sock']) {
        const proxy = createServer(answer)
        await new Promise<void>(up => proxy.listen(join(proxyDir, file), up))
        t.after(() => {
          proxy.close()
          proxy.closeAllConnections()
        })
      }
      return engine.docker(
        args.filter(arg => arg !== 'dev.kovo.role=proxy'),
        signal,
        role,
      )
    }
    const image = args[0] === 'run' ? args.map(arg => images.get(arg)).find(Boolean) : undefined
    if (image && args.includes('--name')) apps.set(after('--name'), { ...image, state: 'up' })
    const app = apps.get(args.at(-1) ?? '')
    if (app && args[0] === 'stop') app.state = 'down'
    if (app && args[0] === 'start') {
      hooks.onStart()
      app.state = 'starting'
    }
    if (app && args[1] === 'rm') apps.delete(args.at(-1) ?? '')
    return engine.docker(args, signal, role)
  }
  return { docker, listSqliteFiles: engine.listSqliteFiles, serving, refused, hooks }
}

/** A chat model that always proposes the same patch. */
async function patchModel(t: TestContext): Promise<string> {
  const { origin } = await listenDisposable(t, (request, response) => {
    request.resume()
    const chunk = (delta: object, finish_reason: string | null) =>
      `data: ${JSON.stringify({
        ...{ id: 'c1', object: 'chat.completion.chunk' },
        choices: [{ index: 0, delta, finish_reason }],
      })}\n\n`
    response.writeHead(200, { 'content-type': 'text/event-stream' })
    response.write(chunk({ role: 'assistant', content: AUTHOR_REPLY }, null))
    response.end(`${chunk({}, 'stop')}data: [DONE]\n\n`)
  })
  return `${origin}/v1`
}

/** A finished run with its lab up (the app keeps its database in a volume) and one confirmed, provable finding. */
async function confirmedOnLab(t: TestContext) {
  const workspace = mkdtempSync('/tmp/ksp-') // short: the proxy's socket paths must fit under it
  const env = withEnv({
    ...{ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' },
    ...{ KOVO_TMPDIR: workspace, TMPDIR: workspace },
  })
  const containers = scriptedContainers(t)
  const closeStore: (() => void)[] = []
  const labConfig = {
    ...{ enabled: true, image: 'node:24-bookworm-slim', startCommand: 'node server.js' },
    ...{ internalPort: 8080, healthPath: '/health', seedRecipe: 'seed-recipe.json' },
    env: { DATABASE_URL: 'sqlite:///app/data/app.db' },
  }
  const stored = realRunStore(fn => void closeStore.push(fn), {
    runs: [
      {
        ...{ id: runId, status: 'complete', phase: 'complete' },
        ...{ capabilityTier: 2 as const, budgetUsd: 5, maxRpsPerOrigin: 1000 },
      },
    ],
    project: { environment: 'local-lab', labConfig },
  })
  const { store, projectId } = stored
  const runner = new LabRunner({
    ...{ docker: containers.docker, listSqliteFiles: containers.listSqliteFiles },
    stateDir: join(workspace, 'state'),
  })
  const broker = new SealedRunBroker()
  const execution = new Execution(store, { labRunner: runner, broker })
  t.after(async () => {
    await execution.stop()
    for (const close of closeStore) close()
    env[Symbol.dispose]()
    rmSync(workspace, { recursive: true, force: true })
  })
  const repoDir = join(projectReposDir(store.directory, projectId), 'acme', 'api')
  mkdirSync(join(repoDir, 'src'), { recursive: true })
  writeFileSync(join(repoDir, SOURCE), UNPATCHED)
  await saveModelProfile(
    {
      ...{ name: 'loopback', endpoint: await patchModel(t), model: 'patch-author-fixture' },
      ...{ protocol: 'chat-completions', key: 'fixture-provider-key-0001', priority: 100 },
      ...{ enabled: true, contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'off' },
      ...{ roleAffinity: 'any', inputCostPerMtok: 0, cachedInputCostPerMtok: 0 },
      outputCostPerMtok: 0,
    },
    store,
    { skipConnectionCheck: true },
  )
  const { origin } = await runner.startLabTarget({
    ...{ runId, environment: 'local-lab', repoDir, labConfig, storage: store, projectId },
  })
  const asset = {
    ...{ id: 'asset-lab', origin, source: 'lab', thirdParty: false, includeSubdomains: false },
    sourceEvidenceId: '',
  }
  store.updateRun(runId, { candidates: [asset], approved: [asset.id] })
  const run = store.run(runId)
  const author = store.makeWorker(run, 'investigation', asset, 'Author', 'Author the spec')
  store.sendWorker(author.id, OnWorker.Cancel())
  assert.equal(store.worker(author.id)?.status, 'canceled')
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
    run,
    author,
    findingId,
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
    run,
    asset.id,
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

  /** The operator presses Verify Fix; `settled` is its verdict. */
  const verifyFix = () => {
    const settled = Promise.withResolvers<string>()
    const off = store.onRunEvent(runId, () => {
      const [retest] = store.runDetail(runId).retestRuns
      if (retest) settled.resolve(retest.verdict)
    })
    t.after(off)
    store.command({ requestId: randomUUID(), runId, action: 'retest_finding', findingId })
    execution.wake()
    return settled.promise
  }
  /**
   * The patch workflow runs, and Verify Fix is pressed while the patched image is being built. It is pressed from here, as
   * the page does: a call made inside the trial would inherit the trial's own hold on the lab.
   */
  const patchWithVerifyFixQueued = async (build: () => void) => {
    const building = Promise.withResolvers<void>()
    const queued = Promise.withResolvers<void>()
    containers.hooks.onBuild = async n => {
      if (n !== 2) return
      building.resolve()
      await queued.promise
      build()
    }
    const patching = execution.runPatchWorkflow(runId, findingId)
    await Promise.race([building.promise, patching])
    const waiting = Promise.withResolvers<void>()
    t.after(
      store.onRunEvent(runId, event => {
        if (event.kind === 'verify_fix.retest_waiting_on_patch_trial') waiting.resolve()
      }),
    )
    const verdict = verifyFix()
    await waiting.promise
    queued.resolve()
    return { patch: await patching, verdict: await verdict }
  }
  return { ...stored, containers, runner, execution, findingId, patchWithVerifyFixQueued }
}

test('a patch that builds is tried, rolled back, and Verify Fix still reproduces', async t => {
  const { patchWithVerifyFixQueued, containers } = await confirmedOnLab(t)
  const { patch, verdict } = await patchWithVerifyFixQueued(() => {})
  assert.equal(patch.dynamicRetestVerdict, 'fixed', patch.reviewNotes ?? '')
  assert.deepEqual({ verdict, refused: containers.refused }, { verdict: 'reproduced', refused: [] })
})

test('after a patch that does not build, Verify Fix waits until the old app answers again', async t => {
  const { patchWithVerifyFixQueued, containers } = await confirmedOnLab(t)
  const { patch, verdict } = await patchWithVerifyFixQueued(() => {
    throw new Error('the patched image does not build')
  })
  assert.match(patch.reviewNotes ?? '', /the patched image does not build/)
  assert.deepEqual({ verdict, refused: containers.refused }, { verdict: 'reproduced', refused: [] })
})

test('a lab whose old app could not be started again is not listed as running', async t => {
  const { execution, findingId, containers, runner } = await confirmedOnLab(t)
  containers.hooks.onBuild = async () => {
    throw new Error('the patched image does not build')
  }
  containers.hooks.onStart = () => {
    throw new Error('the container does not start')
  }
  const patch = await execution.runPatchWorkflow(runId, findingId)
  assert.match(patch.reviewNotes ?? '', /the container does not start/)
  const lab = runner.getTarget(runId) === undefined ? 'not listed' : containers.serving()?.state
  assert.notEqual(lab, 'down', 'the lab is listed as running, and its app is stopped')
})

test('when an event write fails after the swap, the patched app does not stay up', async t => {
  const { patchWithVerifyFixQueued, containers, store, refuseEvents } = await confirmedOnLab(t)
  const count = refuseEvents('lab.patch_rebuild.volume_cloned')
  let refusals = 0
  const { patch, verdict } = await patchWithVerifyFixQueued(() => {
    const { onBuild } = containers.hooks
    // The database takes events again as soon as a rollback builds the old source.
    containers.hooks.onBuild = async n => {
      refusals = count()
      store.client.exec('DROP TRIGGER test_refuse_events')
      await onBuild(n)
    }
  })
  assert.equal(refusals || count(), 1, 'one event write failed')
  assert.match(patch.reviewNotes ?? '', /refuses this event|Failed query/)
  assert.deepEqual(
    { verdict, serving: containers.serving() },
    { verdict: 'reproduced', serving: { patched: false, state: 'up' } },
  )
})
