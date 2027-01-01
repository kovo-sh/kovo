/**
 * A run exists, a retest or verification starts, and a test account is checked only for an app on this computer or in a local
 * lab; a run also needs readable source before it is created. Real store, commands, RPC handlers and execution (<5s); only the
 * work behind each gate is counted instead of done.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { newRun, projectAsset } from '../src/domain.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { checkGrant, type CheckScope } from '../src/server/boundary/auth/persona-check-ask.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { Store } from '../src/server/store.ts'
import { testPersonaAuth } from '../src/server/worker-session-reader.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'

const LAB = 'http://127.0.0.1:9'
const OUTSIDE = ['https://app-a.example', 'http://10.0.0.5:8080']
const REFUSED = /only an app on this computer or in a local lab, not /

function openStore(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w1a-gates-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, store }
}

const projectOn = (store: Store, origin: string): string =>
  store.createProject({
    ...{ requestId: randomUUID(), name: 'App A', seeds: [origin] },
    environment: origin.startsWith('https:') ? 'public' : 'local-lab',
  }).id

// --- Creating a run ---

async function creation(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const { dir, store } = openStore(t)
  await seedEnabledModelProfile(store)
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(() => execution.stop())
  const ctx = createActionContext({ store: () => store, execution: () => execution })
  const create = (projectId: string) =>
    runsRpc.createRun(ctx, newRun.parse({ requestId: randomUUID(), projectId, goal: 'g' }))
  const runs = () => store.client.prepare('SELECT count(*) AS n FROM runs').get()!.n
  return { dir, store, create, runs }
}

test('a draft project without source is kept, but no run of it is created until its source is readable', async t => {
  const { dir, store, create, runs } = await creation(t)
  const projectId = projectOn(store, LAB)
  await assert.rejects(create(projectId), { code: 'source_missing' })

  const repo = join(projectReposDir(dir, projectId), 'acme', 'app')
  mkdirSync(join(repo, '.git'), { recursive: true })
  await assert.rejects(create(projectId), { code: 'source_missing' })
  // root lists any directory, so the unreadable case needs an ordinary user.
  if (process.getuid?.() !== 0) {
    chmodSync(repo, 0o000)
    await assert.rejects(create(projectId), { code: 'source_unreadable' })
    chmodSync(repo, 0o700)
  }
  assert.equal(runs(), 0)
  assert.equal(store.project(projectId).name, 'App A')

  mountSourceRepo(dir, projectId)
  const { id, reviewError } = await create(projectId)
  assert.equal(reviewError, null)
  assert.equal(store.run(id).phase, 'review')
  assert.equal(runs(), 1)
})

test('no run is created while any seed of the project is outside the local labs', async t => {
  const { dir, store, create, runs } = await creation(t)
  for (const outside of OUTSIDE) {
    const projectId = projectOn(store, LAB)
    mountSourceRepo(dir, projectId)
    // As an older Kovo stored it: today's project form refuses such a mix.
    store.client
      .prepare('UPDATE projects SET seeds = ? WHERE id = ?')
      .run(JSON.stringify([LAB, outside]), projectId)
    await assert.rejects(create(projectId), { code: 'target_not_local_lab', message: REFUSED })
  }
  assert.equal(runs(), 0)
})

test('no run is created while the project has no seed, even if its default scope still approves a host', async t => {
  const { dir, store, create, runs } = await creation(t)
  const projectId = projectOn(store, LAB)
  mountSourceRepo(dir, projectId)
  const added = { requestId: randomUUID(), projectId, origin: 'http://127.0.0.1:10' }
  store.addProjectAsset(
    projectAsset.parse({ ...added, source: 'Added by hand', thirdParty: false }),
  )
  const seed = store.client
    .prepare('SELECT id FROM project_assets WHERE project_id = ? AND origin = ?')
    .get(projectId, LAB)
  store.projectsRepo.deleteProjectAsset({
    requestId: randomUUID(),
    projectId,
    assetId: String(seed!.id),
  })
  const { seeds, defaultScope } = store.project(projectId)
  assert.deepEqual([seeds, defaultScope], [[], ['http://127.0.0.1:10']])
  await assert.rejects(create(projectId), {
    name: 'RunIntakeRefusedError',
    code: 'target_missing',
    message: /has no address to scan/,
  })
  assert.equal(runs(), 0)
})

test('no run is created while the default scope approves a host outside the local labs', async t => {
  const { dir, store, create, runs } = await creation(t)
  for (const outside of OUTSIDE) {
    const projectId = projectOn(store, LAB)
    mountSourceRepo(dir, projectId)
    store.client
      .prepare('UPDATE projects SET default_scope = ? WHERE id = ?')
      .run(JSON.stringify([LAB, outside]), projectId)
    await assert.rejects(create(projectId), { code: 'target_not_local_lab', message: REFUSED })
  }
  assert.equal(runs(), 0)
})

// --- Retests and verifications of a run that is already there ---

/** A run approved on `origin`, without source, as an older Kovo can have left it. */
function oldRun(t: TestContext, origin: string) {
  const { store } = openStore(t)
  const projectId = projectOn(store, LAB)
  const { id: runId } = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId, goal: 'g' }),
  )
  const asset = { id: randomUUID(), origin, source: 'Project seed', thirdParty: false }
  store.updateRun(runId, { candidates: [asset], approved: [asset.id] })
  return { store, runId, asset }
}

/** The execution over the store, which counts the retests and verifications it starts. */
function counted(t: TestContext, store: Store) {
  const started: string[] = []
  const execution = new Execution(store, { deterministicOnly: true })
  execution.verifier.runRetestJob = async job => {
    started.push('retest')
    placeWorker(store, job.assignment.id, { status: 'complete' })
  }
  execution.driveVerification = () => void started.push('verification')
  t.after(() => execution.stop())
  return { execution, started }
}

test('Verify Fix queues a retest only for a run whose approved hosts are all in a lab', t => {
  for (const origin of [LAB, ...OUTSIDE]) {
    const { store, runId, asset } = oldRun(t, origin)
    const run = store.run(runId)
    const author = store.makeWorker(run, 'investigation', asset, 'Author', 'Author')
    const findingId = randomUUID()
    const request = { origin, method: 'GET' as const, pathAndQuery: '/a', followRedirects: false }
    const finding = {
      ...{ id: findingId, origin, title: 'Cross-tenant read', cwe: 'CWE-639' },
      ...{ category: 'broken-access-control' as const, severity: 'high' as const },
      ...{ severityRationale: 's', impact: 'i', remediation: 'r', recheckInstructions: 'c' },
    }
    const spec = store.createReplaySpec(
      run,
      author,
      findingId,
      {
        ...finding,
        ...{ kind: 'http_chain', spaCatchallControl: false },
        steps: [
          { id: 'c1', role: 'control', description: 'C', request },
          { id: 'p1', role: 'probe', description: 'P', request },
        ],
        assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
      } as unknown as Parameters<Store['createReplaySpec']>[3],
      [origin],
    )
    store.upsertChainFinding(
      run,
      asset.id,
      { ...finding, status: 'pending' } as unknown as Parameters<Store['upsertChainFinding']>[2],
      spec.id,
      [origin],
    )
    // How it was confirmed is not under test.
    store.client.prepare("UPDATE findings SET status = 'confirmed' WHERE run_id = ?").run(runId)
    const retest = () =>
      store.command({ requestId: randomUUID(), runId, action: 'retest_finding', findingId })
    const queued = () => store.workerList(runId).filter(w => w.phase === 'retest').length
    if (origin === LAB) {
      retest()
      assert.equal(queued(), 1)
    } else {
      assert.throws(retest, REFUSED)
      assert.equal(queued(), 0, origin)
    }
  }
})

test('a queued retest outside the labs fails unsent and leaves its finished run as it was; a lab one starts', async t => {
  for (const origin of [LAB, ...OUTSIDE]) {
    const { store, runId, asset } = oldRun(t, origin)
    placeRun(store, runId, { status: 'complete', phase: 'complete' })
    const { id } = store.makeWorker(store.run(runId), 'retest', asset, 'Retest', 'Retest', {
      sourceOrigins: [origin],
    })
    const { execution, started } = counted(t, store)
    execution.wake()
    for (let turn = 0; execution.active.has(id); turn++) {
      assert.ok(turn < 400, 'the retest never ended')
      await new Promise(resolve => setTimeout(resolve, 5))
    }
    assert.equal(store.run(runId).status, 'complete')
    if (origin === LAB) {
      assert.deepEqual(started, ['retest'])
      continue
    }
    assert.deepEqual(started, [], origin)
    assert.equal(store.worker(id).status, 'failed')
    assert.match(store.worker(id).outcome ?? '', REFUSED)
    assert.deepEqual(store.runsWithPendingRetests(), [], 'no later wake tries it again')
    const failed = store.eventsAfter(runId, 0).find(e => e.kind === 'retest.failed')
    assert.deepEqual(failed?.detail, { assignmentId: id, code: 'target_not_local_lab' })
  }
})

test('a verification goes on only in a lab, and needs no source for it', t => {
  for (const origin of [LAB, ...OUTSIDE]) {
    const { store, runId } = oldRun(t, origin)
    placeRun(store, runId, { status: 'running', phase: 'verification' })
    const { execution, started } = counted(t, store)
    execution.wake()
    const isLab = origin === LAB
    assert.deepEqual(started, isLab ? ['verification'] : [], origin)
    assert.equal(store.run(runId).status, isLab ? 'running' : 'failed')
  }
})

// --- The sign-in check of a test account ---

test('a test account outside the labs is refused before a sign-in or a request; a lab one is checked', async t => {
  for (const origin of [LAB, 'https://app-a.example']) {
    for (const authKind of ['bearer', 'login'] as const) {
      const { store } = openStore(t)
      const projectId = projectOn(store, origin)
      const { id: personaId } = createProjectPersona(store, {
        ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member', authKind },
        ...{ secret: 'token-ada-11111111', originAllowlist: [origin], canaryMarkers: [] },
        ...(authKind === 'login'
          ? { loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' } }
          : {}),
      })
      let sent = 0
      const broker = new RequestBroker({
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
        transport: async () => {
          sent += 1
          return { status: 401, headers: {}, body: '' }
        },
      })
      t.after(() => broker.closeTransport())
      const manager = new PersonaAuthManager({
        launchBrowser: async () => {
          sent += 1
          throw new Error('no browser here')
        },
        resolveHost: async () => ['127.0.0.1'],
      })
      const check = () => testPersonaAuth(store, broker, { projectId, personaId }, manager)
      const resolved = resolveRunPersonas(store, projectId, [personaId])
      const scope = {
        ...{ project: store.project(projectId), resolved, persona: resolved.get('ada')! },
        origin: requireCanonicalOrigin(origin),
      } as unknown as CheckScope
      if (origin === LAB) {
        assert.equal(checkGrant(scope).allowLocalLab, true)
        await check().catch(() => undefined) // this app accepts nobody; only that it was asked counts
        assert.ok(sent > 0, authKind)
        continue
      }
      assert.throws(() => checkGrant(scope), REFUSED)
      const { outcome, authHint } = await check()
      assert.equal(outcome, 'refused')
      assert.match(authHint, REFUSED)
      assert.equal(sent, 0, authKind)
    }
  }
})
