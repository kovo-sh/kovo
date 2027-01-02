/**
 * A source folder that cannot be read is a failure the run and its report name, never "no repository": real folders, the
 * real store, and the public entry points a scan goes through. Each case also shows the readable folder beside it.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, rmdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { extractStaticSdlRoutes } from '../src/server/discovery/providers/phase0/static-routes.ts'
import { enumerateWorkspaceFiles } from '../src/server/discovery/workspace-file-budget.ts'
import { buildV9LiveSeam } from '../src/server/engine/live-adapters.ts'
import { Execution } from '../src/server/execution.ts'
import { leastScanBudget } from '../src/server/orchestration/judging-money.ts'
import { runRunSession } from '../src/server/orchestration/run-session.ts'
import {
  listMountedRepos,
  measureProjectDiskBytes,
  projectReposDir,
} from '../src/server/remediation/github-repo-sync.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import type { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { makeStore, makeTempDir, setupApprovedRun } from './v4-tier-helpers.ts'

/** Takes every permission off `path` until the end of the block (the test's folder is removed right after it). */
function lock(path: string): Disposable {
  chmodSync(path, 0o000)
  return { [Symbol.dispose]: () => chmodSync(path, 0o700) }
}

function repoTree(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = makeTempDir(t, 'kovo-unreadable-source-')
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

async function approvedRun(t: TestContext) {
  const { storage } = makeStore(t)
  const { runId, projectId } = await setupApprovedRun(storage, { tier: 1 })
  t.after(() => disposeRunScope(runId))
  return { storage, runId, projectId, reposDir: projectReposDir(storage.directory, projectId) }
}

function executionOf(t: TestContext, storage: Store): Execution {
  const broker = new RequestBroker()
  broker.executeHttp = async () => {
    throw new Error('this test reaches no target')
  }
  const execution = new Execution(storage, { broker, backend: stubWorkerBackend() })
  t.after(() => execution.stop())
  return execution
}

const eventsOf = (storage: Store, runId: string, kind: string) =>
  storage.eventsAfter(runId, 0).filter(e => e.kind === kind)

describe(
  'an unreadable source folder',
  { skip: process.getuid?.() === 0 && 'root ignores file modes' },
  () => {
    test('the list of mounted repos throws for the project folder and for an owner folder; a missing one is empty', t => {
      const root = repoTree(t, { 'acme/app/a.ts': 'a\n', 'other/lib/b.ts': 'b\n' })
      assert.deepEqual(listMountedRepos(root), ['/repos/acme/app', '/repos/other/lib'])
      assert.deepEqual(listMountedRepos(join(root, 'missing')), [])
      {
        using _owner = lock(join(root, 'acme'))
        assert.throws(() => listMountedRepos(root), { code: 'EACCES' })
      }
      using _project = lock(root)
      assert.throws(() => listMountedRepos(root), { code: 'EACCES' })
      assert.throws(
        () => listMountedRepos(join(root, 'acme')),
        { code: 'EACCES' },
        'not even its entry',
      )
    })

    test('the disk quota check fails instead of counting 0 bytes', async t => {
      const root = repoTree(t, { 'acme/app/a.ts': 'x'.repeat(5000) })
      assert.ok((await measureProjectDiskBytes(root)) >= 5000)
      using _locked = lock(root)
      await assert.rejects(measureProjectDiskBytes(root), { code: 'EACCES' })
    })

    test('the least budget still keeps the money for judging', async t => {
      const { storage, projectId, reposDir } = await approvedRun(t)
      await seedEnabledModelProfile(storage, {
        name: 'm',
        model: 'vendor/m',
        prices: [1.25, 0.125, 10],
      })
      const readable = leastScanBudget(storage, projectId)
      assert.ok(readable)
      {
        using _locked = lock(reposDir)
        assert.deepEqual(leastScanBudget(storage, projectId), readable)
      }
      rmSync(reposDir, { recursive: true })
      const bare = leastScanBudget(storage, projectId)
      assert.ok(bare && bare.usd < readable.usd, 'no source, nothing to judge')
    })

    for (const locked of [false, true])
      test(`a session over ${locked ? 'an unreadable folder never opens, and says why' : 'a readable folder reads it'}`, async t => {
        const { storage, runId, reposDir } = await approvedRun(t)
        placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
        const deps = {
          ...{
            storage,
            broker: new RequestBroker(),
            personaAuth: new PersonaAuthManager(),
            profiles: [],
          },
          canaryBroker: new CanaryBroker({ storage }),
          ...{ signal: new AbortController().signal, maxDurationMs: 60_000, permitted: () => true },
        }
        using _locked = locked ? lock(reposDir) : null
        let mounted: readonly string[] | undefined
        const workers = storage.workerList(runId).length
        const session = runRunSession(composeRun(deps, storage.run(runId)), storage.run(runId), {
          kind: 'null',
          worker: { title: 'source', objective: 'open the seam' },
          prepare: (_graph, run) => run,
          drive: async session => {
            mounted = buildV9LiveSeam(session, { kind: 'disabled_no_llm' }).swarmRuntime
              ?.mountedRepos
          },
        })
        if (!locked) {
          await session
          assert.deepEqual(mounted, ['acme/app'])
          return
        }
        await assert.rejects(session, {
          name: 'RunIntakeRefusedError',
          code: 'source_unreadable',
          message: /could not read the project's source code \(EACCES\)/,
        })
        assert.equal(mounted, undefined, 'no turn was driven')
        assert.equal(storage.workerList(runId).length, workers, 'nothing was opened')
      })

    test('Phase 0 names the folder it could not read, and the run goes on', async t => {
      const { storage, runId, reposDir } = await approvedRun(t)
      const execution = executionOf(t, storage)
      const run = storage.run(runId)
      const task = {
        ...{ controller: new AbortController(), goalRevision: run.goalRevision },
        scopeRevision: run.scopeRevision,
      }
      using _locked = lock(reposDir)
      await execution.reconPlanner.prepareRunForV9(run, task)
      const [discovery] = eventsOf(storage, runId, 'phase0.discovery')
      const { staticWorkspace } = discovery!.detail as {
        staticWorkspace: { unreadable: object } | null
      }
      assert.deepEqual(staticWorkspace?.unreadable, { dir_EACCES: 1 })
    })

    test('a schema in a folder that cannot be read is counted as unread, and a missing folder declares nothing', t => {
      const root = repoTree(t, { 'acme/app/schema.graphql': 'type Query { me: String }\n' })
      const read = (dir: string) => {
        const { routes, unread } = extractStaticSdlRoutes(dir)
        return { routes: routes.length, unread }
      }
      const repos = join(root, 'acme')
      assert.deepEqual(read(repos), { routes: 1, unread: 0 })
      assert.deepEqual(read(join(root, 'missing')), { routes: 0, unread: 0 })
      for (const locked of [root, repos]) {
        using _locked = lock(locked)
        assert.deepEqual(read(repos), { routes: 0, unread: 1 }, locked)
      }
    })

    test('the time budget is not settled on "0 repos", and work that needs the source says why it stops', async t => {
      const { storage, runId, projectId, reposDir } = await approvedRun(t)
      const execution = executionOf(t, storage)
      {
        using _locked = lock(reposDir)
        assert.ok(execution.runMaxDurationMs({ id: runId }) > 0)
        assert.equal(eventsOf(storage, runId, 'run.wall_clock_budget').length, 0)
        assert.throws(
          () => execution.projectReposMount(projectId),
          /source folder could not be read \(EACCES\)/,
        )
      }
      execution.runMaxDurationMs({ id: runId })
      const [settled] = eventsOf(storage, runId, 'run.wall_clock_budget')
      assert.equal((settled!.detail as { mountedRepos: number }).mountedRepos, 1)
      assert.deepEqual(execution.projectReposMount(projectId), {
        reposDir,
        mountedRepos: ['/repos/acme/app'],
      })
    })

    test('a file the snapshot lists by content but cannot open is counted', t => {
      const root = repoTree(t, { 'acme/app/a.ts': 'a\n', 'acme/app/locked.ts': 'b\n' })
      const walk = () => {
        const { files, walkStats } = buildStaticWorkspaceSnapshot(root, {
          retainSource: () => false,
        })
        assert.ok(walkStats.kind === 'walked')
        return { files, unreadable: { ...walkStats.unreadable } }
      }
      assert.deepEqual(walk(), { files: ['acme/app/a.ts', 'acme/app/locked.ts'], unreadable: {} })
      using _locked = lock(join(root, 'acme/app/locked.ts'))
      assert.deepEqual(walk(), { files: ['acme/app/a.ts'], unreadable: { file_EACCES: 1 } })
    })
  },
)

test('a directory removed while the walk looks at it is counted, and its sibling is still walked', t => {
  const root = repoTree(t, { 'kept/a.ts': 'a\n' })
  mkdirSync(join(root, 'gone'))
  const walked = enumerateWorkspaceFiles(root, {
    maxEntries: 10,
    includeDir: name => {
      if (name === 'gone') rmdirSync(join(root, name))
      return true
    },
  })
  assert.deepEqual(
    walked.entries.map(e => e.rel),
    ['kept/a.ts'],
  )
  assert.deepEqual(walked.unreadable, { realpath_ENOENT: 1 })
})
