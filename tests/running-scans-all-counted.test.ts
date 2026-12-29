/**
 * Before a lab starts, and before Kovo or its sandbox restarts, the server says which runs are open and which of them can
 * still send a request: from all runs, however many newer ones there are. The dashboard's two lists (the newest runs, and the
 * newest one of each project) decide nothing. Hermetic: the real store, execution and RPC handler, the CLI's own check over
 * a fake Docker.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
// @ts-expect-error untyped zero-dependency CLI module
import { mayStartLab } from '../packages/cli/src/lab-shared-names.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { writeSession } from '../packages/cli/src/rpc.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { listActiveScans } from '../packages/cli/src/stack.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { createContext } from '../packages/cli/src/util.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { encodePayload } from '../packages/cli/src/wire.mjs'
import { createActionContext } from '../src/server/app/action-context.ts'
import { projectsRpc } from '../src/server/app/rpc/projects.ts'
import { Execution } from '../src/server/execution.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'

const PLAIN = 'http://api:3001'
/** More than the dashboard lists. */
const NEWER = 20

/** A Kovo server with the project `app-a`, which has the plain name `api`, and `app-b`, whose lab wants to start. */
function server(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-open-runs-'))
  const store = openPrimedStore(dir)
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(async () => {
    await execution.stop()
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const projectOf = (name: string, origin: string) =>
    store.createProject({
      ...{ requestId: randomUUID(), name, seeds: [origin], environment: 'local-lab' as const },
    }).id
  const scanned = projectOf('app-a', PLAIN)
  const starting = projectOf('app-b', 'http://127.0.0.1:9')
  type Run = ReturnType<typeof store.run>
  const run = (projectId: string, state: Pick<Run, 'status' | 'phase'>) => {
    const { id } = store.createRun({
      ...{ requestId: randomUUID(), projectId, goal: 'g', sourceMode: 'public' as const },
      ...{ capabilityTier: 2 as const, budgetUsd: 5, budgetRequests: 50, maxRpsPerOrigin: 10 },
      ...{ workerConcurrency: 1, workerMaxTurns: 5, approvedPersonaIds: [] },
    })
    store.updateRun(id, state)
    return id
  }
  /** Newer runs that have ended, so that the dashboard's lists do not hold an older one. */
  const buryUnder = (projectId: string) => {
    for (let i = 0; i < NEWER; i++) run(projectId, { status: 'complete', phase: 'complete' })
  }
  const queueRetest = (runId: string) =>
    store.makeWorker(store.run(runId), 'retest', undefined, 'retest', 'retest', {
      sourceOrigins: [PLAIN],
    })
  const ctx = createActionContext({ store: () => store, execution: () => execution })
  const workspace = () => projectsRpc.workspaceData(ctx)
  const rpc = async (name: string, data: unknown): Promise<unknown> => {
    if (name === 'workspaceData') return workspace()
    assert.equal(name, 'projectData')
    return projectsRpc.projectData(ctx, data as { projectId: string })
  }
  return { store, execution, scanned, starting, run, buryUnder, queueRetest, workspace, rpc }
}

type Fix = { text: string; command: string }
type StartCheck = { kind: 'free' } | { kind: 'refused'; reason: string; fixes: Fix[] }

/** Whether the CLI starts the lab of `app-b`, which has a container named `api`, while no other lab runs. */
function startLab(
  t: TestContext,
  projectId: string,
  rpc: (name: string, data: unknown) => Promise<unknown>,
): Promise<StartCheck> {
  const home = mkdtempSync(join(tmpdir(), 'kovo-open-runs-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  mkdirSync(join(home, 'labs'))
  /** Only Kovo's own server runs. */
  const docker = async (args: readonly string[]) => {
    assert.equal(args[0], 'ps')
    const isKovoAsked = args.includes('label=com.docker.compose.service=kovo')
    return { code: 0, stdout: isKovoAsked ? 'f00d\n' : '', stderr: '' }
  }
  const engine = { docker, compose: docker, kovoProject: 'kovo' }
  const cli = { now: () => 0, platform: 'linux' }
  const lab = { project: 'kovo-lab-app-b-1234abcd', projectId, model: { services: { api: {} } } }
  return mayStartLab(cli, engine, rpc, home, lab)
}

for (const where of ['its own project', 'another project'] as const)
  test(`an old scan that still runs behind ${NEWER} newer runs of ${where} keeps the lab from starting`, async t => {
    const kovo = server(t)
    const runId = kovo.run(kovo.scanned, { status: 'running', phase: 'investigation' })
    kovo.buryUnder(where === 'its own project' ? kovo.scanned : kovo.starting)
    // In the other case the project's newest run is newer too, so neither list has the scan.
    if (where === 'another project')
      kovo.run(kovo.scanned, { status: 'complete', phase: 'complete' })
    const check = await startLab(t, kovo.starting, kovo.rpc)
    assert.ok(check.kind === 'refused', JSON.stringify(check))
    assert.ok(check.reason.includes(PLAIN), check.reason)
    assert.deepEqual(
      check.fixes.map(f => f.command),
      [`kovo runs stop ${runId} --json`],
    )
  })

test('a paused scan sends nothing, so the lab starts', async t => {
  const kovo = server(t)
  for (const status of ['paused', 'budget_paused'] as const) {
    const id = kovo.run(kovo.scanned, { status, phase: 'investigation' })
    const open = kovo.workspace().openRuns.find(r => r.id === id)
    assert.deepEqual([open?.status, open?.sendsRequests], [status, false])
  }
  assert.deepEqual(await startLab(t, kovo.starting, kovo.rpc), { kind: 'free' })
})

for (const status of ['complete', 'paused'] as const)
  test(`a retest of a run that is ${status} counts, waiting or under way, until it has ended`, async t => {
    const kovo = server(t)
    const runId = kovo.run(kovo.scanned, {
      status,
      phase: status === 'complete' ? 'complete' : 'investigation',
    })
    kovo.buryUnder(kovo.scanned)
    const retest = kovo.queueRetest(runId)
    for (const state of ['queued', 'running'] as const) {
      kovo.store.updateWorker(retest.id, { status: state })
      const check = await startLab(t, kovo.starting, kovo.rpc)
      assert.ok(check.kind === 'refused', `${state}: ${JSON.stringify(check)}`)
      assert.ok(check.reason.includes(PLAIN), check.reason)
      // A run that has ended cannot be stopped: then the only way is to wait.
      const commands = status === 'complete' ? [] : [`kovo runs stop ${runId} --json`]
      assert.deepEqual(
        check.fixes.map(f => f.command),
        commands,
      )
    }
    kovo.store.updateWorker(retest.id, { status: 'complete' })
    assert.deepEqual(await startLab(t, kovo.starting, kovo.rpc), { kind: 'free' })
  })

test('work of a paused scan that has not ended yet counts until it has', async t => {
  const kovo = server(t)
  const runId = kovo.run(kovo.scanned, { status: 'paused', phase: 'investigation' })
  const proof = Promise.withResolvers<void>()
  const task = kovo.execution.spawnRunTask(runId, 'proof', () => proof.promise)
  const check = await startLab(t, kovo.starting, kovo.rpc)
  proof.resolve()
  await task.promise
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(check.kind, 'refused')
  assert.deepEqual(await startLab(t, kovo.starting, kovo.rpc), { kind: 'free' })
})

test('a server that does not say which scans run starts no lab', async t => {
  const kovo = server(t)
  const older = async (name: string, data: unknown) => {
    const { openRuns: _unknown, ...rest } = kovo.workspace()
    return name === 'workspaceData' ? rest : kovo.rpc(name, data)
  }
  const check = await startLab(t, kovo.starting, older)
  assert.ok(check.kind === 'refused')
  assert.match(check.reason, /does not say which scans run/)
  assert.deepEqual(
    check.fixes.map(f => f.command),
    ['kovo upgrade --json'],
  )
  const broken = await startLab(t, kovo.starting, () => Promise.reject(new Error('no answer')))
  assert.ok(broken.kind === 'refused')
  assert.match(broken.reason, /no answer/)
})

test('before a restart, the CLI counts every open run, however old', async t => {
  const kovo = server(t)
  const running = kovo.run(kovo.scanned, { status: 'running', phase: 'investigation' })
  const paused = kovo.run(kovo.scanned, { status: 'paused', phase: 'investigation' })
  const retested = kovo.run(kovo.scanned, { status: 'complete', phase: 'complete' })
  kovo.queueRetest(retested)
  kovo.buryUnder(kovo.scanned)
  const home = mkdtempSync(join(tmpdir(), 'kovo-open-runs-cli-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const url = 'http://127.0.0.1:8000'
  const token = 'a'.repeat(64)
  writeSession(home, { url, origin: url, token })
  const text = JSON.stringify(encodePayload({ result: kovo.workspace() }).t)
  const ctx = createContext({
    ...{ env: {}, homedir: home, platform: 'linux' },
    request: async () => ({ status: 200, headers: {}, text }),
  })
  const found = await listActiveScans(ctx, { url, origin: url }, token)
  assert.equal(found.checked, true, found.reason)
  assert.deepEqual(
    new Set(found.active.map((r: { id: string }) => r.id)),
    new Set([running, paused, retested]),
  )
})
