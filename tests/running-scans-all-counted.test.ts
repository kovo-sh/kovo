/**
 * Before a lab starts, and before Kovo or its sandbox restarts, the server says which runs are open and which of them can
 * still send a request: from all runs, however many newer ones there are. The dashboard's two lists (the newest runs, and the
 * newest one of each project) decide nothing. Only a server that surely does not run has no scans: a slow one, one that says it is
 * not well, and one that is silent while its container runs are asked. Hermetic: the real store, execution and RPC handler, the
 * CLI's own check over a fake Docker.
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
import { listActiveScans, resolveStackConfig } from '../packages/cli/src/stack.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { refuseWhileScanning } from '../packages/cli/src/active-scans.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { VM_ENGINE } from '../packages/cli/src/runtime/linux-vm-runtime.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { interruptedScans, sandboxUse } from '../packages/cli/src/sandbox-use.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { createContext } from '../packages/cli/src/util.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { encodePayload } from '../packages/cli/src/wire.mjs'
import { createActionContext } from '../src/server/app/action-context.ts'
import { projectsRpc } from '../src/server/app/rpc/projects.ts'
import { Execution } from '../src/server/execution.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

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
      ...{ requestId: randomUUID(), name, seeds: [origin] },
    }).id
  const scanned = projectOf('app-a', PLAIN)
  const starting = projectOf('app-b', 'http://127.0.0.1:9')
  type Run = ReturnType<typeof store.run>
  const run = (projectId: string, state: Pick<Run, 'status' | 'phase'>) => {
    const { id } = store.createRun({
      ...{ requestId: randomUUID(), projectId, goal: 'g' },
      ...{ capabilityTier: 2 as const, budgetUsd: 5, budgetRequests: 50, maxRpsPerOrigin: 10 },
      ...{ workerConcurrency: 1, workerMaxTurns: 5, approvedPersonaIds: [] },
    })
    placeRun(store, id, state)
    return id
  }
  /** Newer runs that have ended, so that the dashboard's lists do not hold an older one. */
  const buryUnder = (projectId: string) => {
    for (let i = 0; i < NEWER; i++) run(projectId, { status: 'complete', phase: 'complete' })
  }
  const queueRetest = (runId: string) =>
    store.makeWorker(store.run(runId), 'retest', undefined, 'retest', 'retest', {
      subject: { kind: 'finding', findingId: 'f-1' },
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
      placeWorker(kovo.store, retest.id, { status: state })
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
    placeWorker(kovo.store, retest.id, { status: 'complete' })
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

const WORDS = {
  ...{ verb: 'upgrade', doing: 'upgrading', does: 'Upgrading restarts Kovo', keeps: true },
}

/** What `kovo upgrade` and `kovo upgrade --back` say about the scans of this server before they change anything. */
function commandsAt(t: TestContext, workspace: () => unknown) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-open-runs-cli-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const url = 'http://127.0.0.1:8000'
  writeSession(home, { url, origin: url, token: 'a'.repeat(64) })
  const said = async (words: object, flags: object): Promise<string> => {
    const text = JSON.stringify(encodePayload({ result: workspace() }).t)
    const ctx = createContext({
      ...{ env: {}, homedir: home, platform: 'linux' },
      request: async () => ({ status: 200, headers: {}, text }),
    })
    const config = resolveStackConfig(ctx, home)
    return refuseWhileScanning(ctx, config, flags, { ...words, say: () => {} }).then(
      ({ active, kept }: { active: unknown[]; kept: { message: string }[] }) =>
        [`goes on, ${active.length} cut off.`, ...kept.map(({ message }) => message)].join(' '),
      (error: Error & { hint: string }) => `refused: ${error.message}. ${error.hint}`,
    )
  }
  return {
    upgrade: (flags = {}) => said(WORDS, flags),
    back: (flags = {}) => said({ ...WORDS, verb: 'go back', keeps: false }, flags),
  }
}

test('an upgrade keeps each scan that only waits for a person, as the next server finds it, and going back asks for --force', async t => {
  const kovo = server(t)
  const waits = {
    paused: ['investigation', 'runs resume ID'],
    budget_paused: ['investigation', 'runs inspect ID'],
    waiting: ['review', 'login --run ID'],
  } as const
  const ids = Object.entries(waits).map(([status, [phase, way]]) => {
    const id = kovo.run(kovo.scanned, { status: status as keyof typeof waits, phase })
    return { id, status, line: `${id} (${status}) with \`kovo ${way.replace('ID', id)}\`` }
  })
  const { upgrade, back } = commandsAt(t, kovo.workspace)
  const said = await upgrade()
  assert.match(said, /^goes on, 0 cut off\. Kovo keeps each scan that only waits/)
  for (const { line } of ids) assert.ok(said.includes(line), said)
  kovo.store.recover()
  for (const { id, status } of ids) assert.equal(kovo.store.run(id).status, status)

  const refused = await back()
  assert.match(
    refused,
    /^refused: Unfinished scan\(s\) — to go back all the same, .*--force\. 3 run/,
  )
  for (const { id } of ids) assert.ok(refused.includes(`without what ${id} did since`), refused)
  assert.match(await back({ force: true }), /^goes on, 3 cut off\.$/)
})

test('a scan that an older Kovo left as queued only waits too, and a state that nobody knows counts as work', async t => {
  let status = 'queued'
  const openRuns = () => [{ id: 'run-7', status, sendsRequests: false }]
  const { upgrade } = commandsAt(t, () => ({ projects: [], recentRuns: [], openRuns: openRuns() }))
  assert.match(await upgrade(), /^goes on, .*`kovo login --run run-7`/)
  status = 'dreaming'
  assert.match(await upgrade(), /^refused: Active scan/)
})

test('of two scans an upgrade names only the one at work, with the command that waits for it, and --force keeps the other', async t => {
  const kovo = server(t)
  const paused = kovo.run(kovo.scanned, { status: 'paused', phase: 'investigation' })
  const running = kovo.run(kovo.scanned, { status: 'running', phase: 'investigation' })
  const { upgrade } = commandsAt(t, kovo.workspace)
  const refused = await upgrade({ dir: '/k' })
  assert.match(
    refused,
    /^refused: Active scan\(s\) in progress .*--force, which interrupts them\. 1 run/,
  )
  assert.ok(
    refused.includes(`\`kovo wait ${running} --dir /k\``) && !refused.includes(paused),
    refused,
  )
  const forced = await upgrade({ force: true })
  assert.match(forced, /^goes on, 1 cut off\./)
  assert.ok(forced.includes(`kovo runs resume ${paused}`) && !forced.includes(running), forced)
})

test('the last work of a paused scan stops an upgrade until it has ended', async t => {
  const kovo = server(t)
  const id = kovo.run(kovo.scanned, { status: 'paused', phase: 'investigation' })
  const proof = Promise.withResolvers<void>()
  const task = kovo.execution.spawnRunTask(id, 'proof', () => proof.promise)
  const { upgrade } = commandsAt(t, kovo.workspace)
  const refused = await upgrade()
  proof.resolve()
  await task.promise
  await new Promise(resolve => setImmediate(resolve))
  assert.match(
    refused,
    /^refused: Active scan\(s\) in progress .* ends by itself: try again in a moment/,
  )
  assert.match(await upgrade(), /^goes on, 0 cut off\./)
})

test('an older server does not say whether a paused scan still works, so an upgrade asks for --force', async t => {
  const kovo = server(t)
  kovo.run(kovo.scanned, { status: 'paused', phase: 'investigation' })
  const { upgrade } = commandsAt(t, () => {
    const { openRuns: _unknown, ...rest } = kovo.workspace()
    return rest
  })
  assert.match(
    await upgrade(),
    /^refused: Active scan\(s\) .* does not say whether .* still has work/,
  )
  assert.match(await upgrade({ force: true }), /^goes on, 1 cut off\.$/)
})

const NO_ANSWER = (code: string) => () => {
  throw Object.assign(new Error(code), { code })
}
const says = (status: number, text: string) => () => ({ status, headers: {}, text })
/** `health`: what `/health` does; `lists`: the server still answers other questions; `runs`: Docker lists its container. */
type Server = { health: () => object; lists: boolean; runs: boolean; isOff?: true; engine?: string }
const SERVERS: Record<string, Server> = {
  'answers /health after 10 s': { health: NO_ANSWER('timed out'), lists: true, runs: true },
  'says that Docker is down': {
    ...{ health: says(503, '{"status":"degraded"}'), lists: true, runs: true },
  },
  'answers 503 without a word': { health: says(503, ''), lists: true, runs: true },
  'is silent while its container runs': {
    ...{ health: NO_ANSWER('ECONNREFUSED'), lists: false, runs: true },
  },
  'runs without a container that Docker lists': {
    ...{ health: NO_ANSWER('timed out'), lists: false, runs: false },
  },
  'hangs up': { health: NO_ANSWER('ECONNRESET'), lists: false, runs: false },
  'does not run': { health: NO_ANSWER('ECONNREFUSED'), lists: false, runs: false, isOff: true },
  // The machine forwards the port all the same.
  "does not run in Kovo's machine": {
    ...{
      health: NO_ANSWER('ECONNRESET'),
      lists: false,
      runs: false,
      isOff: true,
      engine: VM_ENGINE,
    },
  },
}

for (const [what, { health, lists, runs, isOff, engine = 'docker' }] of Object.entries(SERVERS))
  test(`a server that ${what}: no command ends a scan of it without a question`, async t => {
    const home = mkdtempSync(join(tmpdir(), 'kovo-open-runs-cli-'))
    t.after(() => rmSync(home, { recursive: true, force: true }))
    const url = 'http://127.0.0.1:8000'
    writeSession(home, { url, origin: url, token: 'a'.repeat(64) })
    const openRuns = [{ id: 'run-7', status: 'running' }]
    const workspace = { projects: [], recentRuns: [], openRuns }
    const list = says(200, JSON.stringify(encodePayload({ result: workspace }).t))
    const argv = (args: string[]) => ['docker', ...args]
    const ctx = createContext({
      ...{ env: {}, homedir: home, platform: 'linux' },
      request: async (at: string) => (at.endsWith('/health') || !lists ? health() : list()),
      runner: async (_command: string, args: string[]) => {
        const isKovoAsked = args.includes('label=com.docker.compose.service=kovo')
        // A container that runs beside a server that does not is one of the user's own project, called `kovo` too.
        const folder = runs ? home : '/home/me/kovo'
        const labels = {
          'com.docker.compose.project': 'kovo',
          'com.docker.compose.project.working_dir': folder,
        }
        const stdout = args.includes('inspect')
          ? JSON.stringify({ Name: '/kovo-kovo-1', Labels: labels })
          : isKovoAsked && (runs || isOff)
            ? 'f00d\n'
            : ''
        return { code: 0, stdout, stderr: '' }
      },
    })
    const publish = async () => ({ kind: 'ok' })
    const runtime = { kind: 'ready', engine, dockerHost: null, publish }
    ctx.stackRuntime = { ...runtime, dockerArgv: argv, composeArgv: argv }
    const upgrade = (flags = {}) =>
      refuseWhileScanning(ctx, resolveStackConfig(ctx, home), flags, { ...WORDS, say: () => {} })
    const kinds = [
      (await sandboxUse(ctx, home)).scans.kind,
      (await interruptedScans(ctx, home)).kind,
    ]
    if (isOff) {
      assert.deepEqual(await upgrade(), { checked: true, active: [], kept: [] })
      // The second one cannot ask Docker, which is what does not work there.
      assert.deepEqual(kinds, ['none', 'unknown'])
      return
    }
    assert.deepEqual(kinds, lists ? ['unfinished', 'unfinished'] : ['unknown', 'unknown'])
    const refusal = lists ? /^Active scan\(s\) in progress/ : /^Could not check for active scans \(/
    await assert.rejects(upgrade(), (error: Error & { hint: string }) => {
      assert.match(error.message, refusal)
      assert.match(
        error.hint,
        lists ? /run-7 \(running\)/ : /re-run with --force to upgrade anyway/,
      )
      return true
    })
    assert.equal((await upgrade({ force: true })).active.length, lists ? 1 : 0)
    // An address that is none says nothing about scans.
    await assert.rejects(upgrade({ url: 'nowhere' }), /Could not check for active scans/)
  })
