/**
 * No scan, sign-in, verification or retest starts while an address of the project can lead to another app's lab: Kovo is on
 * the network of every lab, and inside Kovo a plain name such as `api` leads to whichever container Docker picks. The
 * server asks Docker itself, for every caller, and starts nothing when Docker does not answer. Hermetic: the real store,
 * run commands and execution over a fake Docker.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { createActionContext } from '../src/server/app/action-context.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { registerLabVendorRoutes } from '../src/server/boundary/custody/lab-vendor-routes.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Execution } from '../src/server/execution.ts'
import { err, ok, type Result } from '../src/server/core/fx/result.ts'
import { requireOwnAddresses } from '../src/server/orchestration/run-own-addresses.ts'
import type { EngineArgvFailure } from '../src/server/runtime/lab/engine-argv-exit-error.ts'
import type { ServerPlace } from '../src/server/runtime/lab/lab-shared-names.ts'
import type { Assignment } from '../src/server/store.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { storeLegacyLabScope } from './helpers/legacy-lab-scope.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

const KOVO = 'f00df00df00d'
const PLAIN = 'http://api:3001'
/** A lab as `kovo lab boot` names it: by its app's name and folder. */
const labOf = (folder: string) => {
  const hash = createHash('sha256').update(folder).digest('hex').slice(0, 8)
  const own = `${folder.split('/').at(-1)}-${hash}`
  return { folder, project: `kovo-lab-${own}`, own }
}
const MINE = labOf('/work/app-a')
const OTHER = labOf('/work/app-b')
const OWN_API = `http://${MINE.own}-api:3001`

/** What Docker's CLI answers when it exits 1 and says `stderr`. */
const refused = (stderr: string) =>
  err({
    ...({ kind: 'exited', code: 1, stderr } as const),
    message: `Docker command failed (container): ${stderr}`,
  })

/** Docker with these running labs, each with an `api`. Kovo is on their networks, and not on the one of `unjoined`. */
function docker(running: Set<typeof MINE>, unjoined = new Set<typeof MINE>()) {
  const asked: string[] = []
  const state = { asked, broken: null as string | null }
  const answer = async (argv: readonly string[]): Promise<Result<string, EngineArgvFailure>> => {
    asked.push(argv.slice(0, 2).join(' '))
    if (state.broken !== null) return refused(state.broken)
    if (argv[0] === 'ps')
      return ok(
        [...running].map(lab => `${lab.own} ${lab.project}\n`).join('') + '0123 some-other-app\n',
      )
    assert.deepEqual(argv.slice(0, 2), ['container', 'inspect'])
    const networks = (labs: (typeof MINE)[]) =>
      Object.fromEntries(
        labs.map(lab => [
          `${lab.project}_default`,
          { Aliases: ['api', `${lab.own}-api`], DNSNames: null },
        ]),
      )
    const rows = argv
      .slice(4)
      .map(id => {
        if (id === KOVO)
          return {
            hostname: KOVO,
            labels: {},
            networks: networks([...running].filter(l => !unjoined.has(l))),
          }
        const lab = [...running].find(l => l.own === id)
        assert.ok(lab, `No such container: ${id}`)
        const labels = {
          'com.docker.compose.project': lab.project,
          'com.docker.compose.project.working_dir': lab.folder,
        }
        return { hostname: id, labels, networks: networks([lab]) }
      })
      .map(row => `${JSON.stringify(row)}\n`)
      .join('')
    return ok(rows)
  }
  const place: ServerPlace = { kind: 'container', id: KOVO, docker: answer }
  return Object.assign(state, { place })
}

/** A Kovo server with one project that has `origin`, and a run of it that waits for its approval. */
async function server(
  t: TestContext,
  origin: string,
  place: ServerPlace,
  {
    linked = true,
    environment = 'local-lab' as 'local-lab' | 'public',
    /** An address of the project that the run does not test, but its account signs in at. */
    signInAt = [] as string[],
    /** The vendor hosts that the project's own lab fakes. */
    faked = [] as string[],
  } = {},
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shared-name-'))
  const store = openPrimedStore(dir)
  // The server resumes no scan without a model. This one is never asked.
  await seedEnabledModelProfile(store)
  /** What sent requests, in order. */
  const sent: string[] = []
  const personaAuth = new PersonaAuthManager()
  personaAuth.startRunRefreshers = async () => {
    sent.push('sign-in')
    return []
  }
  const options = { deterministicOnly: true, personaAuth, serverPlace: place }
  const execution = new Execution(store, options)
  execution.reconPlanner.prepareRunForV9 = async run => {
    sent.push('scan')
    // Under way until the run ends: the session's own work is no part of this.
    store.setStatus(store.run(run.id), 'stopped')
    throw new Error('ended by the test')
  }
  const done = ({ id }: Assignment, what: string) => {
    sent.push(what)
    placeWorker(store, id, { status: 'complete' })
  }
  execution.verifier.runRetestJob = async job => done(job.assignment, 'retest')
  execution.verifier.verifyBaselineJob = async job => done(job.assignment, 'verification')
  t.after(async () => {
    await execution.stop()
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const seeds = [origin, ...signInAt.filter(at => !faked.includes(new URL(at).hostname))]
  const project = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds },
  })
  mountSourceRepo(dir, project.id)
  for (const at of signInAt) storeLegacyLabScope(store, project.id, at)
  if (linked) {
    mkdirSync(join(dir, 'lab-ext', MINE.project), { recursive: true })
    mkdirSync(join(dir, 'lab-ext', 'by-project'))
    symlinkSync(join('..', MINE.project), join(dir, 'lab-ext', 'by-project', project.id))
  }
  if (faked.length > 0)
    registerLabVendorRoutes(store, {
      ...{ requestId: randomUUID(), projectId: project.id, listedHosts: [], dataStores: [] },
      routes: {
        ...{ kind: 'gate', proxy: { host: '10.1.0.9', port: 8080 }, caPem: null },
        hosts: faked.map(host => ({ host, vendor: 'vendor-a', label: 'Vendor A' })),
      },
    })
  const account = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId: project.id, handle: 'alice', roleLabel: 'member' },
    ...{
      originAllowlist: [origin, ...signInAt],
      authKind: 'login',
      canaryMarkers: [],
      secret: 'Password!42x',
    },
    loginConfig: {
      ...{ adapter: 'browser_session', email: 'alice@app-a.example', loginUrl: `${origin}/login` },
    },
  })
  const { id: runId } = store.createRun({
    ...{
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Shared name',
    },
    ...{ capabilityTier: 2 as const, budgetUsd: 5, budgetRequests: 50, maxRpsPerOrigin: 10 },
    ...{ workerConcurrency: 1, workerMaxTurns: 5, approvedPersonaIds: [account.id] },
  })
  store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  const asset = store.run(runId).candidates[0]!
  const approval = {
    requestId: randomUUID(),
    runId,
    expectedScopeRevision: 0,
    consent: true as const,
  }
  /** Approves the run in the store alone, as a caller in the server does, and wakes the execution. */
  const approve = () => {
    store.command({
      ...approval,
      action: 'scope',
      assetIds: [asset.id],
      capabilityTier: 2,
      approvedPersonaIds: [account.id],
    })
    execution.wake()
  }
  const ctx = createActionContext({ store: () => store, execution: () => execution })
  const command = (data: object) =>
    runsRpc.commandRun(ctx, { requestId: randomUUID(), runId, ...data } as Parameters<
      typeof runsRpc.commandRun
    >[1])
  /** All that the server started has ended. */
  const settled = async () => {
    const busy = () => ({
      workers: [...execution.active.keys()],
      sessions: [...execution.threatModeling.keys()],
      signIns: [...execution.runAuthInFlight.keys()],
    })
    await new Promise(resolve => setImmediate(resolve))
    for (let turn = 0; Object.values(busy()).some(keys => keys.length > 0); turn++) {
      assert.ok(turn < 400, `still under way: ${JSON.stringify(busy())}`)
      await new Promise(resolve => setTimeout(resolve, 5))
    }
  }
  const events = (kind: string) => store.eventsAfter(runId, 0, 10_000).filter(e => e.kind === kind)
  /** A worker of the run as a finding's retest or verification queues it. */
  const queue = (phase: 'retest' | 'verification'): Assignment =>
    phase === 'retest'
      ? store.makeWorker(store.run(runId), phase, asset, phase, phase, {
          subject: { kind: 'finding', findingId: 'f-1' },
          sourceOrigins: [origin],
        })
      : store.makeWorker(store.run(runId), phase, asset, phase, phase, { sourceOrigins: [origin] })
  return {
    store,
    execution,
    runId,
    sent,
    approve,
    command,
    settled,
    events,
    queue,
  }
}

/** The whole refusal: which address, which lab, and both ways out with what each one costs. */
const REFUSAL =
  `Not started: ${PLAIN} can lead to the wrong app, because the lab of ${OTHER.folder} has a container named api. ` +
  'Take that address out of the project and run `kovo lab boot --force` for this app, which gives the container an ' +
  "address of its own. Or stop the other lab, which deletes that lab's data: " +
  `\`kovo lab down --repo ${OTHER.folder} --json\``

for (const [state, running, linked] of [
  ['both labs run', [MINE, OTHER], true],
  ["the app's own lab is stopped", [OTHER], true],
  ["the app's own lab was deleted", [OTHER], false],
] as const)
  test(`a start through the server is refused while another lab has the plain name: ${state}`, async t => {
    const fake = docker(new Set(running))
    const kovo = await server(t, PLAIN, fake.place, { linked })
    kovo.approve()
    await kovo.settled()
    assert.deepEqual([...kovo.sent], [], 'neither a sign-in nor a scan request went out')
    assert.equal(kovo.store.run(kovo.runId).status, 'paused')
    assert.deepEqual(
      kovo.events('lab.address_refused').map(e => e.message),
      [REFUSAL],
    )
    assert.deepEqual(kovo.events('threat_model.failed'), [])
  })

test('the caller of the server gets the refusal, and the scan starts once the other lab is stopped', async t => {
  const running = new Set([MINE, OTHER])
  const kovo = await server(t, PLAIN, docker(running).place)
  kovo.approve()
  await kovo.settled()
  await assert.rejects(kovo.command({ action: 'raise_budget', budgetUsd: 6, resume: true }), {
    message: REFUSAL,
  })
  await kovo.settled()
  assert.deepEqual([...kovo.sent], [])
  assert.equal(kovo.store.run(kovo.runId).status, 'paused')

  running.delete(OTHER)
  await kovo.command({ action: 'raise_budget', budgetUsd: 7, resume: true })
  await kovo.settled()
  assert.deepEqual([...kovo.sent], ['sign-in', 'scan'])
})

test('a lab that Kovo is not on takes no name, so the scan starts', async t => {
  const fake = docker(new Set([MINE, OTHER]), new Set([OTHER]))
  const kovo = await server(t, PLAIN, fake.place)
  kovo.approve()
  await kovo.settled()
  assert.ok(kovo.sent.includes('scan'), String(kovo.sent))
})

test('nothing starts while Docker does not say whose the name is', async t => {
  const fake = docker(new Set([MINE]))
  fake.broken = 'Cannot connect to the Docker daemon'
  const kovo = await server(t, PLAIN, fake.place)
  kovo.approve()
  await kovo.settled()
  assert.deepEqual([...kovo.sent], [])
  assert.equal(kovo.store.run(kovo.runId).status, 'paused')
  const [event] = kovo.events('lab.address_refused')
  assert.ok(event?.message.includes(PLAIN), event?.message)
  assert.ok(event.message.includes('Cannot connect to the Docker daemon'), event.message)
})

test('what Docker says is shown without the password it repeats, in the event, the chat and the answer', async t => {
  const fake = docker(new Set([MINE]))
  fake.broken = 'Cannot read /data/Password!42x/config'
  const kovo = await server(t, PLAIN, fake.place)
  kovo.approve()
  await kovo.settled()
  const answer = await requireOwnAddresses(
    kovo.execution,
    kovo.runId,
    AbortSignal.timeout(5_000),
  ).then(
    () => '',
    (error: Error) => error.message,
  )
  const shown = [
    ...kovo.events('lab.address_refused').map(e => e.message),
    ...kovo.store.runDetail(kovo.runId).messages.map(m => m.content),
    answer,
  ].filter(text => text.includes('Kovo could not check whether'))
  assert.equal(shown.length, 3)
  for (const [index, text] of shown.entries()) {
    assert.equal(text.includes('Password!42x'), false, `text ${index} holds the password`)
    assert.equal(text.includes('Cannot read /data/[persona:alice:secret]/config'), true)
  }
})

for (const [what, broken] of [
  ['no JSON', async () => ok('Error: something\n')],
  [
    'no line for a container',
    async () => ok(`${JSON.stringify({ hostname: KOVO, labels: {}, networks: {} })}\n`),
  ],
  [
    "another container's name in place of Kovo's",
    async () => ok('{"hostname":"x","labels":{},"networks":{}}\n'.repeat(3)),
  ],
  [
    "Kovo's own container is not there",
    async () => refused(`Error response from daemon: No such container: ${KOVO}`),
  ],
  [
    'a signal ended its CLI',
    async () =>
      err({
        ...({ kind: 'killed' } as const),
        message: `Docker command failed (container): No such container: ${OTHER.own}`,
      }),
  ],
] as const)
  test(`an answer that cannot be read starts nothing: ${what}`, async t => {
    const fake = docker(new Set([MINE, OTHER]))
    const ask = (fake.place as Extract<ServerPlace, { kind: 'container' }>).docker
    const place: ServerPlace = {
      ...{ kind: 'container', id: KOVO },
      docker: (argv, signal) => (argv[0] === 'ps' ? ask(argv, signal) : broken()),
    }
    const kovo = await server(t, PLAIN, place)
    kovo.approve()
    await kovo.settled()
    assert.deepEqual([...kovo.sent], [])
    assert.equal(kovo.events('lab.address_refused').length, 1)
  })

for (const [what, origin, environment] of [
  ['a project at an address of this computer', 'http://127.0.0.1:9', 'local-lab'],
  ['a lab whose addresses are all its own names', OWN_API, 'local-lab'],
] as const)
  test(`${what} starts without a question to Docker`, async t => {
    const fake = docker(new Set([MINE, OTHER]))
    fake.broken = 'no Docker here'
    const kovo = await server(t, origin, fake.place, { environment })
    kovo.approve()
    await kovo.settled()
    assert.ok(kovo.sent.includes('scan'), String(kovo.sent))
    assert.deepEqual(fake.asked, [])
  })

test('a public project is refused before it sends anything, without a question to Docker', async t => {
  const fake = docker(new Set([MINE, OTHER]))
  fake.broken = 'no Docker here'
  const kovo = await server(t, 'https://app.example.com', fake.place, { environment: 'public' })
  kovo.approve()
  await kovo.settled()
  assert.deepEqual([...kovo.sent], [])
  assert.equal(kovo.store.run(kovo.runId).status, 'failed')
  const [refused] = kovo.events('threat_model.failed')
  assert.deepEqual(refused?.detail, { code: 'target_not_local_lab' })
  assert.deepEqual(fake.asked, [])
})

test('a retest sends nothing while another lab has the name, and says why in whole', async t => {
  const running = new Set([MINE, OTHER])
  const kovo = await server(t, PLAIN, docker(running).place)
  const { candidates } = kovo.store.run(kovo.runId)
  placeRun(kovo.store, kovo.runId, {
    status: 'complete',
    phase: 'complete',
    approved: [candidates[0]!.id],
  })
  const refused = kovo.queue('retest')
  kovo.execution.wake()
  await kovo.settled()
  assert.deepEqual([...kovo.sent], [])
  const worker = kovo.store.worker(refused.id)
  assert.equal(worker.status, 'failed')
  assert.ok(worker.outcome?.includes(REFUSAL), String(worker.outcome))
  assert.equal(kovo.store.run(kovo.runId).status, 'complete', 'the finished run stays as it was')

  running.delete(OTHER)
  kovo.queue('retest')
  kovo.execution.wake()
  await kovo.settled()
  assert.deepEqual(kovo.sent, ['retest'])
})

test('a refused verification keeps all its attempts, and runs after the resume', async t => {
  const running = new Set([MINE, OTHER])
  const kovo = await server(t, PLAIN, docker(running).place)
  const { candidates } = kovo.store.run(kovo.runId)
  const verifying = {
    status: 'running' as const,
    phase: 'verification' as const,
    approved: [candidates[0]!.id],
  }
  placeRun(kovo.store, kovo.runId, verifying)
  const { id, attempt } = kovo.queue('verification')
  kovo.execution.wake()
  await kovo.settled()
  assert.deepEqual([...kovo.sent], [])
  assert.equal(kovo.store.run(kovo.runId).status, 'paused')
  assert.equal(kovo.store.worker(id).status, 'paused')
  assert.equal(kovo.store.worker(id).attempt, attempt)

  running.delete(OTHER)
  await kovo.command({ action: 'raise_budget', budgetUsd: 6, resume: true })
  await kovo.settled()
  assert.ok([...kovo.sent].includes('verification'), String(kovo.sent))
})

test('an address that only a test account uses to sign in counts too', async t => {
  const fake = docker(new Set([MINE, OTHER]))
  const kovo = await server(t, OWN_API, fake.place, { signInAt: [PLAIN] })
  kovo.approve()
  await kovo.settled()
  assert.deepEqual([...kovo.sent], [])
  assert.deepEqual(
    kovo.events('lab.address_refused').map(e => e.message),
    [REFUSAL],
  )
})

test("a vendor host that the project's own lab fakes is no question for Docker", async t => {
  const vendor = 'login.vendor-a.example'
  const fake = docker(new Set([MINE, OTHER]))
  const kovo = await server(t, OWN_API, fake.place, {
    signInAt: [`https://${vendor}`],
    faked: [vendor],
  })
  kovo.approve()
  await kovo.settled()
  assert.deepEqual([...kovo.sent], ['sign-in', 'scan'])
  assert.deepEqual(fake.asked, [])
})
