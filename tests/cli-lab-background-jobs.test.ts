/**
 * `@kovo-sh/cli` background jobs (hermetic): `kovo lab boot --json` and `kovo setup --json` never block on a long boot,
 * share one per-lab job (the lock), report progress, hand the final result to one caller, and restore a lab that
 * stopped after a reboot. Fake engine, fake clock and inline jobs; the only real process is the detached-spawner
 * test, which runs a tiny temp entry module (no Docker, WSL, server or network).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { parseAgentEnvelope } from '../src/shared/agent-contract/envelope.ts'

const PKG_SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_SRC, rel)).href)
const { runCli } = await load('cli.mjs')
const jobs = await load('background-job.mjs')
const setupJobs = await load('setup-jobs.mjs')
const lab = await load('lab-boot.mjs')
const restore = await load('lab-restore.mjs')

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
const fail = (stderr: string): Res => ({ code: 1, stdout: '', stderr })
const READY = {
  kind: 'ready',
  origin: 'http://repo-0123abcd-web:3000',
  projectId: 'project-1',
  services: [{ name: 'web', healthy: true }],
}
const BUILDING = { label: 'building web', step: 2, total: 6 }

function clock() {
  let now = 1_000_000
  return { now: () => now, sleep: async (ms: number) => void (now += ms) }
}

function tempUser(t: TestContext) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-bg-jobs-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  return user
}

/** A job that keeps running: it publishes progress and stays alive (this test process's pid). */
function runningJob(spawned: string[]) {
  return async (home: string, name: string, task: object, startedAt: number) => {
    spawned.push(name)
    jobs.publishJob(home, name, {
      schema: jobs.JOB_SCHEMA,
      kind: 'running',
      pid: process.pid,
      task,
      startedAt,
      progress: BUILDING,
    })
    return process.pid
  }
}

function harness(t: TestContext) {
  const user = tempUser(t)
  const home = join(user, '.kovo')
  const repo = join(user, 'repo')
  mkdirSync(repo)
  const time = clock()
  const calls: string[] = []
  const spawned: string[] = []
  const runtime = {
    kind: 'ready',
    engine: 'docker',
    composeArgv: (a: string[]) => ['docker', 'compose', ...a],
    dockerArgv: (a: string[]) => ['docker', ...a],
  }
  const setup: Record<string, unknown> = {
    interactive: false,
    // Lab jobs keep running unless a test replaces `labJob`; the start and runtime jobs finish inline.
    labJob: runningJob(spawned),
    spawnJob:
      (ctx: unknown, deps: Record<string, any>) =>
      async (h: string, name: string, task: any, at: number) => {
        if (task.kind === 'start' || task.kind === 'runtime') {
          await setupJobs.runJobTask(ctx, h, name, task, deps, at)
          return process.pid
        }
        return deps.labJob(h, name, task, at)
      },
    labLive: async () => ({ kind: 'live' }),
    // Linux selects the Kovo VM: the guest copy and port forwards are fakes.
    probeKvm: async () => ({ kind: 'kvm' }),
    mirrorLabRepo: async () => ({ kind: 'mirrored', files: 1 }),
    publishLabPorts: async () => ({ kind: 'ports', ports: [] }),
    vmState: async () => null,
    preflight: async () => ({ kind: 'ready', facts: {}, checks: [], warnings: [] }),
    runtime: () => ({ install: async () => runtime, ensureRunning: async () => runtime }),
    loadImages: async () => ({ kind: 'none' }),
    checkHealth: async () => ({ ok: true, status: 200 }),
    startStack: async () => ({
      config: { url: 'http://127.0.0.1:8000', origin: 'http://127.0.0.1:8000' },
    }),
    readContainerSessionToken: async () => 'b'.repeat(64),
    listCandidates: async () => [
      { kind: 'cwd_repo', pick: { kind: 'repo', name: 'repo', path: repo } },
    ],
    resolveChoice: async () => ({ kind: 'resolved', app: { kind: 'repo', path: repo } }),
    labBoot: async () => {
      calls.push('lab_boot')
      return READY
    },
    labRestore: async () => {
      calls.push('lab_restore')
      return READY
    },
    mintPairingLink: async () => ({ url: 'http://127.0.0.1:8000/_kovo/auth/pair?token=x' }),
    presentDashboard: async () => true,
    bootId: async () => 'boot',
  }
  async function cli(args: string[], overrides: Record<string, unknown> = {}) {
    let stdout = ''
    const code = await runCli(args, {
      env: {},
      cwd: repo,
      homedir: user,
      platform: 'linux',
      now: time.now,
      sleep: time.sleep,
      runner: async (cmd: string) => assert.fail(`Unexpected process ${cmd}`),
      request: async (url: string) => assert.fail(`Unexpected network request ${url}`),
      stdout: (chunk: string) => void (stdout += chunk),
      stderr: () => {},
      setup: { ...setup, ...overrides },
    })
    const envelope = parseAgentEnvelope(JSON.parse(stdout.trim()))
    assert.equal(code, envelope.exitCode)
    return { code, envelope, data: envelope.data as Record<string, any> }
  }
  return { user, home, repo, time, calls, spawned, setup, cli }
}

const jobFile = (home: string, repo: string) =>
  join(home, 'run', `${setupJobs.labJobName(repo)}.json`)

test('lab boot returns within the call budget with progress, and setup shares the same per-lab job', async t => {
  const h = harness(t)
  const started = h.time.now()
  const boot = await h.cli(['lab', 'boot', '--json'], { gitTopLevel: async () => h.repo })
  assert.ok(h.time.now() - started <= setupJobs.JOB_WAIT_MS + 1_000, 'bounded by the per-call wait')
  assert.equal(boot.code, 0)
  assert.equal(boot.envelope.status, 'ok')
  assert.equal(boot.data.job.kind, 'running')
  assert.deepEqual(boot.data.job.progress, BUILDING)
  assert.match(
    boot.data.message,
    /^Lab boot in progress: building web \(step 2 of 6\)\. Run `kovo lab boot --json` again/,
  )
  assert.equal(boot.envelope.remediation[0]?.command, 'kovo lab boot --json')
  assert.deepEqual(h.spawned, [setupJobs.labJobName(h.repo)])
  assert.match(jobFile(h.home, h.repo), /run[\\/]lab-repo-[0-9a-f]{8}\.json$/)

  // setup reaches lab_boot while the boot is running: it polls the same job instead of booting twice.
  const setup = await h.cli(['setup', '--json', '--app-current', '--skip-model-key'])
  assert.equal(setup.code, 0)
  assert.equal(setup.data.complete, false)
  assert.equal(setup.data.job.kind, 'running')
  assert.deepEqual(setup.data.next, {
    kind: 'running',
    step: 'lab_boot',
    command: 'kovo setup --json',
  })
  assert.match(setup.data.message, /Starting the app in the lab: building web \(step 2 of 6\)/)
  assert.equal(h.spawned.length, 1, 'one boot per lab across both entry points')

  // The job finishes: the next call reports the final result once and advances setup.
  const record = JSON.parse(readFileSync(jobFile(h.home, h.repo), 'utf8'))
  jobs.publishJob(h.home, setupJobs.labJobName(h.repo), {
    ...record,
    kind: 'finished',
    // The job attaches the host port forwards (none here) to a ready boot.
    result: { ...READY, hostPorts: { kind: 'ports', ports: [] } },
  })
  const done = await h.cli(['lab', 'boot', '--json'])
  assert.equal(done.code, 0)
  assert.equal(done.data.job, undefined)
  assert.equal(done.data.origin, READY.origin)
  assert.ok(!existsSync(jobFile(h.home, h.repo)), 'a finished result is consumed by one caller')
  assert.equal((await h.cli(['status', '--json'])).data.next.step, 'ready')
})

test('the start step runs in the background job too: setup reports its progress instead of blocking', async t => {
  const h = harness(t)
  const spawned: string[] = []
  // Only the start job keeps running; the sandbox (runtime) job finishes inline.
  const spawnJob =
    (ctx: unknown, deps: Record<string, any>) =>
    async (home: string, name: string, task: any, at: number) => {
      if (task.kind !== 'runtime') return runningJob(spawned)(home, name, task, at)
      await setupJobs.runJobTask(ctx, home, name, task, deps, at)
      return process.pid
    }
  const slow = await h.cli(['setup', '--json'], { spawnJob })
  assert.equal(slow.code, 0)
  assert.equal(slow.data.complete, false)
  assert.deepEqual(slow.data.next, { kind: 'running', step: 'start', command: 'kovo setup --json' })
  assert.match(slow.data.message, /^Setup in progress: Starting Kovo: building web \(step 2 of 6\)/)
  assert.deepEqual(spawned, ['start'])
  assert.deepEqual(slow.data.done, ['preflight', 'runtime'])
})

test('a finished failed boot carries its logs; a job that died mid-boot is reported, not waited on forever', async t => {
  const h = harness(t)
  const failedBoot = {
    kind: 'failed',
    stage: 'health',
    fixBy: 'compose_file',
    hint: 'Kovo cannot reach the app.',
    services: [{ name: 'web', healthy: false, logTail: ['listening on 127.0.0.1:3000'] }],
  }
  const failed = await h.cli(['lab', 'boot', '--json', '--repo', h.repo], {
    labJob: async (home: string, name: string, task: object, at: number) => {
      jobs.publishJob(home, name, {
        schema: jobs.JOB_SCHEMA,
        kind: 'finished',
        pid: 1,
        task,
        startedAt: at,
        result: failedBoot,
      })
      return process.pid
    },
  })
  assert.equal(failed.code, 5)
  assert.deepEqual(failed.data.logs, [{ name: 'web', lines: ['listening on 127.0.0.1:3000'] }])

  mkdirSync(join(h.home, 'run'), { recursive: true })
  writeFileSync(
    jobFile(h.home, h.repo),
    JSON.stringify({
      schema: jobs.JOB_SCHEMA,
      kind: 'running',
      pid: 2 ** 30,
      task: { kind: 'lab_boot' },
      startedAt: h.time.now(),
      progress: BUILDING,
    }),
  )
  const crashed = await h.cli(['lab', 'boot', '--json', '--repo', h.repo])
  assert.equal(crashed.code, 5)
  assert.match(crashed.data.message, /stopped before it finished \(it was building web\)/)
  assert.ok(!existsSync(jobFile(h.home, h.repo)))
})

test('awaitJob: concurrent callers start one job (the claim is the lock) and both report progress', async t => {
  const home = join(tempUser(t), '.kovo')
  let now = 1_000_000
  // Each poll yields a macrotask, so the spawn gate below opens before the second caller's deadline.
  const time = {
    now: () => now,
    sleep: (ms: number) => new Promise<void>(r => setImmediate(() => r(void (now += ms)))),
  }
  let spawns = 0
  let release!: () => void
  const gate = new Promise<void>(r => (release = r))
  const spawnJob = async (h: string, name: string, task: object, at: number) => {
    spawns += 1
    await gate
    return runningJob([])(h, name, task, at)
  }
  const deadline = time.now() + 5_000
  const first = jobs.awaitJob(
    time,
    home,
    'lab-shop-0123abcd',
    { kind: 'lab_boot' },
    { spawnJob, deadline, yieldOn: () => false },
  )
  const second = jobs.awaitJob(
    time,
    home,
    'lab-shop-0123abcd',
    { kind: 'lab_boot' },
    { spawnJob, deadline, yieldOn: () => false },
  )
  await new Promise(r => setImmediate(r))
  release()
  const results = await Promise.all([first, second])
  assert.equal(spawns, 1)
  for (const r of results)
    assert.deepEqual([r.kind, r.progress?.label], ['running', 'building web'])
  assert.ok(
    !existsSync(join(home, 'run', 'lab-shop-0123abcd.claim')),
    'the claim is released after spawning',
  )
})

test('after a reboot setup restores a stopped lab before reporting ready; status reports it as lab_down', async t => {
  const h = harness(t)
  const inline =
    (ctx: unknown, deps: Record<string, any>) =>
    async (home: string, name: string, task: any, at: number) => {
      await setupJobs.runJobTask(ctx, home, name, task, deps, at)
      return process.pid
    }
  assert.equal(
    (await h.cli(['setup', '--json', '--app-current', '--skip-model-key'], { spawnJob: inline }))
      .code,
    0,
  )
  assert.deepEqual(h.calls, ['lab_boot'])

  const down = { labLive: async () => ({ kind: 'down', reason: 'ECONNREFUSED' }), spawnJob: inline }
  const status = await h.cli(['status', '--json'], down)
  assert.equal(status.data.complete, false)
  assert.deepEqual(status.data.live, { kind: 'lab_down' })
  assert.deepEqual(status.data.next, {
    kind: 'run',
    step: 'lab_boot',
    command: 'kovo setup --json',
  })

  const restored = await h.cli(['setup', '--json'], down)
  assert.equal(restored.code, 0)
  assert.equal(restored.data.complete, true)
  assert.deepEqual(h.calls, ['lab_boot', 'lab_restore'])

  const broken = await h.cli(['setup', '--json'], {
    ...down,
    labRestore: async () => ({
      kind: 'failed',
      stage: 'start',
      fixBy: 'compose_file',
      hint: 'The lab did not start again: db exited.',
      services: [{ name: 'lab', healthy: false, logTail: ['db exited (1)'] }],
    }),
  })
  assert.equal(broken.code, 5)
  assert.match(broken.data.message, /could not restore it\. The lab did not start again/)
  assert.equal(broken.envelope.remediation[0]?.command, 'kovo lab boot --json')
})

/**
 * Fake engine for the restore primitives: `probes` answers each origin probe in order; `serviceUp: false` means the
 * lab's entry service has no running container (e.g. after a reboot).
 */
function restoreEngine(project: string, probes: Res[], serviceUp = true) {
  const log: string[] = []
  const inputs: string[] = []
  const engine = {
    kovoProject: 'kovo',
    compose: async (args: string[], options?: { input?: Buffer }) => {
      log.push(`compose ${args.join(' ')}`)
      if (options?.input) inputs.push(String(options.input))
      if (args.includes('ps'))
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async (args: string[]) => {
      log.push(`docker ${args[0] === 'exec' ? `exec ${args[1]} ${args[2]}` : args.join(' ')}`)
      if (args[0] === 'ps') {
        const lab = args.some(
          a => a.startsWith('label=com.docker.compose.service=') && !a.endsWith('=kovo'),
        )
        return ok(lab && !serviceUp ? '' : 'kovo0\n')
      }
      if (args[0] === 'inspect') return ok(JSON.stringify({ kovo_default: {} }))
      if (args[0] === 'network') return ok()
      if (args[0] === 'exec') return probes.shift() ?? fail('ECONNREFUSED')
      assert.fail(`unexpected docker ${args.join(' ')}`)
    },
  }
  return { engine, log, inputs, project }
}

test('labLive retries a slow probe while the service runs and calls a lab with no running service down at once; labRestore re-ups the recorded project with its alias override', async t => {
  const user = tempUser(t)
  const home = join(user, '.kovo')
  const repo = join(user, 'shop')
  const project = lab.labProjectName(repo)
  const alias = lab.labAlias(project, 'web')
  const origin = `http://${alias}:3000`
  const override = lab.aliasOverride('web', 'default', alias)
  const base = ['-p', project, '-f', join(repo, '.kovo', 'lab.compose.yml')]
  const time = clock()

  const none = restoreEngine(project, [])
  assert.deepEqual(await restore.labLive(time, none.engine, home, repo), { kind: 'unrecorded' })
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(
    join(home, 'labs', `${project}.json`),
    JSON.stringify({
      projectId: 'project-1',
      origin,
      restore: { args: base, override, service: 'web', network: `${project}_default`, alias },
    }),
  )
  const live = restoreEngine(project, [ok('200\n')])
  assert.deepEqual(await restore.labLive(time, live.engine, home, repo), { kind: 'live' })
  // One slow `docker exec node` on a busy VM (round 7: a healthy lab read as down and restarted) is retried.
  const slow = restoreEngine(project, [fail('TimeoutError'), ok('200\n')])
  assert.deepEqual(await restore.labLive(time, slow.engine, home, repo), { kind: 'live' })
  assert.equal(
    slow.log.filter(l => l.startsWith('docker exec')).length,
    2,
    'retried while the service runs',
  )
  const dead = restoreEngine(project, [fail('ECONNREFUSED')], false)
  assert.deepEqual(await restore.labLive(time, dead.engine, home, repo), {
    kind: 'down',
    reason: 'ECONNREFUSED; the web container is no longer running',
  })
  assert.equal(
    dead.log.filter(l => l.startsWith('docker exec')).length,
    1,
    'an exited lab is down after one probe',
  )
  const silent = restoreEngine(project, [])
  const before = time.now()
  assert.equal((await restore.labLive(time, silent.engine, home, repo)).kind, 'down')
  assert.ok(
    time.now() - before >= restore.LAB_LIVENESS_GRACE_MS,
    'a running lab that never answers waits out the grace',
  )

  const back = restoreEngine(project, [ok('200\n')])
  const progress: string[] = []
  const result = await restore.labRestore(time, {
    repo,
    engine: back.engine,
    home,
    onProgress: (p: { label: string }) => progress.push(p.label),
  })
  assert.deepEqual(result, {
    kind: 'ready',
    origin,
    projectId: 'project-1',
    services: [{ name: 'web', healthy: true }],
    externalServices: [],
  })
  assert.equal(
    back.log[0],
    `compose ${[...base, '-f', '-', 'up', '-d', '--wait', '--wait-timeout', String(lab.LAB_BOOT_WAIT_MS / 1000)].join(' ')}`,
  )
  assert.deepEqual(back.inputs, [override])
  assert.ok(
    back.log.includes(`docker network connect ${project}_default kovo0`),
    'Kovo re-joins without an alias',
  )
  assert.deepEqual(progress, [
    'restarting the lab',
    'reconnecting Kovo to the lab',
    'waiting for the app to answer',
  ])

  writeFileSync(
    join(home, 'labs', `${project}.json`),
    JSON.stringify({ projectId: 'project-1', origin }),
  )
  const legacy = await restore.labRestore(time, {
    repo,
    engine: back.engine,
    home,
    onProgress: () => {},
  })
  assert.equal(legacy.kind, 'failed')
  assert.match(legacy.hint, /no record of how this lab was started\. Run `kovo lab boot --json`/)
})

test('detachedSpawner runs the job entry as a detached process that publishes its own result', async t => {
  const home = join(tempUser(t), '.kovo')
  const scripts = tempUser(t)
  const entry = join(scripts, 'job-entry.mjs')
  writeFileSync(
    entry,
    [
      `import { publishJob, JOB_SCHEMA } from ${JSON.stringify(pathToFileURL(join(PKG_SRC, 'background-job.mjs')).href)}`,
      'const { home, name, task, startedAt } = JSON.parse(process.argv[2])',
      'const result = { kind: "ready", sawKey: process.env.OPENROUTER_API_KEY ?? null, home: process.env.KOVO_HOME }',
      'publishJob(home, name, { schema: JOB_SCHEMA, kind: "finished", pid: process.pid, task, startedAt, result })',
    ].join('\n'),
  )
  const spawnJob = jobs.detachedSpawner(entry, {
    ...process.env,
    OPENROUTER_API_KEY: 'never-forwarded',
  })
  const real = {
    now: () => Date.now(),
    sleep: (ms: number) => new Promise<void>(r => setTimeout(r, ms)),
  }
  const poll = await jobs.awaitJob(
    real,
    home,
    'start',
    { kind: 'start' },
    { spawnJob, deadline: Date.now() + 15_000, yieldOn: () => false },
  )
  assert.equal(poll.kind, 'finished')
  assert.deepEqual(poll.result, { kind: 'ready', sawKey: null, home })
  assert.ok(!existsSync(join(home, 'run', 'start.json')))
  // A spawn that never starts (pid 0) is reported as a stopped job instead of hanging.
  const dead = await jobs.awaitJob(
    real,
    home,
    'start',
    { kind: 'start' },
    {
      spawnJob: async () => 0,
      deadline: Date.now() + 2_000,
      yieldOn: () => false,
    },
  )
  assert.equal(dead.kind, 'crashed')
})

test('a lab with no record (after lab down) is not ready: status reports lab_down, setup boots it again reusing its project', async t => {
  const h = harness(t)
  const known: unknown[] = []
  const inline =
    (ctx: unknown, deps: Record<string, any>) =>
    async (home: string, name: string, task: any, at: number) => {
      await setupJobs.runJobTask(ctx, home, name, task, deps, at)
      return process.pid
    }
  const labBoot = async (_ctx: unknown, input: { knownProjectId: string | null }) => {
    h.calls.push('lab_boot')
    known.push(input.knownProjectId)
    return READY
  }
  const first = await h.cli(['setup', '--json', '--app-current', '--skip-model-key'], {
    spawnJob: inline,
    labBoot,
  })
  assert.equal(first.code, 0)
  assert.deepEqual(known, [null], 'the first boot has no project to reuse')

  const gone = { labLive: async () => ({ kind: 'unrecorded' }), spawnJob: inline, labBoot }
  const status = await h.cli(['status', '--json'], gone)
  assert.equal(status.data.complete, false, 'a missing lab record never reads as a healthy lab')
  assert.deepEqual(status.data.live, { kind: 'lab_down' })

  const rebooted = await h.cli(['setup', '--json'], gone)
  assert.equal(rebooted.code, 0)
  assert.equal(rebooted.data.complete, true)
  assert.deepEqual(
    h.calls,
    ['lab_boot', 'lab_boot'],
    'booted again, never "restored" from a missing record',
  )
  assert.deepEqual(
    known,
    [null, READY.projectId],
    'the re-boot reuses the project setup registered',
  )
})
