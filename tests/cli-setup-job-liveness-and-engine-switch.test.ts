// `kovo setup` recovery after real-VM findings: a background job whose process is gone is never reported as running
// (status would be polled forever), the lab RPC survives the consent restart and a session minted by another engine's
// server, switching engines stops the old engine and drops its session, and the no-KVM fallback is re-probed.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir, uptime } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { harness, sessionToken } from './helpers/cli-setup-harness.ts'

const src = (file: string) => `../packages/cli/src/${file}`
const jobs = await import(src('background-job.mjs'))
const setupJobs = await import(src('setup-jobs.mjs'))
const setupState = await import(src('setup-state.mjs'))
const setupRuntime = await import(src('setup-runtime.mjs'))
const rpc = await import(src('rpc.mjs'))
const wire = await import(src('wire.mjs'))

const URL_ = 'http://127.0.0.1:8000'
const SETUP = 'kovo setup --json'
const LABEL = { label: 'connecting Kovo to the lab', step: 4, total: 6 }

/** A fake clock so a job left running ends the call at its deadline without real waiting. */
function clock() {
  let now = 1_000_000
  return { now: () => now, sleep: async (ms: number) => void (now += ms) }
}

/** Setup state with every step through `app` done on the Kovo VM. */
function savedThroughApp(home: string, repo: string) {
  let state = setupState.initialSetupState(0)
  for (const step of setupState.SETUP_STEPS.slice(0, setupState.SETUP_STEPS.indexOf('app') + 1))
    state = setupState.applyOutcome(
      state,
      step,
      step === 'app' ? { kind: 'done', app: { kind: 'repo', path: repo } } : { kind: 'done' },
      0,
    )
  setupState.saveSetupState(home, { ...state, runtime: { setting: 'vm', engine: 'vm' } })
}

function runningRecord(home: string, name: string, pid: number, startedAt: number) {
  mkdirSync(join(home, 'run'), { recursive: true })
  const record = {
    schema: jobs.JOB_SCHEMA,
    kind: 'running',
    pid,
    task: {},
    startedAt,
    progress: LABEL,
  }
  writeFileSync(join(home, 'run', `${name}.json`), JSON.stringify(record))
}

test('status reports a lab job whose process is gone as crashed and sends the agent to setup, not to status', async t => {
  const { cli, home, repo } = harness(t)
  savedThroughApp(home, repo)
  const name = setupJobs.labJobName(repo)
  runningRecord(home, name, process.pid, Date.now())
  const live = await cli(['status', '--json'])
  assert.deepEqual(live.data.next, {
    kind: 'running',
    step: 'lab_boot',
    command: 'kovo status --json',
  })

  runningRecord(home, name, 2 ** 30, Date.now())
  const dead = await cli(['status', '--json'])
  assert.equal(dead.code, 0)
  assert.deepEqual(dead.data.next, { kind: 'run', step: 'lab_boot', command: SETUP })
  assert.equal(dead.data.job.kind, 'crashed')
  assert.match(
    dead.data.message,
    /stopped before it finished \(it was connecting Kovo to the lab\)/,
  )
  assert.deepEqual(
    dead.envelope?.remediation.map(item => item.command),
    [SETUP],
  )
})

test('a running record from before this boot reads as crashed even when its pid is alive again', () => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-job-boot-'))
  try {
    const now = Date.now()
    runningRecord(home, 'start', process.pid, now - uptime() * 1000 - 60_000)
    assert.equal(jobs.peekJob(home, 'start', now).kind, 'crashed')
    runningRecord(home, 'start', process.pid, now)
    assert.equal(jobs.peekJob(home, 'start', now).kind, 'running')
    assert.ok(existsSync(join(home, 'run', 'start.json')), 'peeking never consumes the record')
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

type Req = { headers: Record<string, string> }
const answer = (result: unknown) => ({
  status: 200,
  headers: { 'content-type': 'application/json' },
  text: JSON.stringify(wire.encodePayload({ result }).t),
})

/** Run one lab_boot job inline whose fake boot enables local labs and then calls the register RPC. */
async function labJob(
  t: TestContext,
  request: (req: Req) => Promise<unknown>,
  overrides: Record<string, unknown>,
  events: string[] = [],
) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-rpc-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const home = join(user, '.kovo')
  rpc.writeSession(home, { url: URL_, origin: URL_, token: 'a'.repeat(64) })
  const time = clock()
  const ctx = {
    env: {},
    cwd: user,
    homedir: user,
    platform: 'linux',
    err: () => {},
    now: time.now,
    sleep: async (ms: number) => {
      events.push(`sleep:${ms}`)
      await time.sleep(ms)
    },
    request: async (_url: string, req: Req) => request(req),
  }
  const deps = {
    labEngine: () => ({}),
    publishLabPorts: async () => ({ kind: 'ports', ports: [] }),
    enableLocalLab: async () => {
      events.push('enable')
      return { kind: 'enabled' }
    },
    checkHealth: async () => ({ ok: true, status: 200 }),
    readContainerSessionToken: async () => 'c'.repeat(64),
    labBoot: async (
      _ctx: unknown,
      input: { enableLocalLab: () => Promise<any>; rpc: (n: string, d: unknown) => any },
    ) => {
      const enabled = await input.enableLocalLab()
      if (enabled.kind !== 'enabled')
        return {
          kind: 'failed',
          stage: 'register',
          fixBy: 'kovo',
          services: [],
          hint: enabled.reason,
        }
      const ws = await input.rpc('workspaceData', undefined)
      return {
        kind: 'ready',
        origin: 'http://lab:3000',
        projectId: ws.projects[0].id,
        services: [],
      }
    },
    ...overrides,
  }
  const task = {
    kind: 'lab_boot',
    repo: user,
    labRoot: user,
    source: 'host',
    composeFile: '.kovo/lab.yml',
    service: null,
    port: null,
    projectId: null,
  }
  await setupJobs.runJobTask(ctx, home, 'lab-x', task, deps, time.now())
  return { result: jobs.readJob(home, 'lab-x').result, events, home }
}

test('after the consent restart the job waits for an HTTP /health answer and retries a reset register RPC', async t => {
  let health = 0
  let calls = 0
  const events: string[] = []
  const { result } = await labJob(
    t,
    async () => {
      calls++
      if (calls <= 2) throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
      return answer({ projects: [{ id: 'project-1' }] })
    },
    {
      checkHealth: async () => {
        events.push('health')
        return ++health < 3
          ? { ok: false, status: 0, error: 'ECONNRESET' }
          : { ok: true, status: 200 }
      },
    },
    events,
  )
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.equal(result.projectId, 'project-1')
  assert.deepEqual(events, [
    'enable',
    'health',
    'sleep:1000',
    'health',
    'sleep:1000',
    'health',
    'sleep:1000',
    'sleep:2000',
  ])
  assert.equal(calls, 3)
})

test('a server that never answers /health after the consent restart fails the boot with the reason', async t => {
  const { result } = await labJob(t, async () => assert.fail('no RPC without health'), {
    checkHealth: async () => ({ ok: false, status: 0, error: 'ECONNRESET' }),
  })
  assert.equal(result.kind, 'failed')
  assert.match(result.hint, /did not answer within 90 s \(ECONNRESET\)/)
})

test('a 401 from a session minted by another engine re-mints session.json once and retries; other gates throw', async t => {
  const cookies: string[] = []
  const { result, home } = await labJob(
    t,
    async req => {
      cookies.push(req.headers.cookie)
      return cookies.length === 1
        ? { status: 401, headers: {}, text: '' }
        : answer({ projects: [{ id: 'p-2' }] })
    },
    {},
  )
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(cookies, [`kovo_local=${'a'.repeat(64)}`, `kovo_local=${'c'.repeat(64)}`])
  assert.equal(JSON.parse(readFileSync(join(home, 'session.json'), 'utf8')).token, 'c'.repeat(64))

  const denied = await labJob(t, async () => ({ status: 401, headers: {}, text: '' }), {})
  assert.equal(denied.result.kind, 'error')
  assert.match(denied.result.reason, /HTTP 401 from Kovo/)
})

test('switching engines stops the old engine and drops its session; the start job mints the new one', async t => {
  const { cli, vm, home } = harness(t)
  assert.equal((await cli(['setup', '--json', '--app-current', '--runtime', 'native'])).code, 0)
  const session = join(home, 'session.json')
  assert.equal(JSON.parse(readFileSync(session, 'utf8')).token, sessionToken)
  // The start job keeps running: the call returns at its deadline with the old session already gone.
  const time = clock()
  const keepRunning =
    (_ctx: unknown, deps: any) => async (h: string, name: string, task: any, at: number) => {
      if (name !== 'start') await setupJobs.runJobTask(_ctx, h, name, task, deps, at)
      else
        jobs.publishJob(h, name, {
          schema: jobs.JOB_SCHEMA,
          kind: 'running',
          pid: process.pid,
          task,
          startedAt: at,
          progress: LABEL,
        })
      return process.pid
    }
  const switching = await cli(['setup', '--json', '--runtime', 'vm'], {
    now: time.now,
    sleep: time.sleep,
    setup: { spawnJob: keepRunning },
  })
  assert.equal(switching.code, 0, switching.stderr)
  assert.equal(switching.data.next.step, 'start')
  assert.deepEqual(
    vm.filter(entry => entry.startsWith('stop:')),
    ['stop:native'],
  )
  assert.equal(
    existsSync(session),
    false,
    "the native server's session is not sent to the VM's server",
  )
})

test('leaving native Docker disables the Kovo docker user service and clears a stale dockerd pidfile', async t => {
  const user = mkdtempSync(join(tmpdir(), 'kovo-native-stop-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const unitDir = join(user, '.config', 'systemd', 'user')
  mkdirSync(unitDir, { recursive: true })
  writeFileSync(join(unitDir, 'kovo-docker.service'), '[Unit]\n')
  mkdirSync(join(user, '.kovo', 'run'), { recursive: true })
  const pidfile = join(user, '.kovo', 'run', 'dockerd.pid')
  writeFileSync(pidfile, `${2 ** 30}\n`)
  const ran: string[] = []
  const ctx = {
    env: {},
    homedir: user,
    err: () => {},
    runner: async (cmd: string, args: string[]) => {
      ran.push([cmd, ...args].join(' '))
      return { code: 0, stdout: '', stderr: '' }
    },
  }
  await setupRuntime.runtimeChoiceDeps.stopSandbox(ctx, join(user, '.kovo'), 'native')
  assert.deepEqual(
    ran,
    ['systemctl --user disable --now kovo-docker.service'],
    'a recycled pid is never signalled',
  )
  assert.equal(existsSync(pidfile), false)
})

test('the no-KVM fallback is re-probed until its runtime step passes: desktop access moves setup to the VM', async t => {
  const { cli, setup, stateFile, readyRuntime } = harness(t)
  let kvm = false
  setup.probeKvm = async () =>
    kvm ? { kind: 'kvm' } : { kind: 'no_kvm', reason: 'Log into the desktop session.' }
  setup.runtime = () => ({
    install: async () =>
      kvm
        ? readyRuntime
        : {
            kind: 'needs_human',
            reason: 'Docker needs a one-time sudo step.',
            action: 'Run the script',
            resumeCommand: SETUP,
          },
    detect: async () => readyRuntime,
    ensureRunning: async () => readyRuntime,
  })
  const blocked = await cli(['setup', '--json'])
  assert.equal(blocked.code, 3)
  assert.match(blocked.data.message, /^No usable KVM/)
  kvm = true
  const resumed = await cli(['setup', '--json', '--app-current'])
  assert.equal(resumed.code, 0, resumed.stderr)
  assert.match(
    resumed.data.message,
    /^This user can use \/dev\/kvm now, so Kovo runs on the Kovo VM\. Kovo is ready\./,
  )
  assert.deepEqual(JSON.parse(readFileSync(stateFile, 'utf8')).runtime, {
    setting: 'vm',
    engine: 'vm',
  })
})
