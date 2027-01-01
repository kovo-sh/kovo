// Kovo's own work goes on while the user signs in: the background job that made the sandbox ready starts Kovo by itself, without another
// call of `kovo setup`. The setup harness with a temp home; the jobs run beside the calls, as far as the test lets them.
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { readSignInState, runDir } from '../packages/cli/src/openrouter-signin.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import { jobDeps, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness, parkedWindows, waitingSignIn } from './helpers/cli-setup-harness.ts'
import { withCodeSignIn } from './helpers/code-sign-in.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'

const KEY = 'sk-or-v1-made-for-a-code'
const SSH = { env: { SSH_TTY: '/dev/pts/1' } }
const WAIT = 'kovo wait --json'
const turn = () => new Promise(resolve => setImmediate(resolve))

/** Whoever passes waits until the test opens it. */
function gate() {
  let open
  const opened = new Promise(resolve => (open = resolve))
  return { open, opened }
}

/** `h` whose jobs run beside the calls: the sandbox is ready after `sandbox.open()`, and the server runs after `server.open()`. */
function atWork(t, h = harness(t)) {
  const [sandbox, server] = [gate(), gate()]
  const user = withCodeSignIn(t, h, KEY)
  const { runtime, startStack } = h.setup
  const jobs = []
  const started = []
  Object.assign(h.setup, {
    readStagedModel: undefined,
    saveOpenRouter: async (_ctx, _conn, { source, credit }) => ({ ...h.model, source, credit }),
    runtime: () => ({ ...runtime(), install: () => sandbox.opened.then(runtime().install) }),
    startStack: () => server.opened.then(startStack),
    spawnJob: (ctx, deps) => async (home, name, task, startedAt) => {
      started.push(name)
      jobs.push(runJobTask(ctx, home, name, task, deps, startedAt))
      return process.pid
    },
  })
  let now = Date.now()
  const clock = {
    now: () => now,
    sleep: async ms => {
      now += ms
      await turn()
    },
  }
  const cli = (args, more = {}) => h.cli(args, { ...clock, ...SSH, ...more })
  const until = async (what, isSo) => {
    for (let n = 0; !isSo(); n++) {
      assert.ok(n < 2_000, what)
      await turn()
    }
  }
  /** Every job has ended, also one that another job started. */
  const ended = async () => {
    for (const job of jobs) await job
  }
  t.after(async () => {
    sandbox.open()
    server.open()
    await ended()
  })
  return {
    ...{ ...h, ...user, sandbox, server, started, cli, until, clock },
    agent: (...more) => cli(['setup', '--json', '--full', ...more]),
    /** As an agent does it: while Kovo is at work it waits for that, and calls again. */
    finish: async (...more) => {
      let out = await cli(['setup', '--json', '--full', ...more])
      while (out.data.next.kind === 'running') {
        await ended()
        out = await cli(['setup', '--json', '--full'])
      }
      return out
    },
    status: () => cli(['status', '--json', '--full']),
    job: name => readJob(h.home, name),
    serverStarts: () => until('Kovo starts by itself', () => readJob(h.home, 'start') !== null),
    ended,
  }
}

const BROWSER = { env: {} }
for (const [platform, way, place, flags] of [
  ['linux', 'a link and a code', SSH, []],
  ['linux', 'a link that comes back by itself', BROWSER, []],
  ['linux', 'no key for now', BROWSER, ['--skip-model-key']],
  ['win32', 'a link that comes back by itself', BROWSER, []],
])
  test(`one call of setup, then none: the server runs at the end (${platform}, ${way})`, async t => {
    const h = atWork(t, harness(t, platform))
    if (place === BROWSER) h.setup.browserSignIn = waitingSignIn
    const asked = await h.cli(['setup', '--json', '--full', '--app-current', ...flags], place)
    assert.equal(asked.data.job.kind, 'running', asked.stdout)
    assert.deepEqual(h.started, ['runtime'])
    h.sandbox.open()
    await h.serverStarts()
    await h.until('the sandbox job ends', () => h.job('runtime').kind === 'finished')
    const during = await h.cli(['status', '--json', '--full'], place)
    assert.equal(during.data.job.kind, 'running')
    assert.match(during.data.message, /Kovo setup is running \(step: start\)/)
    assert.ok(during.data.done.includes('runtime'), 'the sandbox is done')
    h.server.open()
    await h.ended()
    assert.equal(h.job('start').result.kind, 'ready')
    // What comes after the server stays with a call.
    assert.deepEqual(h.calls, ['preflight', 'runtime', 'ensure_running', 'start'])
    assert.deepEqual((await h.status()).data.done, ['preflight', 'runtime', 'start'])
  })

for (const moment of ['before', 'during', 'after'])
  test(`the code comes ${moment} the start of Kovo: one more call ends setup, and nothing ran twice`, async t => {
    const h = atWork(t)
    const code = h.openRouter.approve((await h.agent('--app-current')).data.signInUrl)
    const bring = async () => {
      const out = await h.agent('--signin-code', code)
      assert.match(out.data.message, /That code worked: OpenRouter gave Kovo a key\./)
      return out
    }
    if (moment === 'before') assert.equal((await bring()).data.next.command, WAIT)
    h.sandbox.open()
    await h.serverStarts()
    if (moment === 'during') {
      const began = h.clock.now()
      const out = await bring()
      // This call is the first to read that the sandbox is ready. It does not wait for the server as well.
      assert.ok(h.clock.now() - began < 10_000, `${h.clock.now() - began} ms`)
      assert.deepEqual([out.data.next.step, out.data.next.command], ['start', WAIT])
    }
    h.server.open()
    await h.ended()
    const done = moment === 'after' ? await bring() : await h.agent()
    assert.equal(done.data.complete, true, done.stdout)
    assert.equal(done.data.modelKey.kind, 'saved')
    for (const once of ['runtime', 'start'])
      assert.equal(h.calls.filter(call => call === once).length, 1, once)
  })

test('a call that reads that the sandbox is ready waits for the start as for its own', async t => {
  const h = atWork(t)
  h.sandbox.open()
  let sleeps = 0
  const sleep = async ms => {
    // Ten seconds of that call.
    if ((sleeps += 1) === 20) h.server.open()
    await h.clock.sleep(ms)
  }
  const out = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'], { sleep })
  assert.equal(out.data.complete, true, out.stdout)
  assert.ok(sleeps >= 20)
})

test('without a sandbox nothing starts: it failed, or asks the user', async t => {
  const ends = [
    [{ kind: 'blocked', reason: 'The disk is broken.', remediation: [] }, 'env_missing'],
    [
      {
        ...{ kind: 'needs_human', reason: 'Kovo needs one change.', action: 'Run the line.' },
        resumeCommand: 'kovo setup --json',
      },
      'needs_human',
    ],
  ]
  for (const [result, status] of ends) {
    const h = atWork(t)
    const { runtime } = h.setup
    h.setup.runtime = () => ({
      ...runtime(),
      install: () => h.sandbox.opened.then(() => result),
    })
    await h.agent('--app-current')
    h.sandbox.open()
    await h.ended()
    assert.equal(h.job('start'), null)
    const out = await h.agent()
    assert.equal(out.envelope.status, status, out.stdout)
    assert.ok(out.data.message.includes(result.reason), out.stdout)
    assert.ok(!h.calls.includes('start'))
  }
})

test(
  'a question that setup asks before it starts Kovo is asked by the next call, and nothing starts before that',
  { skip: SYSTEMS.macOS.skip },
  async t => {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    await pc.offByRestart()
    const state = initialSetupState(Date.now())
    state.steps.preflight = { status: 'done', at: new Date().toISOString(), details: {} }
    for (const isLinked of [true, false]) {
      saveSetupState(pc.home, state)
      if (isLinked) pc.link()
      else pc.putBack()
      const silent = { stdout: () => {}, stderr: () => {} }
      const ctx = createContext({ env: { KOVO_HOME: pc.home }, homedir: pc.homedir, ...silent })
      Object.assign(ctx, { platform: pc.platform, runner: pc.world.runner })
      let now = Date.now()
      Object.assign(ctx, { now: () => now, sleep: async ms => void (now += ms) })
      const begun = []
      const deps = {
        ...jobDeps,
        runtime: () => ({ install: async () => ({ kind: 'ready', engine: 'docker' }) }),
        spawnJob: () => async (_home, name) => {
          begun.push(name)
          return process.pid
        },
      }
      await runJobTask(ctx, pc.home, 'runtime', { kind: 'runtime' }, deps, 1)
      assert.equal(readJob(pc.home, 'runtime').result.kind, 'ready')
      assert.deepEqual(begun, isLinked ? [] : ['start'])
      assert.equal(readJob(pc.home, 'start') === null, isLinked)
    }
  },
)

test('two calls at once while it goes on: both find it at work, and nothing is started twice', async t => {
  const h = atWork(t)
  await h.agent('--app-current', '--skip-model-key')
  // The other call has read nothing since the sandbox was ready.
  const other = acquireSetupLock(h.home, Date.now(), process.ppid)
  other.setStep('runtime')
  h.sandbox.open()
  await h.serverStarts()
  const [busy, status] = [await h.agent(), await h.status()]
  assert.equal(busy.data.setupRun.kind, 'already_running')
  assert.equal(busy.envelope.remediation[0].command, WAIT)
  assert.match(status.data.message, /Kovo setup is running \(step: start\)/)
  assert.equal(status.data.steps.find(({ step }) => step === 'start').status, 'running')
  other.release()
  assert.equal((await h.agent()).data.next.step, 'start')
  h.server.open()
  await h.ended()
  assert.deepEqual(h.started, ['runtime', 'start'])
  assert.deepEqual(h.calls, ['preflight', 'runtime', 'ensure_running', 'start'])
})

test('a start that ended before, and that nobody has read, is left to the next call', async t => {
  const h = atWork(t)
  await h.agent('--app-current')
  const { result: _, ...job } = { ...h.job('runtime'), task: { kind: 'start' } }
  const result = { kind: 'error', reason: 'The disk is full.', fixes: [] }
  publishJob(h.home, 'start', { ...job, kind: 'finished', result })
  h.sandbox.open()
  await h.ended()
  assert.ok(!h.calls.includes('start'))
  assert.match((await h.agent()).data.message, /The disk is full\./)
})

test('Windows: a restart lies between; after it one call is enough, and a killed start is made again', async t => {
  const h = atWork(t, parkedWindows(t))
  await h.agent('--app-current', '--skip-model-key')
  h.sandbox.open()
  await h.ended()
  assert.equal(h.job('runtime').result.kind, 'restart_required')
  assert.equal(h.job('start'), null)
  assert.match((await h.agent()).data.message, /Windows needs to restart/)

  h.state.rebooted = true
  const ready = gate()
  const { runtime } = h.setup
  h.setup.runtime = () => ({
    ...runtime(),
    install: () => ready.opened.then(runtime().install),
  })
  assert.equal((await h.agent()).data.next.step, 'runtime')
  ready.open()
  await h.serverStarts()
  // The computer was switched off: the record names a process that is gone.
  await h.until('the sandbox job ends', () => h.job('runtime')?.kind === 'finished')
  const file = join(runDir(h.home), 'start.json')
  const atStart = JSON.parse(readFileSync(file, 'utf8'))
  writeFileSync(file, JSON.stringify({ ...atStart, pid: 2 ** 30, identity: null }))
  const again = await h.agent()
  assert.match(again.data.message, /so setup started it again/)
  assert.deepEqual(h.started, ['runtime', 'runtime', 'start', 'start'])
})

test('in a terminal without an agent the prompt for the code holds nothing up, and a good code is answered at once', async t => {
  const h = atWork(t)
  let printed = ''
  const seen = { atCode: '', afterCode: '' }
  const stderr = text => void (printed += text)
  let isGiven = false
  const promptCode = async () => {
    h.sandbox.open()
    await h.serverStarts()
    assert.deepEqual(h.started, ['runtime', 'start'])
    await h.until('the sandbox job ends', () => h.job('runtime').kind === 'finished')
    // The user takes their time.
    await h.clock.sleep(5 * 60_000)
    seen.atCode = printed
    isGiven = true
    return { kind: 'line', text: h.openRouter.approve(readSignInState(h.home).url) }
  }
  const sleep = async ms => {
    await h.clock.sleep(ms)
    // The server takes its time: the person has read about their key long before.
    if (isGiven && printed.includes('was received') && seen.afterCode === '') {
      seen.afterCode = printed
      assert.ok(!h.calls.includes('start'), 'the server is not there yet')
      h.server.open()
    }
  }
  const out = await h.cli(['setup', '--app-current'], { sleep, stderr, setup: { promptCode } })
  assert.equal(out.code, 0, printed)
  const received = 'Your OpenRouter key was received; Kovo saves it as soon as it runs.'
  assert.ok(!seen.atCode.includes(received))
  assert.ok(seen.afterCode.includes(received), seen.afterCode)
  assert.equal(printed.split(received).length, 2, 'said once')
  assert.match(out.stdout, /Kovo is ready/)
  assert.match(printed, /Preparing the sandbox - \d+ s\n/, 'the time of the work, without the wait')
  assert.equal(h.started.filter(name => name === 'start').length, 1)
})

test('`kovo wait` goes on while Kovo does, and ends once with both steps', async t => {
  const h = atWork(t)
  await h.agent('--app-current')
  let looks = 0
  const sleep = async () => {
    looks += 1
    if (looks === 2) h.sandbox.open()
    if (looks === 4) h.server.open()
    for (let n = 0; n < 200; n++) await turn()
  }
  const out = await h.cli(['wait', '--json'], { sleep })
  assert.ok(looks >= 4, out.stdout)
  assert.match(out.data.message, /^Preparing the sandbox is done\. Starting Kovo is done\. /)
  assert.equal(out.data.next.command, 'kovo setup --json')
  // The user brings the code into the chat: the agent ends its turn, and has the link as in the answer of setup.
  const { url } = readSignInState(h.home)
  assert.equal(out.data.signInUrl, url)
  assert.equal(out.data.message.split(url).length, 2, out.data.message)
  assert.match(out.data.message, /The page then shows a code/)
  assert.ok(out.envelope.remediation.some(({ command }) => command.includes('--signin-code')))
  assert.doesNotMatch(out.data.message, /do not end your turn/)
  assert.ok(!out.envelope.remediation.some(({ command }) => command === WAIT))
})

// How a job ended says what that job did, and not how things are when somebody reads it.

/**
 * One call of setup that ends while the sandbox is being prepared; then every job runs to its end, and no call comes. `world`: what
 * runs now; `off()`: `kovo down`; `restart()`: this computer restarts, and nothing of Kovo is on after it.
 */
async function oneCallThenAway(t, platform = 'linux') {
  const h = atWork(t, harness(t, platform))
  const world = { isMachineOn: false, isUp: false }
  const { runtime, startStack } = h.setup
  Object.assign(h.setup, {
    runtime: () => ({
      ...runtime(),
      ensureRunning: () => {
        world.isMachineOn = true
        return runtime().ensureRunning()
      },
    }),
    startStack: async () => {
      assert.ok(world.isMachineOn, 'the machine is on before Kovo starts')
      const started = await startStack()
      world.isUp = true
      return started
    },
    checkHealth: async () =>
      world.isUp
        ? { ok: true, status: 200 }
        : { ok: false, error: 'connect ECONNREFUSED 127.0.0.1:8000' },
  })
  const first = await h.agent('--app-current', '--skip-model-key')
  assert.equal(first.data.job.kind, 'running', first.stdout)
  h.sandbox.open()
  h.server.open()
  await h.serverStarts()
  await h.ended()
  assert.deepEqual([h.job('runtime').result.kind, h.job('start').result.kind], ['ready', 'ready'])
  return {
    ...{ ...h, world },
    off: () => void (world.isUp = false),
    restart: () => void Object.assign(world, { isUp: false, isMachineOn: false }),
    starts: () => h.calls.filter(call => call === 'start').length,
  }
}

for (const [what, platform, goesDown, flags] of [
  ['`kovo down`', 'linux', 'off', []],
  ["a restart of the computer, with Kovo's own VM", 'linux', 'restart', []],
  ['a restart of the computer', 'win32', 'restart', []],
  [
    '`kovo down`, and the user resets setup',
    'linux',
    'off',
    ['--reset', '--app-current', '--skip-model-key'],
  ],
])
  test(`Kovo went down before anybody read its first start: the next setup starts it (${platform}: ${what})`, async t => {
    const h = await oneCallThenAway(t, platform)
    h[goesDown]()
    const status = await h.status()
    assert.match(status.data.message, /Kovo is not running/)
    assert.equal(status.data.complete, false)
    const out = await h.finish(...flags)
    assert.deepEqual(h.world, { isMachineOn: true, isUp: true }, out.stdout)
    assert.equal(out.data.complete, true, out.stdout)
    assert.equal(h.starts(), 2)
    // The sandbox is looked for again only by who begins anew.
    assert.equal(h.calls.filter(call => call === 'runtime').length, flags.length === 0 ? 1 : 2)
  })

test('control: Kovo still runs, and the next setup ends with it up, without another start', async t => {
  const h = await oneCallThenAway(t)
  const { startedAt, finishedAt } = h.job('start')
  const out = await h.finish()
  assert.equal(out.data.complete, true, out.stdout)
  assert.equal(h.world.isUp, true)
  assert.equal(h.starts(), 1)
  assert.deepEqual(h.started.slice(0, -1), ['runtime', 'start'], 'only the lab comes after them')
  const step = JSON.parse(readFileSync(h.stateFile, 'utf8')).steps.start
  assert.equal(step.tookMs, finishedAt - startedAt, 'the step took as long as its job')
})

for (const [platform, asks] of [
  ['win32', {}],
  ['linux', { reason: 'The system was updated. Restart the computer.', action: 'Restart' }],
])
  test(
    `the computer restarted before anybody read that it has to: no second restart is asked for (${platform})`,
    {
      // Only Linux itself names its boot in the record of a job.
      skip: platform === 'linux' && process.platform !== 'linux',
    },
    async t => {
      const plain = harness(t, platform)
      const boot = { id: 'before' }
      const { runtime } = plain.setup
      plain.setup.bootId = async () => boot.id
      plain.setup.runtime = () => ({
        ...runtime(),
        install: async () =>
          boot.id === 'before'
            ? { kind: 'restart_required', ...asks, resumeCommand: 'kovo setup --json' }
            : runtime().install(),
      })
      const h = atWork(t, plain)
      h.server.open()
      await h.agent('--app-current', '--skip-model-key')
      h.sandbox.open()
      await h.ended()
      assert.equal(h.job('runtime').result.kind, 'restart_required')
      boot.id = 'after'
      if (platform === 'linux') {
        const file = join(runDir(h.home), 'runtime.json')
        const job = JSON.parse(readFileSync(file, 'utf8'))
        const identity = job.identity.replace(/^[^:]+/, 'the-boot-before')
        writeFileSync(file, JSON.stringify({ ...job, identity }))
      }
      const out = await h.finish()
      assert.equal(out.data.complete, true, out.stdout)
      assert.deepEqual(h.started.slice(0, -1), ['runtime', 'runtime', 'start'], 'then the lab')
    },
  )
