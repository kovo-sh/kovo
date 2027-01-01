// The end of a background job, or of a browser sign-in, that nobody has read when things change: Kovo goes down, the computer restarts, the
// user resets setup or moves Kovo to another sandbox. Every case goes through `kovo setup` with the setup harness; its jobs run beside the
// calls, and the server, the lab and the saved keys are those of one small made-up computer.
import assert from 'node:assert/strict'
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { endedJobs, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import {
  browserSignIn,
  readSignInState,
  runDir,
  signInStatePath,
  stopSignInListener,
} from '../packages/cli/src/openrouter-signin.mjs'
import { onlyUserCan } from '../packages/cli/src/runtime/linux-root-results.mjs'
import { jobReport, later, settleReport } from '../packages/cli/src/reports.mjs'
import { bootId } from '../packages/cli/src/setup-host.mjs'
import { labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { aboutNow, loadSetupState } from '../packages/cli/src/setup-state.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness, serverHasKeyOf, waitingSignIn } from './helpers/cli-setup-harness.ts'

const turn = () => new Promise(resolve => setImmediate(resolve))
const LINUX_ONLY = { skip: process.platform !== 'linux' && 'only Linux names its boot in a job' }
const PROFILE = { source: 'oauth', profileName: 'OpenRouter', model: 'm' }

/** `h` whose jobs run beside the calls; none gets past the sandbox before `open()`. */
function beside(t, h) {
  let open
  const opened = new Promise(resolve => (open = resolve))
  const { runtime } = h.setup
  const jobs = []
  Object.assign(h.setup, {
    runtime: () => ({ ...runtime(), install: () => opened.then(() => runtime().install()) }),
    spawnJob: (ctx, deps) => async (home, name, task, startedAt) => {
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
  const ended = async () => {
    for (const job of jobs) await job
  }
  t.after(async () => {
    open()
    await ended()
  })
  const call = (...args) => h.cli(['setup', '--json', ...args], clock)
  return { clock, open, ended, call }
}

/** The first call ends while the sandbox is prepared; then its jobs run to their end and nobody reads it. */
async function oneCallThenAway(t, h) {
  const { open, ended, call, clock } = beside(t, h)
  const first = await call('--app-current', '--skip-model-key')
  assert.equal(first.data.job.kind, 'running', first.stdout)
  open()
  await ended()
  /** Calls as an agent makes them, until Kovo does not work any more; every answer. */
  const finish = async (...args) => {
    const all = [await call(...args)]
    while (all.at(-1).data.next?.kind === 'running') {
      await ended()
      all.push(await call())
    }
    return all
  }
  return { finish, clock }
}

/** The computer has restarted: every record is of the boot before, on Linux by the process it names. */
function restarted(h) {
  for (const { name } of endedJobs(h.home)) {
    const file = join(runDir(h.home), `${name}.json`)
    const job = JSON.parse(readFileSync(file, 'utf8'))
    const identity = job.identity.replace(/^[^:]+/, 'the-boot-before')
    writeFileSync(file, JSON.stringify({ ...job, identity }), { mode: 0o600 })
  }
}

/** What the listener of a sign-in leaves. `setupId`: absent from one of an older Kovo. */
function leaveSignIn(h, state) {
  mkdirSync(runDir(h.home), { recursive: true })
  writeFileSync(signInStatePath(h.home), JSON.stringify(state), { mode: 0o600 })
}

const saysOf = ({ stdout, stderr }) => `${stdout}${stderr}`

for (const [what, flags] of [
  ['--reset', ['--reset', '--app-current', '--skip-model-key']],
  ['--runtime native', ['--runtime', 'native']],
])
  test(`${what}: what the unread sandbox job and first start had to tell the user is said, once`, async t => {
    const h = harness(t, 'linux')
    const note = 'Another stack on this Docker is called "kovo", so Kovo named its own "kovo-2".'
    const logout = 'The Kovo VM stops when you log out.'
    const { startStack, runtime } = h.setup
    const once = { start: note, sandbox: logout }
    const take = name => {
      const said = once[name] ?? null
      once[name] = null
      return said
    }
    // As `startStack` does it: only the start that gives the stack its name says so.
    h.setup.startStack = async () => ({ ...(await startStack()), note: take('start') })
    h.setup.runtime = () => ({
      ...runtime(),
      install: async () => {
        const notice = take('sandbox')
        const session = { kind: notice === null ? 'stays' : 'ends_at_logout', notice }
        return { ...(await runtime().install()), session }
      },
    })
    const { finish } = await oneCallThenAway(t, h)
    assert.equal(readJob(h.home, 'start').result.note, note)
    const all = await finish(...flags)
    assert.equal(all.at(-1).data.complete, true, all.at(-1).stdout)
    for (const one of [note, logout])
      assert.equal(
        all.filter(({ stdout }) => stdout.includes(JSON.stringify(one).slice(1, -1))).length,
        1,
        one,
      )
  })

for (const [what, flags] of [
  ['--reset', ['--reset', '--app-current', '--skip-model-key']],
  ['a restart of the computer', []],
])
  test(
    `${what}: an unread failure of the start before is not the answer of the next setup`,
    LINUX_ONLY,
    async t => {
      const h = harness(t, 'linux')
      const { startStack } = h.setup
      let isPortTaken = true
      h.setup.startStack = async () => {
        if (isPortTaken) throw new Error('port 8000 is already in use')
        return startStack()
      }
      const { finish, clock } = await oneCallThenAway(t, h)
      assert.equal(readJob(h.home, 'start').result.kind, 'error')
      isPortTaken = false
      if (flags.length === 0) {
        restarted(h)
        const wait = await h.cli(['wait', '--json'], clock)
        assert.ok(!saysOf(wait).includes('port 8000'), 'nor is it news for `kovo wait`')
      }
      const all = await finish(...flags)
      assert.equal(all.at(-1).data.complete, true, all.at(-1).stdout)
      assert.ok(!all.some(out => saysOf(out).includes('port 8000')))
    },
  )

test('control: a failure of this setup and this boot that nobody has read is the answer, and then Kovo starts', async t => {
  const h = harness(t, 'linux')
  const { startStack } = h.setup
  let isPortTaken = true
  h.setup.startStack = async () => {
    if (isPortTaken) throw new Error('port 8000 is already in use')
    return startStack()
  }
  const { finish } = await oneCallThenAway(t, h)
  isPortTaken = false
  assert.match((await finish()).at(-1).data.message, /port 8000 is already in use/)
  assert.equal((await finish()).at(-1).data.complete, true)
})

for (const platform of ['linux', 'win32'])
  test(
    `the computer restarted before anybody read that it has to, as something only the user can do: no second restart is asked for (${platform})`,
    platform === 'linux' ? LINUX_ONLY : {},
    async t => {
      const h = harness(t, platform)
      const { runtime } = h.setup
      const boot = { id: 'before' }
      h.setup.bootId = async () => boot.id
      // What `linux-root-fixes.mjs` makes of the same `restart_required` when `tun` is the module that is missing.
      const { kind, reason, remediation } = onlyUserCan(
        'The system was updated. Restart the computer.',
        'Restart the computer',
      )
      h.setup.runtime = () => ({
        ...runtime(),
        install: async () =>
          boot.id === 'before' ? { kind, reason, remediation } : runtime().install(),
      })
      const { finish } = await oneCallThenAway(t, h)
      assert.equal(readJob(h.home, 'runtime').result.kind, 'blocked')
      boot.id = 'after'
      if (platform === 'linux') restarted(h)
      const last = (await finish()).at(-1)
      assert.equal(last.data.complete, true, last.stdout)
    },
  )

for (const [what, mark, hasKey] of [
  ['its sign-in says whose server it was', { setupId: null }, true],
  ['a listener of an older Kovo does not say it, and the new server has no such key', {}, false],
])
  test(`a key saved in the old server is not taken for one of the new server after \`--runtime native\`: ${what}`, async t => {
    const h = harness(t, 'linux')
    // The real one reads what the sign-in left; only its detached listener is not started.
    h.setup.browserSignIn = (ctx, home, options) =>
      readSignInState(home)?.kind === 'saved' ? browserSignIn(ctx, home, options) : waitingSignIn()
    const first = await h.cli(['setup', '--json', '--app-current'])
    assert.equal(first.data.next.step, 'model_key', first.stdout)
    // The user signs in: the listener saves the key in the server on the Kovo VM. No setup reads that.
    const profile = { ...PROFILE, profileId: 'p', credit: { kind: 'ok', balanceUsd: 2 } }
    leaveSignIn(h, { kind: 'saved', pid: 1, sink: 'save', way: 'callback', profile, ...mark })
    if (hasKey) serverHasKeyOf(h, profile)
    const out = await h.cli(['setup', '--json', '--runtime', 'native'])
    assert.deepEqual(
      h.vm.filter(line => line.startsWith('stop:')),
      ['stop:vm'],
    )
    assert.equal(h.calls.filter(call => call === 'start').length, 2, 'a new server runs')
    assert.equal(out.data.next.step, 'model_key', out.stdout)
    assert.equal(out.data.modelKey.kind, 'missing', out.stdout)
  })

test('a key that the user has deleted in the dashboard since the sign-in saved it is asked for again', async t => {
  const h = harness(t, 'linux')
  h.setup.browserSignIn = waitingSignIn
  await h.cli(['setup', '--json', '--app-current'])
  const profile = { ...PROFILE, profileId: 'p', credit: { kind: 'ok', balanceUsd: 2 } }
  leaveSignIn(h, { kind: 'saved', pid: 1, sink: 'save', way: 'callback', profile, setupId: null })
  const out = await h.cli(['setup', '--json'])
  assert.equal(out.data.next.step, 'model_key', out.stdout)
  assert.equal(readSignInState(h.home), null)
})

test('a start that failed after it had stopped a lab: a reset says that it did', async t => {
  const h = harness(t, 'linux')
  const { finish } = await oneCallThenAway(t, h)
  const stopped = { code: 'lab_stopped', message: 'Kovo stopped the lab of /somewhere.' }
  const result = {
    kind: 'error',
    reason: `No server. ${stopped.message}`,
    fixes: [],
    labNews: [stopped],
  }
  publishJob(h.home, 'start', { ...readJob(h.home, 'start'), result })
  const all = await finish('--reset', '--app-current', '--skip-model-key')
  assert.deepEqual(
    all.flatMap(({ envelope }) => envelope.warnings),
    [stopped],
  )
  assert.ok(!all.some(out => saysOf(out).includes('No server')))
})

test('a job at work while the user resets setup is one of the new setup: how it ends is told', async t => {
  const h = harness(t, 'linux')
  const { runtime } = h.setup
  const reason = 'The disk is broken.'
  h.setup.runtime = () => ({
    ...runtime(),
    install: async () => ({ kind: 'blocked', reason, remediation: [] }),
  })
  const { call, open, ended } = beside(t, h)
  await call('--app-current', '--skip-model-key')
  const reset = await call('--reset', '--app-current', '--skip-model-key')
  assert.equal(reset.data.job.kind, 'running', reset.stdout)
  open()
  await ended()
  assert.ok((await call()).data.message.includes(reason))
})

test('macOS: a job that failed names the start of the Mac, and after another one its failure decides nothing', async t => {
  const h = harness(t, 'darwin')
  let id = 'A-1'
  const runner = async (command, args) => {
    assert.deepEqual([command, ...args], ['sysctl', '-n', 'kern.bootsessionuuid'])
    return { code: id === null ? 1 : 0, stdout: `${id}\n`, stderr: '' }
  }
  const ctx = createContext({ env: {}, stdout: () => {}, stderr: () => {} })
  Object.assign(ctx, { platform: 'darwin', runner })
  const deps = { ...h.setup, bootId, checkHealth: async () => assert.fail('no server yet') }
  const settle = () => settleReport(ctx, h.home, jobReport('start'), deps, later)
  deps.runtime = () => ({
    ensureRunning: async () => ({ kind: 'blocked', reason: 'x', remediation: [] }),
  })
  await runJobTask(ctx, h.home, 'start', { kind: 'start' }, deps, Date.now())
  assert.equal(readJob(h.home, 'start').boot, 'A-1')
  assert.deepEqual(await settle(), { kind: 'counts' })
  // The Mac does not say: nobody knows, so the failure counts.
  id = null
  assert.deepEqual(await settle(), { kind: 'counts' })
  id = 'B-2'
  assert.deepEqual(await settle(), { kind: 'past' })
  assert.equal(readJob(h.home, 'start'), null)
})

// ---- Every order ----

const STAGES = ['runtime', 'start', 'model_key', 'lab_boot']
const ENDS = ['well', 'badly', 'with a note']
const CHANGES = {
  nothing: { flags: [], isNew: false },
  '`kovo down`': { flags: [], isNew: false },
  'a restart': { flags: [], isNew: true },
  '--reset': { flags: ['--reset', '--app-current'], isNew: true },
  'another runtime': { flags: ['--runtime', 'native'], isNew: true },
}

/**
 * A computer on which the first work of step `stage` ends as `end` says, and all other work ends well. A server has the keys that were saved
 * in it, and there is one for each sandbox.
 */
function computer(t, stage, end) {
  const h = harness(t, 'linux')
  const world = {
    isMachineOn: false,
    isUp: false,
    isLabUp: false,
    sandbox: 'vm',
    keys: { vm: [], native: [] },
  }
  let isFirst = true
  const words = {
    badly: `It went wrong in ${stage}.`,
    'with a note': `There is a note about ${stage}.`,
  }
  /** How this work of step `name` ends. @returns {{ note: string | null }} */
  const endOfWork = name => {
    if (name !== stage || !isFirst) return { note: null }
    isFirst = false
    if (end === 'badly') throw new Error(words.badly)
    return { note: end === 'with a note' ? words[end] : null }
  }
  const { runtime, startStack, labBoot } = h.setup
  const links = { made: 0 }
  // The first boot of the lab takes longer than the call that starts it.
  let bootOn
  const isBooted = new Promise(resolve => (bootOn = resolve))
  t.after(() => bootOn())
  Object.assign(h.setup, {
    runtime: () => ({
      ...runtime(),
      install: async () => {
        const { note } = endOfWork('runtime')
        world.isMachineOn = true
        const session = { kind: note === null ? 'stays' : 'ends_at_logout', notice: note }
        return { ...(await runtime().install()), session }
      },
      ensureRunning: () => {
        world.isMachineOn = true
        return runtime().ensureRunning()
      },
    }),
    stopSandbox: async (_ctx, _home, engine) => {
      Object.assign(world, { isMachineOn: false, isUp: false, isLabUp: false })
      world.sandbox = engine === 'vm' ? 'native' : 'vm'
      return { kind: 'stopped' }
    },
    startStack: async () => {
      assert.ok(world.isMachineOn, 'the machine is on before Kovo starts')
      const { note } = endOfWork('start')
      world.isUp = true
      return { ...(await startStack()), note }
    },
    checkHealth: async () =>
      world.isUp ? { ok: true, status: 200 } : { ok: false, error: 'refused' },
    labLive: async () => (world.isLabUp ? { kind: 'live' } : { kind: 'down', reason: 'off' }),
    labBoot: async (ctx, input) => {
      if (stage === 'lab_boot') await isBooted
      assert.ok(world.isUp, 'Kovo runs before a lab boots')
      const { note } = endOfWork('lab_boot')
      world.isLabUp = true
      return {
        ...(await labBoot(ctx, input)),
        warnings: note === null ? [] : [{ code: 'lab_note', message: note }],
      }
    },
    labRestore: async () => {
      world.isLabUp = true
      const services = [{ name: 'web', healthy: true }]
      return {
        kind: 'ready',
        origin: 'http://web:3000',
        projectId: 'project-1',
        services,
        warnings: [],
        vendors: [],
        blockedHosts: [],
      }
    },
    listSavedModels: async () => world.keys[world.sandbox],
    // The listener is this process.
    stopSignInListener: home => stopSignInListener(home, { kill: () => {}, isAlive: () => true }),
    // Without a server nobody is asked yet: then it is always the server that gets the key.
    browserSignIn: (ctx, home, options) =>
      options.sink === 'stage'
        ? { kind: 'staged' }
        : browserSignIn(ctx, home, {
            ...options,
            spawnListener: (_ctx, { sink, way }) => {
              const url = `https://openrouter.ai/auth?link=${(links.made += 1)}`
              const expiresAt = ctx.now() + 15 * 60_000
              leaveSignIn(h, { kind: 'waiting', pid: process.pid, sink, way, url, expiresAt })
              return process.pid
            },
          }),
  })
  const live = beside(t, h)
  /** The user signs in with the link that waits; its listener saves the key in the server that runs now. */
  const signIn = () => {
    const { pid, way } = readSignInState(h.home)
    const setupId = aboutNow(h.home).setupId ?? null
    const profile = {
      ...PROFILE,
      profileId: `key-${links.made}`,
      credit: { kind: 'ok', balanceUsd: 90 },
    }
    try {
      endOfWork('model_key')
    } catch ({ message: reason }) {
      const at = new Date(live.clock.now()).toISOString()
      return leaveSignIn(h, {
        kind: 'blocked',
        pid,
        sink: 'save',
        way,
        stage: 'key_save',
        reason,
        at,
      })
    }
    const { profileId: id, profileName: name, model } = profile
    const endpoint = 'https://openrouter.ai/api/v1'
    world.keys[world.sandbox].push({ id, name, model, endpoint, enabled: true })
    leaveSignIn(h, { kind: 'saved', pid, sink: 'save', way, profile, setupId })
  }
  /** Until the work of `stage` has ended: the calls that lead there. @returns {Promise<object[]>} their answers */
  const reach = async () => {
    const all = [await live.call('--app-current')]
    live.open()
    const isOver = () => !isFirst
    for (let n = 0; !isOver(); n++) {
      assert.ok(n < 12, all.at(-1).stdout)
      const { next } = all.at(-1).data
      if (next.step === 'model_key' && readSignInState(h.home)?.kind === 'waiting') signIn()
      else {
        if (next.step === 'lab_boot') bootOn()
        await live.ended()
      }
      if (!isOver()) all.push(await live.call())
    }
    await live.ended()
    return all
  }
  /** As an agent and its user do it: until setup is complete. */
  const finish = async (...flags) => {
    const all = [await live.call(...flags)]
    while (all.at(-1).data.complete !== true) {
      assert.ok(all.length < 12, all.at(-1).stdout)
      if (
        readSignInState(h.home)?.kind === 'waiting' &&
        world.isUp &&
        all.at(-1).data.next.step === 'model_key'
      )
        signIn()
      else await live.ended()
      all.push(await live.call())
    }
    return all
  }
  return { ...h, ...live, world, words: words[end] ?? null, reach, finish }
}

/** One order on a computer of its own. @param {string} change a key of {@link CHANGES} */
async function checkOrder(t, stage, end, isRead, change) {
  const { flags, isNew } = CHANGES[change]
  const order = `${stage} ends ${end}, ${isRead ? 'read' : 'unread'}, then ${change}`
  const pc = computer(t, stage, end)
  const { world, words } = pc
  const before = await pc.reach()
  if (isRead) before.push(await pc.call())
  await pc.ended()
  if (['`kovo down`', 'a restart'].includes(change))
    Object.assign(world, { isUp: false, isLabUp: false })
  if (change === 'a restart') {
    world.isMachineOn = false
    restarted(pc)
  }
  const after = await pc.finish(...flags)
  const { steps, app } = loadSetupState(pc.home, 0)
  assert.deepEqual([world.isMachineOn, world.isUp, world.isLabUp], [true, true, true], order)
  assert.equal(app.path, pc.repo, order)
  assert.equal(world.sandbox, change === 'another runtime' ? 'native' : 'vm', order)
  const keys = world.keys[world.sandbox].map(({ id }) => id)
  assert.ok(keys.includes(steps.model_key.details.profileId), `${order}: the server has the key`)
  const timesIn = all =>
    all.filter(({ data, envelope }) =>
      JSON.stringify([data.message, envelope.warnings]).includes(words),
    ).length
  const all = [...before, ...after]
  if (end === 'with a note') {
    // The sentence of the sandbox step has a field of its own, for as long as that step counts.
    const isInField = all.some(({ data }) => data.runtimeNotice === words)
    assert.equal(timesIn(all), isInField ? 0 : 1, `${order}: the note`)
  }
  // How a sign-in failed comes with the fresh link, whatever became of the server.
  if (end === 'badly' && isNew && (isRead || stage !== 'model_key'))
    assert.equal(timesIn(after), 0, `${order}: an old failure as a new one`)
}

test(
  'whatever ends, read or not, before whatever change: setup gets to its end, says each note once and nothing old as new',
  LINUX_ONLY,
  async t => {
    for (const stage of STAGES)
      for (const end of ENDS)
        for (const isRead of [false, true]) {
          // A sign-in has nothing to say but how it ended, and what ended well and was read is every setup.
          if ((stage === 'model_key' && end === 'with a note') || (end === 'well' && isRead))
            continue
          for (const change of Object.keys(CHANGES)) await checkOrder(t, stage, end, isRead, change)
        }
  },
)

test(
  'a lab boot that failed before the computer restarted is no answer of `kovo lab boot`, which boots',
  LINUX_ONLY,
  async t => {
    const pc = computer(t, 'lab_boot', 'badly')
    await pc.reach()
    assert.equal(readJob(pc.home, labJobName(pc.repo)).result.kind, 'error')
    restarted(pc)
    const out = await pc.cli(['lab', 'boot', '--json'], pc.clock)
    assert.ok(!saysOf(out).includes(pc.words), out.stdout)
    await pc.ended()
    assert.equal(pc.world.isLabUp, true)
  },
)
