// The end of a background job, or of a browser sign-in, that nobody has read when things change: Kovo goes down, the computer restarts, the
// user resets setup or moves Kovo to another sandbox. Every case goes through `kovo setup` with the setup harness; its jobs run beside the
// calls, and the server, the lab and the saved keys are those of one small made-up computer.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { endedJobs, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { markComesBack, recordStart } from '../packages/cli/src/lab-folders.mjs'
import { emitWithNews, tellPast } from '../packages/cli/src/lab-news.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { committedVendorKeyWarnings } from '../packages/cli/src/lab-repo-config.mjs'
import {
  browserSignIn,
  readSignInState,
  runDir,
  signInStatePath,
  stopSignInListener,
} from '../packages/cli/src/openrouter-signin.mjs'
import { withSaid } from '../packages/cli/src/nested-labs.mjs'
import { onlyUserCan } from '../packages/cli/src/runtime/linux-root-results.mjs'
import { askedLater, jobReport, settleReport } from '../packages/cli/src/reports.mjs'
import { bootId } from '../packages/cli/src/setup-host.mjs'
import { labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { aboutNow, loadSetupState } from '../packages/cli/src/setup-state.mjs'
import { CliError, createContext } from '../packages/cli/src/util.mjs'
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
  test(`${what}: what the unread sandbox job and first start did is said, once, as something of before, and not how things were`, async t => {
    const h = harness(t, 'linux')
    const note = 'Another stack on this Docker is called "kovo", so Kovo named its own "kovo-2".'
    const restart = 'Kovo restarted its VM, because it did not work.'
    const logout = 'The Kovo VM stops when you log out.'
    const { startStack, runtime } = h.setup
    const once = { start: note, sandbox: restart, session: logout }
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
        const [notice, logoutNow] = [take('sandbox'), take('session')]
        const session = { kind: logoutNow === null ? 'stays' : 'ends_at_logout', notice: logoutNow }
        const restarted = { kind: notice === null ? 'none' : 'restarted', notice }
        return { ...(await runtime().install()), session, restart: restarted }
      },
    })
    const { finish } = await oneCallThenAway(t, h)
    assert.equal(readJob(h.home, 'start').result.note, note)
    assert.equal(readJob(h.home, 'runtime').result.notice, `${restart} ${logout}`)
    const all = await finish(...flags)
    assert.equal(all.at(-1).data.complete, true, all.at(-1).stdout)
    for (const one of [note, restart])
      assert.equal(
        all.filter(({ stdout }) =>
          stdout.includes(JSON.stringify(`At the start before: ${one}`).slice(1, -1)),
        ).length,
        1,
        one,
      )
    // The sandbox of now goes on after a logout, as it has just said.
    assert.ok(!all.some(out => saysOf(out).includes(logout)))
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
    if (hasKey) {
      // The new server has a model of its own: that one is used, not what the sign-in left.
      assert.match(out.data.message, /which its server has already/)
      assert.equal(loadSetupState(h.home, 0).steps.model_key.details.source, 'kept')
      return
    }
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
  const past = 'Kovo stopped the lab of /somewhere.'
  const stopped = { code: 'lab_stopped', message: past, past }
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
    [{ code: 'lab_stopped', message: `At the start before: ${past}` }],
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
  const settle = () => settleReport(ctx, h.home, jobReport('start'), deps, askedLater)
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

// ---- What an old report is worth ----

const LAB_FILE = '.kovo/lab.compose.yml'
const readyLab = warnings => ({
  ...{ kind: 'ready', origin: 'http://web:3000', projectId: 'project-1', blockedHosts: [] },
  ...{ services: [{ name: 'web', healthy: true }], baseImageRegistries: [], vendors: [] },
  ...{ buildHosts: { kind: 'not_built' }, warnings },
})
const writeIn = (repo, rel, text) => {
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, rel), text)
}

test('a start that is forgotten passes on what happened, as of before, and not how things were; also through the next one', () => {
  const past = 'Kovo filled the data anew.'
  const stays = { code: 'committed_vendor_key', message: '.env sets a live key.' }
  const ctx = { labNews: [] }
  tellPast(ctx, readyLab([stays, { code: 'lab_data_refilled', message: `${past} Do this.`, past }]))
  tellPast(ctx, {
    kind: 'ready',
    origin: '',
    note: `Kovo took the name. ${stays.message}`,
    past: 'Kovo took the name.',
  })
  const stopped = 'Kovo stopped the lab of /x.'
  const why = [{ code: 'lab_stopped', message: `${stopped} It is inside /y.`, past: stopped }]
  tellPast(ctx, withSaid({ kind: 'failed', hint: 'The seed is broken.' }, why))
  // The job that forgot them ends, and is forgotten itself.
  const next = { labNews: [] }
  tellPast(next, { ...readyLab([]), labNews: ctx.labNews })
  let out = ''
  const answer = {
    ...{ schemaVersion: 'kovo.agent/v1', command: 'up', status: 'ok', exitCode: 0, data: {} },
    ...{ warnings: [], remediation: [], telemetry: { durationMs: 0, runId: null } },
  }
  emitWithNews({ ...next, write: text => (out += text) }, answer)
  assert.deepEqual(JSON.parse(out).warnings, [
    { code: 'lab_data_refilled', message: `At the start before: ${past}` },
    { code: 'kovo_note', message: 'At the start before: Kovo took the name.' },
    { code: 'lab_stopped', message: `At the start before: ${stopped}` },
  ])
})

test('a boot warned of a key in a file, and the user repaired that before anybody read it: the next boot does not say it', async t => {
  const h = harness(t, 'linux')
  const git = async args => {
    const stdout = execFileSync('git', args, {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    return { code: 0, stdout, stderr: '' }
  }
  execFileSync('git', ['init', '-q', h.repo])
  writeIn(h.repo, LAB_FILE, 'services:\n  web:\n    image: app\n')
  writeIn(
    h.repo,
    '.env',
    `STRIPE_SECRET_KEY=${['sk', 'live', 'a1B2c3D4e5F6g7H8i9J0k1L2'].join('_')}\n`,
  )
  h.setup.labBoot = async (_ctx, input) => {
    await input.labSource()
    return readyLab((await committedVendorKeyWarnings(h.repo, git)).warnings)
  }
  const { ended, clock } = beside(t, h)
  const boot = () => h.cli(['lab', 'boot', '--json', '--repo', h.repo], clock)
  const first = await boot()
  // It ended while the call waited, so it is left again as if nobody had waited.
  await ended()
  const [warning] = first.envelope.warnings
  assert.equal(warning?.code, 'committed_vendor_key', first.stdout)
  const owner = {
    schema: 'kovo.job/v1',
    pid: process.pid,
    identity: null,
    startedAt: 0,
    kind: 'finished',
  }
  const task = { kind: 'lab_boot', repo: h.repo, source: { kind: 'not_copied' } }
  publishJob(h.home, labJobName(h.repo), { ...owner, task, result: readyLab([warning]) })
  writeIn(h.repo, '.kovo/.env', 'STRIPE_SECRET_KEY=fake\n')
  const anew = await boot()
  assert.equal(anew.envelope.status, 'ok', anew.stdout)
  assert.deepEqual(anew.envelope.warnings, [])
})

test('the server does not say which models it has: a key that the sign-in saved still finishes the key step', async t => {
  const h = harness(t, 'linux')
  h.setup.browserSignIn = (ctx, home, options) =>
    readSignInState(home)?.kind === 'saved' ? browserSignIn(ctx, home, options) : waitingSignIn()
  await h.cli(['setup', '--json', '--app-current'])
  const profile = { ...PROFILE, profileId: 'p', credit: { kind: 'ok', balanceUsd: 2 } }
  leaveSignIn(h, { kind: 'saved', pid: 1, sink: 'save', way: 'callback', profile, setupId: null })
  h.setup.listSavedModels = async () => {
    throw new CliError('listModels: HTTP 500 from Kovo.')
  }
  const out = await h.cli(['setup', '--json'])
  assert.equal(out.data.complete, true, out.stdout)
})

test(
  'a start that failed is no news any more once Kovo runs, and not the answer when Kovo is off later',
  LINUX_ONLY,
  async t => {
    const h = harness(t, 'linux')
    const { finish } = await oneCallThenAway(t, h)
    assert.equal((await finish()).at(-1).data.complete, true)
    const result = { kind: 'error', reason: 'port 8000 is already in use', fixes: [] }
    const identity = `${readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()}:1`
    const owner = {
      schema: 'kovo.job/v1',
      pid: process.pid,
      identity,
      startedAt: 0,
      kind: 'finished',
    }
    publishJob(h.home, 'start', { ...owner, task: { kind: 'start' }, result })
    const out = (await finish()).at(-1)
    assert.equal(out.data.complete, true, out.stdout)
    assert.equal(readJob(h.home, 'start'), null)
  },
)

for (const change of ['a restart of the computer', 'nothing'])
  test(
    `the last boot of another app failed, then ${change}: setup says why, and the command that it names boots the lab`,
    LINUX_ONLY,
    async t => {
      const h = harness(t, 'linux')
      const other = join(h.repo, '..', 'other')
      for (const repo of [h.repo, other])
        writeIn(repo, LAB_FILE, 'services:\n  web:\n    image: app\n')
      const reason = 'The seed of the other app is broken.'
      let isBroken = true
      h.setup.labBoot = async (_ctx, input) => {
        if (isBroken && input.repo === other) throw new CliError(reason)
        return readyLab([])
      }
      const { ended, call, open, clock } = beside(t, h)
      open()
      // It ran once.
      const project = labProjectName(other)
      const entry = { args: [], override: '{}', service: 'web', network: 'n', alias: 'a' }
      recordStart(h.home, project, other, LAB_FILE)
      writeLabRecord(h.home, project, {
        ...{ projectId: 'project-1', origin: 'http://web:3000', hostPorts: [] },
        ...{ database: { kind: 'none' }, untoldUsers: [] },
        restore: { ...entry, root: other, copied: false, composeFile: LAB_FILE },
      })
      const boot = () => h.cli(['lab', 'boot', '--json', '--repo', other], clock)
      await boot()
      await ended()
      const failed = readJob(h.home, labJobName(other)) ?? {
        ...{ schema: 'kovo.job/v1', pid: process.pid, startedAt: 0, kind: 'finished' },
        ...{
          task: { kind: 'lab_boot', repo: other },
          result: { kind: 'error', reason, fixes: [] },
        },
        identity: `${readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()}:1`,
      }
      publishJob(h.home, labJobName(other), failed)
      markComesBack(h.home, project, other)
      // The first call of a setup that gets to its end says it, too.
      if (change !== 'nothing') restarted(h)
      for (const flags of [['--app-current', '--skip-model-key'], []]) {
        let out = await call(...flags)
        while (out.data.next?.kind === 'running') {
          await ended()
          out = await call()
        }
        assert.equal(out.data.complete, true, out.stdout)
        const [said, ...more] = out.envelope.warnings.filter(({ message }) =>
          message.includes(reason),
        )
        assert.match(
          said?.message ?? out.stdout,
          /its last boot failed\. .* `kovo lab boot [^`]*` boots it\.$/,
        )
        assert.deepEqual(more, [])
      }
      isBroken = false
      const quiet = async () => ({ code: 0, stdout: '', stderr: '' })
      h.setup.labEngine = () => ({ kovoProject: 'kovo', docker: quiet, compose: quiet })
      const booted = await boot()
      assert.match(booted.data.message, /The lab is healthy/, booted.stdout)
    },
  )

// ---- Every order ----

const STAGES = ['runtime', 'start', 'model_key', 'lab_boot']
/** `with a note`: what this work did, once; `with a warning`: how things are, which all work of that kind finds until the user repairs it. */
const ENDS = ['well', 'badly', 'with a note', 'with a warning']
const BEFORE = 'At the start before: '
const CHANGES = {
  nothing: { flags: [], isNew: false },
  '`kovo down`': { flags: [], isNew: false },
  'a restart': { flags: [], isNew: true },
  '--reset': { flags: ['--reset', '--app-current'], isNew: true },
  'another runtime': { flags: ['--runtime', 'native'], isNew: true },
}

/**
 * A computer on which the first work of step `stage` ends as `end` says, and all other work ends well. A server has the keys that were saved
 * in it, and there is one for each sandbox. `world.isMute`: it does not answer the next question about them.
 */
function computer(t, stage, end) {
  const h = harness(t, 'linux')
  const world = {
    isMachineOn: false,
    isUp: false,
    isLabUp: false,
    sandbox: 'vm',
    keys: { vm: [], native: [] },
    isBroken: end === 'with a warning',
    isMute: false,
  }
  let isFirst = true
  const words = {
    badly: `It went wrong in ${stage}.`,
    'with a note': `There is a note about ${stage}.`,
    'with a warning': `Something is wrong with ${stage}.`,
  }
  /** How this work of step `name` ends. @returns {{ note: string | null }} */
  const endOfWork = name => {
    if (name !== stage || !isFirst) return { note: null }
    isFirst = false
    if (end === 'badly') throw new Error(words.badly)
    return { note: end === 'with a note' ? words[end] : null }
  }
  /** What all work of step `name` finds now. */
  const findsNow = name => (name === stage && world.isBroken ? words[end] : null)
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
        const notice = findsNow('runtime')
        const session = { kind: notice === null ? 'stays' : 'ends_at_logout', notice }
        const restart = { kind: note === null ? 'none' : 'restarted', notice: note }
        return { ...(await runtime().install()), session, restart }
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
      return { ...(await startStack()), note, leftAlone: findsNow('start') }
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
        warnings: [
          ...(note === null ? [] : [{ code: 'lab_note', message: note, past: note }]),
          ...[findsNow('lab_boot')].flatMap(message =>
            message === null ? [] : [{ code: 'lab_warning', message }],
          ),
        ],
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
    listSavedModels: async () => {
      if (!world.isMute) return world.keys[world.sandbox]
      world.isMute = false
      throw new CliError('listModels: HTTP 500 from Kovo.')
    },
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
    const setupId = aboutNow(h.home)?.setupId ?? null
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

/**
 * One order on a computer of its own. @param {string} change a key of {@link CHANGES} @param {{ isRepaired: boolean, isMute: boolean }} also
 *   `isRepaired`: the user repairs what the warning is about before the next command; `isMute`: the server does not answer once
 */
async function checkOrder(t, stage, end, isRead, change, { isRepaired, isMute }) {
  const { flags, isNew } = CHANGES[change]
  const order = `${stage} ends ${end}, ${isRead ? 'read' : 'unread'}${isRepaired ? ', repaired' : ''}, then ${change}${isMute ? ', mute' : ''}`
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
  if (isRepaired) world.isBroken = false
  world.isMute = isMute
  const after = await pc.finish(...flags)
  if (isMute)
    assert.ok(
      after.every(({ envelope }) => envelope.status !== 'error'),
      `${order}: one question without an answer`,
    )
  const { steps, app } = loadSetupState(pc.home, 0)
  assert.deepEqual([world.isMachineOn, world.isUp, world.isLabUp], [true, true, true], order)
  assert.equal(app.path, pc.repo, order)
  assert.equal(world.sandbox, change === 'another runtime' ? 'native' : 'vm', order)
  const keys = world.keys[world.sandbox].map(({ id }) => id)
  assert.ok(keys.includes(steps.model_key.details.profileId), `${order}: the server has the key`)
  const timesIn = (all, said = words) =>
    all.filter(({ data, envelope }) =>
      JSON.stringify([data.message, envelope.warnings]).includes(said),
    ).length
  const isLost =
    change === 'another runtime' ||
    (stage !== 'runtime' && change !== 'nothing' && change !== '--reset')
  /** New work of this step took the place of the one that nobody had read. A lab that runs outlasts a reset. */
  const isReplaced = !isRead && (isLost || (change === '--reset' && stage !== 'lab_boot'))
  const all = [...before, ...after]
  if (end === 'with a note') {
    // The sentence of the sandbox step has a field of its own, for as long as that step counts.
    const isInField = all.some(({ data }) => data.runtimeNotice === words)
    assert.equal(timesIn(all), isInField ? 0 : 1, `${order}: the note`)
    assert.equal(
      timesIn(after, BEFORE + words),
      isReplaced ? 1 : 0,
      `${order}: as something of before`,
    )
  }
  if (end === 'with a warning') {
    assert.equal(timesIn(all, BEFORE), 0, `${order}: the work of now looks for itself`)
    const isSaid = after.some(out => saysOf(out).includes(words))
    if (isReplaced) assert.equal(isSaid, !isRepaired, `${order}: as it is now`)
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
          // What was read as it stood is not told again, and a sign-in warns of nothing.
          if (end === 'with a warning' && (isRead || stage === 'model_key')) continue
          for (const change of Object.keys(CHANGES))
            for (const isRepaired of end === 'with a warning' ? [false, true] : [false])
              for (const isMute of stage === 'model_key' && end === 'well'
                ? [false, true]
                : [false])
                await checkOrder(t, stage, end, isRead, change, { isRepaired, isMute })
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
