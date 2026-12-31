// The OpenRouter key can come before Kovo runs: while the sandbox is prepared, while Kovo starts, around a Windows restart, or while
// another `kovo setup` is at work. Kovo keeps it, says so in every answer (`data.modelKey` and the message), saves it as soon as its
// server runs, and then deletes its copy. Hermetic: the setup harness with temp homes; no network but this computer's loopback.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { get } from 'node:http'
import { basename, join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob } from '../packages/cli/src/background-job.mjs'
import {
  pendingKeyFile,
  readStagedModel,
  runDir,
  runSignInListener,
  stageModel,
} from '../packages/cli/src/openrouter-signin.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness, parkedWindows, waitingSignIn } from './helpers/cli-setup-harness.ts'

const KEY = 'sk-or-v1-typed-before-kovo-runs'
const NEWER = 'sk-or-v1-typed-a-little-later'
const RECEIVED = 'Your OpenRouter key was received; Kovo saves it as soon as it runs.'
const LINK = 'https://openrouter.ai/auth?link=1'
const kept = h => existsSync(pendingKeyFile(h.home))
const kind = out => out.data.modelKey?.kind

const REFUSED = {
  ...{ kind: 'needs_human', stage: 'key_check', action: 'Retry.', url: null },
  reason: 'OpenRouter rejected that key; sign in again or paste a different key.',
}
const NOT_SAVED = 'Kovo could not save the OpenRouter profile: '
const blockedSave = (why, answered) => async () => ({
  ...{ kind: 'blocked', stage: 'key_save', reason: `${NOT_SAVED}${why}`, answered },
  remediation: [{ title: 'Check the Kovo stack', command: 'kovo status' }],
})

/**
 * `h` with a clock that only its own waits move, the keys the Kovo server got, and at the end of the test: no output and no
 * file except the kept key itself ever held a key.
 */
function watched(t, h) {
  const { cli } = h
  const printed = []
  const saved = []
  let now = Date.now()
  h.setup.saveOpenRouter = async (_ctx, _conn, { key }) => {
    saved.push(key)
    return { ...h.model, source: 'stdin' }
  }
  const run = async (args, overrides = {}) => {
    const clock = { now: () => now, sleep: async ms => void (now += ms) }
    const out = await cli(args, { ...clock, ...overrides })
    printed.push(out.stdout, out.stderr)
    return out
  }
  const noKeyInSight = () => {
    const files = readdirSync(h.home, { recursive: true, withFileTypes: true })
      .filter(entry => entry.isFile() && entry.name !== basename(pendingKeyFile(h.home)))
      .map(entry => readFileSync(join(entry.parentPath, entry.name), 'utf8'))
    for (const text of [...printed, ...files])
      for (const key of [KEY, NEWER]) assert.ok(!text.includes(key), text)
  }
  const type = (key = KEY, setup = {}, more = []) =>
    run(['setup', '--key-prompt', ...more], {
      setup: { promptKey: async () => ({ kind: 'key', key }), ...setup },
    })
  t.after(() => {
    if (existsSync(h.home)) noKeyInSight()
  })
  const agent = (...more) => run(['setup', '--json', ...more])
  const status = (...more) => run(['status', '--json', ...more])
  return { ...h, cli: run, type, agent, status, saved, noKeyInSight }
}

/** The background job of `step` runs until `finish()`. */
function hold(h, step) {
  const { spawnJob } = h.setup
  const held = { finish: null }
  h.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    if (task.kind !== step || held.finish !== null)
      return spawnJob(ctx, deps)(home, name, task, startedAt)
    publishJob(home, name, {
      ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, task, startedAt },
      ...{ kind: 'running', progress: { label: 'at work', step: 1, total: 3 } },
    })
    held.finish = () => spawnJob(ctx, deps)(home, name, task, startedAt)
    return process.pid
  }
  return { finish: () => held.finish() }
}

/** The person reads the true thing: received, not saved. */
function assertReceivedInTerminal(out) {
  assert.equal(out.code, 0, out.stderr)
  assert.ok(out.stdout.startsWith(`${RECEIVED} Go back to your coding agent`), out.stdout)
  assert.doesNotMatch(out.stdout, /key saved/)
}

/** The agent sees it at once, and is not sent to the sign-in again. */
function assertReceived(out) {
  assert.equal(kind(out), 'received', out.stdout)
  assert.ok(out.data.message.startsWith(RECEIVED), out.data.message)
  assert.equal(out.data.message.split(RECEIVED).length, 2, 'said once')
  const offers = JSON.stringify([out.data, out.envelope.remediation])
  assert.doesNotMatch(offers, /openrouter\.ai|--key-stdin|--skip-model-key/)
}

function assertSavedAndGone(h, key = KEY) {
  assert.deepEqual(h.saved, [key])
  assert.ok(!kept(h), 'the copy is deleted')
}

for (const platform of ['linux', 'win32'])
  test(`a key typed while the sandbox is prepared is kept and saved later (${platform})`, async t => {
    const h = watched(t, harness(t, platform))
    h.setup.browserSignIn = async () => assert.fail('the sign-in is not offered again')
    const job = hold(h, 'runtime')
    assert.equal(kind(await h.agent()), 'missing')
    assertReceivedInTerminal(await h.type())
    assertReceived(await h.agent())
    assertReceived(await h.status())
    await job.finish()
    const done = await h.agent('--app-current')
    assert.equal(done.data.complete, true, done.stdout)
    assert.equal(kind(done), 'saved')
    assert.ok(!done.data.message.includes(RECEIVED))
    assertSavedAndGone(h)
  })

test('on Linux and macOS only the user can read the kept key, and nothing of it is left after the save', async t => {
  for (const platform of ['linux', 'darwin']) {
    const h = watched(t, harness(t, platform))
    const job = hold(h, 'start')
    await h.agent()
    await h.type()
    assert.ok(kept(h))
    if (process.platform !== 'win32')
      assert.equal(statSync(pendingKeyFile(h.home)).mode & 0o777, 0o600)
    await job.finish()
    await h.agent()
    assertSavedAndGone(h)
    const name = basename(pendingKeyFile(h.home))
    assert.deepEqual(
      readdirSync(h.home).filter(file => file.startsWith(name)),
      [],
    )
  }
})

test('a key typed or piped while Kovo starts is kept and saved once Kovo runs', async t => {
  const h = watched(t, harness(t))
  const job = hold(h, 'start')
  await h.agent()
  assertReceivedInTerminal(await h.type())
  // A newer one, piped this time, replaces it.
  h.setup.prepareOpenRouter = async () => ({
    ...{ kind: 'prepared', key: NEWER, source: 'stdin', credit: h.model.credit },
  })
  assertReceived(await h.agent('--key-stdin'))
  await job.finish()
  const next = await h.agent()
  assert.equal(next.data.next.step, 'app', next.stdout)
  assert.equal(kind(next), 'saved')
  assertSavedAndGone(h, NEWER)
})

test('keys typed before and after a Windows restart are kept, and only the newer one is saved', async t => {
  const h = watched(t, parkedWindows(t))
  h.setup.browserSignIn = waitingSignIn
  await h.agent('--app-current')
  assertReceivedInTerminal(await h.type())
  const asked = await h.agent()
  assertReceived(asked)
  assert.match(asked.data.message, /Windows needs to restart to finish Kovo/)
  assertReceived(await h.status())

  h.state.rebooted = true
  const job = hold(h, 'start')
  assertReceived(await h.agent())
  assertReceivedInTerminal(await h.type(NEWER))
  await job.finish()
  const done = await h.agent()
  assert.equal(done.data.complete, true, done.stdout)
  assertSavedAndGone(h, NEWER)
})

test('a browser sign-in that was finished before the restart says received, then saved', async t => {
  const h = watched(t, parkedWindows(t))
  h.setup.browserSignIn = waitingSignIn
  await h.agent('--app-current')
  // The real listener, with OpenRouter and PowerShell faked.
  const argv = []
  const ctx = createContext({
    ...{ env: {}, platform: 'win32', stdout: () => {}, stderr: () => {} },
    runner: async (cmd, args, { input }) => {
      argv.push(cmd, ...args)
      return { code: 0, stdout: Buffer.from(input).toString('hex'), stderr: '' }
    },
    request: async url => ({
      status: 200,
      headers: {},
      text: JSON.stringify(url.endsWith('/auth/keys') ? { key: KEY } : { data: {} }),
    }),
  })
  const config = { sink: 'stage', home: h.home, conn: null, timeoutMs: 60_000 }
  const listening = runSignInListener(ctx, config, process.pid)
  const file = join(runDir(h.home), 'openrouter-signin.json')
  while (!existsSync(file)) await new Promise(resolve => setImmediate(resolve))
  assert.equal(kind(await h.status('--full')), 'waiting')
  const auth = new URL(JSON.parse(readFileSync(file, 'utf8')).url)
  const callback = new URL(auth.searchParams.get('callback_url'))
  callback.hostname = '127.0.0.1'
  callback.searchParams.set('code', 'code-1')
  callback.searchParams.set('state', auth.searchParams.get('state'))
  await new Promise((resolve, reject) => {
    get(callback, res => res.resume().on('end', resolve)).on('error', reject)
  })
  await listening
  assert.ok(argv.length > 0 && !argv.join(' ').includes(KEY), 'the key is not on argv')

  assertReceived(await h.status())
  assertReceived(await h.agent())
  h.state.rebooted = true
  h.setup.readStagedModel = async (_ctx, home) => {
    const text = Buffer.from(readFileSync(pendingKeyFile(home), 'utf8'), 'hex').toString()
    return JSON.parse(Buffer.from(text, 'base64').toString())
  }
  assert.equal(kind(await h.agent()), 'saved')
  assertSavedAndGone(h)
})

/** Another `kovo setup` (this test's parent process) holds the lock until `release()`. */
function otherSetup(h) {
  const lock = acquireSetupLock(h.home, Date.now(), process.ppid)
  assert.equal(lock.kind, 'acquired')
  lock.setStep('start')
  return lock
}

test('a key typed or piped while another setup runs is kept, and the next setup saves it', async t => {
  const h = watched(t, harness(t))
  h.setup.browserSignIn = waitingSignIn
  await h.agent()
  const before = readFileSync(h.stateFile, 'utf8')
  const lock = otherSetup(h)
  assertReceivedInTerminal(await h.type())
  h.setup.prepareOpenRouter = async () => ({
    ...{ kind: 'prepared', key: NEWER, source: 'stdin', credit: h.model.credit },
  })
  const piped = await h.agent('--key-stdin')
  assertReceived(piped)
  assert.equal(piped.data.setupRun.kind, 'already_running')
  assertReceived(await h.status())
  assert.equal(readFileSync(h.stateFile, 'utf8'), before, 'the state belongs to the other setup')
  lock.release()
  // The step still says "sign in at this link" from before the key.
  assertReceived(await h.status())
  assert.equal(kind(await h.agent()), 'saved')
  assertSavedAndGone(h, NEWER)
})

test('a key that OpenRouter refuses while another setup runs is reported and not kept', async t => {
  const h = watched(t, harness(t))
  await h.cli(['status', '--json'])
  mkdirSync(h.home, { recursive: true })
  const lock = otherSetup(h)
  const out = await h.type(KEY, { prepareOpenRouter: async () => REFUSED })
  lock.release()
  assert.equal(out.code, 0)
  assert.match(out.stderr, /^OpenRouter did not accept that key\. Run this line again/)
  assert.ok(!kept(h))
})

test('a setup at work takes a key that comes while it looks for one, or after its key step', async t => {
  // What a second terminal does while this call runs.
  const bring = (h, key) =>
    stageModel({ platform: 'linux' }, h.home, { key, source: 'stdin', credit: h.model.credit })
  const looking = watched(t, harness(t))
  looking.setup.browserSignIn = async () => (await bring(looking, KEY), waitingSignIn())
  const next = await looking.agent()
  assert.equal(next.data.next.step, 'app', next.stdout)
  assertSavedAndGone(looking)

  const late = watched(t, harness(t))
  const { labBoot } = late.setup
  late.setup.labBoot = async (...args) => (await bring(late, NEWER), labBoot(...args))
  const done = await late.agent('--app-current')
  assert.equal(done.data.complete, true, done.stdout)
  assert.equal(kind(done), 'saved')
  assertSavedAndGone(late, NEWER)
})

test('a newer key that comes while the older one is saved is not deleted with it', async t => {
  const h = watched(t, harness(t))
  const { saveOpenRouter } = h.setup
  let once = true
  h.setup.saveOpenRouter = async (ctx, conn, prepared) => {
    if (once) await stageModel(ctx, h.home, { ...prepared, key: NEWER })
    once = false
    return saveOpenRouter(ctx, conn, prepared)
  }
  await h.type()
  assert.equal((await readStagedModel({ platform: 'linux' }, h.home)).key, NEWER)
  await h.agent()
  assert.deepEqual(h.saved, [KEY, NEWER])
  assert.ok(!kept(h))
})

test('a new key after setup is finished is saved, and until then status is not complete', async t => {
  const h = watched(t, harness(t))
  await h.agent('--app-current')
  const lock = otherSetup(h)
  assertReceivedInTerminal(await h.type())
  lock.release()
  const status = await h.status()
  assertReceived(status)
  assert.equal(status.data.complete, false)
  assert.deepEqual(status.data.next, {
    ...{ kind: 'run', step: 'model_key', command: 'kovo setup --json' },
  })
  const done = await h.agent()
  assert.equal(done.data.complete, true, done.stdout)
  assertSavedAndGone(h)
})

test('a kept key that the Kovo server refuses is dropped, told, and not tried again', async t => {
  const h = watched(t, harness(t))
  const job = hold(h, 'start')
  await h.agent()
  await h.type()
  await job.finish()
  let tries = 0
  h.setup.saveOpenRouter = async () => (tries++, blockedSave('Name is taken.', true)())
  h.setup.browserSignIn = waitingSignIn
  const told = await h.agent()
  assert.equal(told.envelope.status, 'error')
  assert.match(told.data.message, /Name is taken\. Kovo did not keep that key: sign in again/)
  assert.deepEqual(told.data.modelKey, { kind: 'refused', stage: 'key_save' })
  assert.ok(!kept(h))
  const status = await h.status()
  assert.equal(kind(status), 'refused')
  assert.match(status.data.message, /Name is taken/)
  const next = await h.agent()
  assert.equal(next.envelope.status, 'needs_human')
  assert.ok(next.data.signInUrl, 'the sign-in is offered instead')
  assert.equal(tries, 1)
})

test('a kept key stays when the Kovo server was not reached', async t => {
  const h = watched(t, harness(t))
  const { saveOpenRouter } = h.setup
  h.setup.saveOpenRouter = blockedSave('Cannot reach Kovo.', false)
  const out = await h.type(KEY, {}, ['--json'])
  assert.equal(out.envelope.status, 'error')
  assert.ok(out.data.message.startsWith(RECEIVED), out.data.message)
  assertReceived(await h.status())
  h.setup.saveOpenRouter = saveOpenRouter
  assert.equal(kind(await h.agent()), 'saved')
  assertSavedAndGone(h)
})

test('"later", a reset and an uninstall delete the kept key', async t => {
  const withKey = async () => {
    const h = watched(t, harness(t))
    h.setup.browserSignIn = waitingSignIn
    await h.agent()
    const lock = otherSetup(h)
    await h.type()
    lock.release()
    assert.ok(kept(h))
    return h
  }
  const later = await withKey()
  assert.equal(kind(await later.agent('--skip-model-key')), 'skipped')
  assert.ok(!kept(later))
  // A key that comes after the "later" counts.
  const lock = otherSetup(later)
  assertReceivedInTerminal(await later.type(NEWER))
  lock.release()
  assert.equal(kind(await later.agent()), 'saved')
  assertSavedAndGone(later, NEWER)

  const again = await withKey()
  assert.equal(kind(await again.agent('--reset')), 'missing')
  assert.ok(!kept(again))

  for (const flags of [[], ['--purge']]) {
    const gone = await withKey()
    const out = await gone.cli(['uninstall', '--json', ...flags], {
      runner: async () => ({ code: 1, stdout: '', stderr: '' }),
    })
    assert.equal(out.envelope.status, 'ok', out.stdout)
    assert.ok(!kept(gone), `uninstall ${flags}`)
  }

  const parked = watched(t, parkedWindows(t))
  await parked.agent('--key-stdin')
  assert.ok(kept(parked))
  assert.equal(kind(await parked.agent('--skip-model-key')), 'skipped')
  assert.ok(!kept(parked))
})

test('a piped key is kept also when the call ends because of the folder it ran in', async t => {
  const h = watched(t, harness(t, 'win32'))
  const cwd = '\\\\wsl.localhost\\Ubuntu\\home\\user\\app'
  h.setup.gitTopLevel = async () => cwd
  const out = await h.cli(['setup', '--json', '--key-stdin', '--app-current'], { cwd })
  assert.equal(out.envelope.status, 'needs_human', out.stdout)
  assert.deepEqual(h.calls, [])
  assertReceived(out)
})

test('with a key that waits and a setup state that cannot be read, every answer comes out, and is the error about that file', async t => {
  const h = watched(t, harness(t))
  hold(h, 'start')
  await h.agent()
  await h.type()
  writeFileSync(h.stateFile, '{')
  for (const command of ['status', 'setup', 'wait']) {
    const out = await h.cli([command, '--json'])
    assert.equal(out.envelope.status, 'error', out.stdout)
    assert.match(out.data.message, /setup-state\.json is not valid JSON/)
    assert.equal(kind(out), 'received')
  }
})

/** One home per kind of `data.modelKey`. */
const KINDS = {
  missing: async () => {},
  waiting: async h => {
    mkdirSync(runDir(h.home), { recursive: true })
    const listener = { kind: 'waiting', pid: process.pid, sink: 'save', url: LINK }
    const text = JSON.stringify({ ...listener, expiresAt: Date.now() + 600_000 })
    writeFileSync(join(runDir(h.home), 'openrouter-signin.json'), text)
  },
  received: async h => {
    hold(h, 'start')
    await h.agent()
    await h.type()
  },
  saved: async h => void (await h.agent()),
  skipped: async h => void (await h.agent('--skip-model-key')),
  earlier_install: async h => {
    saveSetupState(h.home, { ...loadSetupState(h.home, 0), keptKey: { profileId: 'profile' } })
  },
  refused: async h => {
    h.setup.prepareOpenRouter = async () => REFUSED
    await h.agent('--key-stdin')
  },
  unknown: async h => {
    mkdirSync(h.home, { recursive: true })
    writeFileSync(h.stateFile, '{')
  },
}

for (const [name, arrange] of Object.entries(KINDS))
  test(`status says that the key is "${name}", without the key or a link of its own`, async t => {
    const h = watched(t, harness(t))
    await arrange(h)
    const status = await h.status()
    t.diagnostic(JSON.stringify({ data: status.data }))
    const expected = name === 'refused' ? { kind: name, stage: 'key_check' } : { kind: name }
    assert.deepEqual(status.data.modelKey, expected)
    assert.equal(status.data.message.includes(RECEIVED), name === 'received')
    assert.ok(!status.stdout.includes(LINK))
    if (name === 'refused') assert.match(status.data.message, /OpenRouter rejected that key/)
    // Setup's own answers have the same field, an error about the command included.
    const usage = await h.cli(['setup', '--json', '--restart-now', '--restart-later'])
    assert.equal(usage.envelope.status, 'usage')
    assert.deepEqual(usage.data.modelKey, expected)
  })
